package cachefile

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/bbolt"
	"github.com/stretchr/testify/require"
)

func openTestCacheFile(t *testing.T) (*CacheFile, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second, NoStatistics: true})
	require.NoError(t, err)
	cf := &CacheFile{DB: db}
	t.Cleanup(func() { _ = cf.Close() })
	return cf, dbPath
}

func TestFakeIPWriteBehindOverlayLinearizabilityThresholdAndCloseFlush(t *testing.T) {
	cf, dbPath := openTestCacheFile(t)
	store := cf.FakeIpStore()

	ip1 := netip.MustParseAddr("198.18.0.4")
	ip2 := netip.MustParseAddr("198.18.0.5")

	// 1) Read-after-write is linearizable immediately from pending overlay before disk flush.
	store.PutByHost("alpha.example", ip1)
	store.PutByIP(ip1, "alpha.example")

	gotIP, ok := store.GetByHost("alpha.example")
	require.True(t, ok)
	require.Equal(t, ip1, gotIP)
	gotHost, ok := store.GetByIP(ip1)
	require.True(t, ok)
	require.Equal(t, "alpha.example", gotHost)

	// Verify bbolt bucket has NOT been synchronously written yet (write-behind coalescing active).
	var onDiskBeforeFlush bool
	require.NoError(t, cf.DB.View(func(tx *bbolt.Tx) error {
		if b := tx.Bucket(bucketFakeip); b != nil && b.Get([]byte("alpha.example")) != nil {
			onDiskBeforeFlush = true
		}
		return nil
	}))
	require.False(t, onDiskBeforeFlush, "single mutation must stay in memory until timer/threshold/explicit flush")

	// 2) Tombstone delete of pending entry hides both IP and host immediately.
	store.DelByIP(ip1)
	_, ok = store.GetByHost("alpha.example")
	require.False(t, ok)
	_, ok = store.GetByIP(ip1)
	require.False(t, ok)

	// 3) Flush persisted entry to disk, then DelByIP before next flush must still hide on-disk entry!
	store.PutByHost("persisted.example", ip2)
	store.PutByIP(ip2, "persisted.example")
	require.NoError(t, cf.FlushFakeIPPending())

	store.DelByIP(ip2)
	_, ok = store.GetByHost("persisted.example")
	require.False(t, ok, "tombstone must shadow persisted bbolt entry before write-behind flush")
	_, ok = store.GetByIP(ip2)
	require.False(t, ok)

	// Reassigning persisted.example in the same batch must cleanly override the tombstone.
	store.PutByHost("persisted.example", ip1)
	store.PutByIP(ip1, "persisted.example")
	gotIP, ok = store.GetByHost("persisted.example")
	require.True(t, ok)
	require.Equal(t, ip1, gotIP)

	// 4) Writing >= 256 entries triggers immediate async batch flush without waiting 1s.
	for i := range 140 {
		h := fmt.Sprintf("burst-%03d.example", i)
		addr := netip.AddrFrom4([4]byte{198, 18, 1, byte(i + 1)})
		store.PutByHost(h, addr)
		store.PutByIP(addr, h)
	}
	require.Eventually(t, func() bool {
		var flushed bool
		_ = cf.DB.View(func(tx *bbolt.Tx) error {
			if b := tx.Bucket(bucketFakeip); b != nil && b.Get([]byte("burst-120.example")) != nil {
				flushed = true
			}
			return nil
		})
		return flushed
	}, 750*time.Millisecond, 10*time.Millisecond, "256-entry batch threshold should flush immediately without waiting 1s")

	// 5) Write one final un-flushed entry and Close() -> must flush synchronously before closing DB.
	finalIP := netip.MustParseAddr("198.18.9.9")
	store.PutByHost("on-close.example", finalIP)
	store.PutByIP(finalIP, "on-close.example")
	require.NoError(t, cf.Close())

	reopenedDB, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second, NoStatistics: true})
	require.NoError(t, err)
	defer reopenedDB.Close()
	reopened := (&CacheFile{DB: reopenedDB}).FakeIpStore()

	gotFinalIP, ok := reopened.GetByHost("on-close.example")
	require.True(t, ok)
	require.Equal(t, finalIP, gotFinalIP)
	gotFinalHost, ok := reopened.GetByIP(finalIP)
	require.True(t, ok)
	require.Equal(t, "on-close.example", gotFinalHost)
}

func TestFakeIPWriteBehindTimerAndFlushFakeIPClear(t *testing.T) {
	cf, _ := openTestCacheFile(t)
	store := cf.FakeIpStore()

	ip := netip.MustParseAddr("198.18.0.10")
	store.PutByHost("timer.example", ip)
	store.PutByIP(ip, "timer.example")

	// Wait for the 1s coalescing AfterFunc timer to commit automatically.
	require.Eventually(t, func() bool {
		var onDisk bool
		_ = cf.DB.View(func(tx *bbolt.Tx) error {
			if b := tx.Bucket(bucketFakeip); b != nil && b.Get([]byte("timer.example")) != nil {
				onDisk = true
			}
			return nil
		})
		return onDisk
	}, 2500*time.Millisecond, 25*time.Millisecond)

	// Verify idle state after timer fires: timer disarmed and worker stopped (0 Hz).
	// The database commit becomes visible before the worker marks itself stopped,
	// so wait (bounded) for that worker to finish instead of sampling it immediately.
	require.Eventually(t, func() bool {
		cf.fakeipMu.Lock()
		defer cf.fakeipMu.Unlock()
		return !cf.fakeipFlushRunning
	}, 2500*time.Millisecond, 10*time.Millisecond, "FakeIP flush worker should stop after committing")
	cf.fakeipMu.Lock()
	armed := cf.fakeipTimerArmed
	running := cf.fakeipFlushRunning
	pending := cf.fakeipPendingCount
	cf.fakeipMu.Unlock()
	require.False(t, armed)
	require.False(t, running)
	require.Zero(t, pending)

	// Queue another pending entry and call FlushFakeIP() -> both pending and disk bucket cleared.
	ipNext := netip.MustParseAddr("198.18.0.11")
	store.PutByHost("wiped.example", ipNext)
	require.NoError(t, store.FlushFakeIP())

	_, ok := store.GetByHost("timer.example")
	require.False(t, ok)
	_, ok = store.GetByHost("wiped.example")
	require.False(t, ok)
}

func TestFakeIPDelByIPBijectionAcrossSplitFlushBatches(t *testing.T) {
	cf, _ := openTestCacheFile(t)
	store := cf.FakeIpStore()

	ip1 := netip.MustParseAddr("198.18.0.21")
	ip2 := netip.MustParseAddr("198.18.0.22")

	// Case (a): PutByIP(ip1, host) already flushed to bbolt while PutByHost(host, ip1)
	// sits in fakeipPending; DelByIP(ip1) must tombstone host too!
	store.PutByIP(ip1, "split.example")
	require.NoError(t, cf.FlushFakeIPPending())
	store.PutByHost("split.example", ip1)

	store.DelByIP(ip1)
	_, ok := store.GetByHost("split.example")
	require.False(t, ok, "DelByIP must tombstone pending host when pending host still maps to ip1")
	_, ok = store.GetByIP(ip1)
	require.False(t, ok)

	// Case (b): ip1 -> oldHost is in fakeipFlushing while oldHost -> ip2 was already
	// reassigned in fakeipPending; DelByIP(ip1) must NOT clobber oldHost -> ip2!
	commitEntered := make(chan struct{})
	releaseCommit := make(chan struct{})
	cf.fakeipCommitHook = func(fn func() error) error {
		close(commitEntered)
		<-releaseCommit
		return fn()
	}

	store.PutByIP(ip1, "reassigned.example")
	store.PutByHost("reassigned.example", ip1)
	flushDone := make(chan error, 1)
	go func() {
		flushDone <- cf.FlushFakeIPPending()
	}()
	<-commitEntered

	// While ip1 -> reassigned.example is pinned in fakeipFlushing:
	// 1. Reassign reassigned.example -> ip2 in fakeipPending.
	// 2. Call DelByIP(ip1).
	store.PutByHost("reassigned.example", ip2)
	store.PutByIP(ip2, "reassigned.example")
	store.DelByIP(ip1)

	gotIP, ok := store.GetByHost("reassigned.example")
	require.True(t, ok, "DelByIP(ip1) must not tombstone reassigned.example -> ip2")
	require.Equal(t, ip2, gotIP)
	_, ok = store.GetByIP(ip1)
	require.False(t, ok)

	close(releaseCommit)
	require.NoError(t, <-flushDone)
	cf.fakeipCommitHook = nil
	require.NoError(t, cf.FlushFakeIPPending())

	gotIP, ok = store.GetByHost("reassigned.example")
	require.True(t, ok)
	require.Equal(t, ip2, gotIP)
	_, ok = store.GetByIP(ip1)
	require.False(t, ok)
}

func TestFakeIPTransientCommitErrorRecoveryAndCloseFinalDrain(t *testing.T) {
	cf, dbPath := openTestCacheFile(t)
	store := cf.FakeIpStore()

	var failCommits atomic.Bool
	failCommits.Store(true)
	cf.fakeipCommitHook = func(fn func() error) error {
		if failCommits.Load() {
			return errors.New("simulated transient ENOSPC")
		}
		return fn()
	}

	ip1 := netip.MustParseAddr("198.18.2.1")
	ip2 := netip.MustParseAddr("198.18.2.2")
	ipNew := netip.MustParseAddr("198.18.2.99")

	store.PutByHost("keep.example", ip1)
	store.PutByIP(ip1, "keep.example")
	store.PutByHost("overwrite.example", ip2)
	store.PutByIP(ip2, "overwrite.example")

	// Transient failure during FlushFakeIPPending must restore entries to pending
	// without losing in-memory read availability.
	err := cf.FlushFakeIPPending()
	require.Error(t, err)

	gotIP, ok := store.GetByHost("keep.example")
	require.True(t, ok, "transient bbolt error must retain entry in fakeipPending")
	require.Equal(t, ip1, gotIP)

	// Overwrite one key while transient error clears, then verify retry persists both!
	store.PutByHost("overwrite.example", ipNew)
	failCommits.Store(false)

	require.Eventually(t, func() bool {
		var persisted bool
		_ = cf.DB.View(func(tx *bbolt.Tx) error {
			if b := tx.Bucket(bucketFakeip); b != nil {
				if v := b.Get([]byte("overwrite.example")); len(v) > 0 {
					addr, ok := netip.AddrFromSlice(v)
					persisted = ok && addr == ipNew && b.Get([]byte("keep.example")) != nil
				}
			}
			return nil
		})
		return persisted
	}, 2500*time.Millisecond, 25*time.Millisecond, "re-armed retry timer must commit restored + newer entries")

	// Hammer concurrent writes while calling Close() and prove every entry admitted
	// before fakeipClosed = true is atomically drained to bbolt before DB.Close().
	var admitted sync.Map
	var wg sync.WaitGroup
	for w := range 4 {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				host := fmt.Sprintf("close-race-%d-%d.example", w, i)
				addr := netip.AddrFrom4([4]byte{198, 18, byte(10 + w), byte(i + 1)})
				cf.fakeipMu.Lock()
				if !cf.fakeipClosed {
					cf.putFakeipEntryLocked(string(bucketFakeip), host, fakeipOverlayEntry{val: addr.AsSlice()})
					admitted.Store(host, addr)
				}
				cf.fakeipMu.Unlock()
			}
		}()
	}
	time.Sleep(100 * time.Microsecond)
	require.NoError(t, cf.Close())
	wg.Wait()

	reopenedDB, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second, NoStatistics: true})
	require.NoError(t, err)
	defer reopenedDB.Close()
	reopened := (&CacheFile{DB: reopenedDB}).FakeIpStore()

	admitted.Range(func(k, v any) bool {
		host := k.(string)
		want := v.(netip.Addr)
		got, exists := reopened.GetByHost(host)
		require.True(t, exists, "admitted pre-Close key %s was dropped", host)
		require.Equal(t, want, got)
		return true
	})
}

func BenchmarkFakeIPWriteBehindPutAndGet(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "bench-cache.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second, NoStatistics: true})
	if err != nil {
		b.Fatal(err)
	}
	cf := &CacheFile{DB: db}
	defer cf.Close()
	store := cf.FakeIpStore()
	ip := netip.MustParseAddr("198.18.42.42")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.PutByHost("bench.claude.ai", ip)
		store.PutByIP(ip, "bench.claude.ai")
		_, _ = store.GetByHost("bench.claude.ai")
	}
}
