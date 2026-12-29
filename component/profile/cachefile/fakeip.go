package cachefile

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

const (
	fakeipFlushDelay          = time.Second
	fakeipFlushBatchThreshold = 256
)

type fakeipOverlayEntry struct {
	val     []byte
	deleted bool
}

type FakeIpStore struct {
	*CacheFile
	bucketName []byte
}

func (c *CacheFile) FakeIpStore() *FakeIpStore {
	return &FakeIpStore{c, bucketFakeip}
}

func (c *CacheFile) FakeIpStore6() *FakeIpStore {
	return &FakeIpStore{c, bucketFakeip6}
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return []byte{}
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func (c *CacheFile) putFakeipEntryLocked(bucketKey, key string, entry fakeipOverlayEntry) {
	if c.fakeipClosed {
		return
	}
	if c.fakeipPending == nil {
		c.fakeipPending = make(map[string]map[string]fakeipOverlayEntry, 2)
	}
	bm := c.fakeipPending[bucketKey]
	if bm == nil {
		bm = make(map[string]fakeipOverlayEntry, 32)
		c.fakeipPending[bucketKey] = bm
	}
	if _, existed := bm[key]; !existed {
		c.fakeipPendingCount++
	}
	bm[key] = entry
}

func (c *CacheFile) scheduleFakeipFlushLocked() {
	if c.fakeipClosed || c.fakeipPendingCount == 0 {
		return
	}
	if c.fakeipPendingCount >= fakeipFlushBatchThreshold {
		if c.fakeipFlushTimer != nil {
			c.fakeipFlushTimer.Stop()
		}
		c.fakeipTimerArmed = false
		if !c.fakeipFlushRunning {
			c.fakeipFlushRunning = true
			go c.runFakeipAsyncFlush()
		}
		return
	}
	// 0 Hz when idle: arm AfterFunc only when transitioning from clean to dirty.
	if !c.fakeipTimerArmed && !c.fakeipFlushRunning {
		c.fakeipTimerArmed = true
		c.fakeipFlushTimer = time.AfterFunc(fakeipFlushDelay, c.onFakeipFlushTimer)
	}
}

func (c *CacheFile) onFakeipFlushTimer() {
	c.fakeipMu.Lock()
	c.fakeipTimerArmed = false
	if c.fakeipClosed || c.fakeipPendingCount == 0 || c.fakeipFlushRunning {
		c.fakeipMu.Unlock()
		return
	}
	c.fakeipFlushRunning = true
	c.fakeipMu.Unlock()

	c.runFakeipAsyncFlush()
}

func isBboltNotOpenErr(err error) bool {
	return errors.Is(err, bbolt.ErrDatabaseNotOpen)
}

func (c *CacheFile) armFakeipRetryTimerLocked() {
	if c.fakeipClosed || c.fakeipPendingCount == 0 {
		return
	}
	if !c.fakeipTimerArmed && !c.fakeipFlushRunning {
		c.fakeipTimerArmed = true
		c.fakeipFlushTimer = time.AfterFunc(fakeipFlushDelay, c.onFakeipFlushTimer)
	}
}

func (c *CacheFile) restoreFailedFakeipSnapshotLocked(snapshot map[string]map[string]fakeipOverlayEntry) {
	if c.fakeipClosed || len(snapshot) == 0 {
		return
	}
	if c.fakeipPending == nil {
		c.fakeipPending = make(map[string]map[string]fakeipOverlayEntry, len(snapshot))
	}
	for bName, entries := range snapshot {
		if len(entries) == 0 {
			continue
		}
		bm := c.fakeipPending[bName]
		if bm == nil {
			bm = make(map[string]fakeipOverlayEntry, len(entries))
			c.fakeipPending[bName] = bm
		}
		for k, entry := range entries {
			if _, newerExists := bm[k]; !newerExists {
				bm[k] = entry
				c.fakeipPendingCount++
			}
		}
	}
}

func (c *CacheFile) runFakeipAsyncFlush() {
	for {
		err := c.flushFakeipBatchOnce()

		c.fakeipMu.Lock()
		if c.fakeipClosed || c.fakeipPendingCount == 0 {
			c.fakeipFlushRunning = false
			c.fakeipMu.Unlock()
			return
		}
		// Only immediately chain another batch when the previous commit succeeded;
		// on a transient disk error, back off to the 1s timer to avoid tight spinning.
		if err == nil && c.fakeipPendingCount >= fakeipFlushBatchThreshold {
			c.fakeipMu.Unlock()
			continue
		}
		c.fakeipFlushRunning = false
		c.armFakeipRetryTimerLocked()
		c.fakeipMu.Unlock()
		return
	}
}

func (c *CacheFile) flushFakeipBatchOnce() error {
	if c == nil || c.DB == nil {
		return nil
	}

	c.fakeipFlushMu.Lock()
	defer c.fakeipFlushMu.Unlock()

	c.fakeipMu.Lock()
	if c.fakeipClosed || c.fakeipPendingCount == 0 {
		c.fakeipMu.Unlock()
		return nil
	}
	snapshot := c.fakeipPending
	c.fakeipFlushing = snapshot
	c.fakeipPending = nil
	c.fakeipPendingCount = 0
	c.fakeipMu.Unlock()

	err := c.commitFakeipSnapshot(snapshot)

	c.fakeipMu.Lock()
	c.fakeipFlushing = nil
	if err != nil && !isBboltNotOpenErr(err) {
		c.restoreFailedFakeipSnapshotLocked(snapshot)
	}
	c.fakeipMu.Unlock()

	if err != nil && !isBboltNotOpenErr(err) {
		log.Warnln("[CacheFile] write fakeip batch to %s failed: %s", c.DB.Path(), err.Error())
	}
	return err
}

func (c *CacheFile) commitFakeipSnapshot(snapshot map[string]map[string]fakeipOverlayEntry) error {
	if len(snapshot) == 0 || c.DB == nil {
		return nil
	}

	bucketNames := make([]string, 0, len(snapshot))
	for bName, entries := range snapshot {
		if len(entries) > 0 {
			bucketNames = append(bucketNames, bName)
		}
	}
	if len(bucketNames) == 0 {
		return nil
	}
	slices.Sort(bucketNames)

	type sortedOp struct {
		key   []byte
		val   []byte
		isDel bool
	}
	type bucketBatch struct {
		name []byte
		ops  []sortedOp
	}

	batches := make([]bucketBatch, 0, len(bucketNames))
	for _, bName := range bucketNames {
		entries := snapshot[bName]
		ops := make([]sortedOp, 0, len(entries))
		for k, e := range entries {
			ops = append(ops, sortedOp{
				key:   []byte(k),
				val:   e.val,
				isDel: e.deleted,
			})
		}
		slices.SortFunc(ops, func(a, b sortedOp) int {
			return bytes.Compare(a.key, b.key)
		})
		batches = append(batches, bucketBatch{
			name: []byte(bName),
			ops:  ops,
		})
	}

	doUpdate := func() error {
		return c.DB.Update(func(t *bbolt.Tx) error {
			for _, batch := range batches {
				bucket := t.Bucket(batch.name)
				for _, op := range batch.ops {
					if op.isDel {
						if bucket != nil {
							if err := bucket.Delete(op.key); err != nil {
								return err
							}
						}
						continue
					}
					if bucket == nil {
						var err error
						bucket, err = t.CreateBucketIfNotExists(batch.name)
						if err != nil {
							return err
						}
					}
					if err := bucket.Put(op.key, op.val); err != nil {
						return err
					}
				}
			}
			return nil
		})
	}
	if c.fakeipCommitHook != nil {
		return c.fakeipCommitHook(doUpdate)
	}
	return doUpdate()
}

// FlushFakeIPPending synchronously commits all currently pending Fake-IP
// write-behind mutations in a single bbolt Update transaction.
func (c *CacheFile) FlushFakeIPPending() error {
	if c == nil || c.DB == nil {
		return nil
	}

	c.fakeipFlushMu.Lock()
	defer c.fakeipFlushMu.Unlock()

	c.fakeipMu.Lock()
	if c.fakeipFlushTimer != nil {
		c.fakeipFlushTimer.Stop()
	}
	c.fakeipTimerArmed = false
	if c.fakeipClosed || c.fakeipPendingCount == 0 {
		c.fakeipMu.Unlock()
		return nil
	}
	snapshot := c.fakeipPending
	c.fakeipFlushing = snapshot
	c.fakeipPending = nil
	c.fakeipPendingCount = 0
	c.fakeipMu.Unlock()

	err := c.commitFakeipSnapshot(snapshot)

	c.fakeipMu.Lock()
	c.fakeipFlushing = nil
	if err != nil && !isBboltNotOpenErr(err) {
		c.restoreFailedFakeipSnapshotLocked(snapshot)
		c.armFakeipRetryTimerLocked()
	} else {
		// If concurrent writers appended new entries while DB.Update ran, ensure
		// they remain scheduled without starving FlushFakeIPPending callers.
		c.scheduleFakeipFlushLocked()
	}
	c.fakeipMu.Unlock()

	if err != nil && !isBboltNotOpenErr(err) {
		log.Warnln("[CacheFile] flush fakeip pending to %s failed: %s", c.DB.Path(), err.Error())
		return err
	}
	return nil
}

// PutFakeip records a Fake-IP key/value mutation in the write-behind overlay.
func (c *CacheFile) PutFakeip(bucketName, key, val []byte) {
	if c == nil || c.DB == nil || len(bucketName) == 0 || len(key) == 0 {
		return
	}
	c.putFakeipStringKey(string(bucketName), string(key), cloneBytes(val))
}

func (c *CacheFile) putFakeipStringKey(bucketKey, key string, clonedVal []byte) {
	c.fakeipMu.Lock()
	c.putFakeipEntryLocked(bucketKey, key, fakeipOverlayEntry{val: clonedVal})
	c.scheduleFakeipFlushLocked()
	c.fakeipMu.Unlock()
}

// GetFakeip performs a linearizable read-through lookup checking pending and
// in-flight flushing overlays before falling back to a read-only bbolt View.
func (c *CacheFile) GetFakeip(bucketName, key []byte) []byte {
	if c == nil || c.DB == nil || len(bucketName) == 0 || len(key) == 0 {
		return nil
	}
	v, ok := c.getFakeipByKey(bucketName, string(key))
	if !ok {
		return nil
	}
	return v
}

func (c *CacheFile) lookupFakeipOverlayLocked(bucketKey, key string) (val []byte, hit bool, deleted bool) {
	if c.fakeipPending != nil {
		if bm := c.fakeipPending[bucketKey]; bm != nil {
			if entry, ok := bm[key]; ok {
				if entry.deleted {
					return nil, true, true
				}
				return cloneBytes(entry.val), true, false
			}
		}
	}
	if c.fakeipFlushing != nil {
		if bm := c.fakeipFlushing[bucketKey]; bm != nil {
			if entry, ok := bm[key]; ok {
				if entry.deleted {
					return nil, true, true
				}
				return cloneBytes(entry.val), true, false
			}
		}
	}
	return nil, false, false
}

func (c *CacheFile) getFakeipByKey(bucketName []byte, key string) ([]byte, bool) {
	bucketKey := string(bucketName)

	c.fakeipMu.Lock()
	val, hit, deleted := c.lookupFakeipOverlayLocked(bucketKey, key)
	c.fakeipMu.Unlock()
	if hit {
		if deleted {
			return nil, false
		}
		return val, true
	}

	var diskVal []byte
	_ = c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(bucketName); bucket != nil {
			if v := bucket.Get([]byte(key)); v != nil {
				diskVal = cloneBytes(v)
			}
		}
		return nil
	})
	if diskVal == nil {
		return nil, false
	}
	return diskVal, true
}

func (c *FakeIpStore) GetByHost(host string) (ip netip.Addr, exist bool) {
	if c == nil || c.CacheFile == nil || c.DB == nil {
		return
	}
	v, ok := c.getFakeipByKey(c.bucketName, host)
	if !ok {
		return netip.Addr{}, false
	}
	return netip.AddrFromSlice(v)
}

func (c *FakeIpStore) PutByHost(host string, ip netip.Addr) {
	if c == nil || c.CacheFile == nil || c.DB == nil {
		return
	}
	c.putFakeipStringKey(string(c.bucketName), host, ip.AsSlice())
}

func (c *FakeIpStore) GetByIP(ip netip.Addr) (host string, exist bool) {
	if c == nil || c.CacheFile == nil || c.DB == nil {
		return
	}
	addrBytes := ip.AsSlice()
	if len(addrBytes) == 0 {
		return "", false
	}
	v, ok := c.getFakeipByKey(c.bucketName, string(addrBytes))
	if !ok {
		return "", false
	}
	return string(v), true
}

func (c *FakeIpStore) PutByIP(ip netip.Addr, host string) {
	if c == nil || c.CacheFile == nil || c.DB == nil {
		return
	}
	addrBytes := ip.AsSlice()
	if len(addrBytes) == 0 {
		return
	}
	c.putFakeipStringKey(string(c.bucketName), string(addrBytes), []byte(host))
}

func (c *CacheFile) shouldTombstoneHostLocked(bucketKey, host string, addrBytes []byte) bool {
	if host == "" {
		return false
	}
	hostVal, hostHit, hostDel := c.lookupFakeipOverlayLocked(bucketKey, host)
	return !hostHit || (!hostDel && bytes.Equal(hostVal, addrBytes))
}

func (c *FakeIpStore) DelByIP(ip netip.Addr) {
	if c == nil || c.CacheFile == nil || c.DB == nil {
		return
	}
	addrBytes := ip.AsSlice()
	if len(addrBytes) == 0 {
		return
	}
	bucketKey := string(c.bucketName)
	addrKey := string(addrBytes)

	c.fakeipMu.Lock()
	val, hit, deleted := c.lookupFakeipOverlayLocked(bucketKey, addrKey)
	if hit {
		c.putFakeipEntryLocked(bucketKey, addrKey, fakeipOverlayEntry{deleted: true})
		if !deleted && len(val) > 0 {
			host := string(val)
			if c.shouldTombstoneHostLocked(bucketKey, host, addrBytes) {
				c.putFakeipEntryLocked(bucketKey, host, fakeipOverlayEntry{deleted: true})
			}
		}
		c.scheduleFakeipFlushLocked()
		c.fakeipMu.Unlock()
		return
	}
	c.fakeipMu.Unlock()

	// Cold eviction path: ip is not in pending/flushing overlays, so inspect the
	// read-only mmap view without holding fakeipMu to resolve any persisted host.
	var diskHost string
	_ = c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(c.bucketName); bucket != nil {
			if v := bucket.Get(addrBytes); len(v) > 0 {
				diskHost = string(v)
			}
		}
		return nil
	})

	c.fakeipMu.Lock()
	// Re-check overlay in case a concurrent writer mutated addrKey while unlocked.
	if curVal, curHit, curDeleted := c.lookupFakeipOverlayLocked(bucketKey, addrKey); curHit {
		c.putFakeipEntryLocked(bucketKey, addrKey, fakeipOverlayEntry{deleted: true})
		if !curDeleted && len(curVal) > 0 {
			host := string(curVal)
			if c.shouldTombstoneHostLocked(bucketKey, host, addrBytes) {
				c.putFakeipEntryLocked(bucketKey, host, fakeipOverlayEntry{deleted: true})
			}
		}
	} else {
		c.putFakeipEntryLocked(bucketKey, addrKey, fakeipOverlayEntry{deleted: true})
		if c.shouldTombstoneHostLocked(bucketKey, diskHost, addrBytes) {
			c.putFakeipEntryLocked(bucketKey, diskHost, fakeipOverlayEntry{deleted: true})
		}
	}
	c.scheduleFakeipFlushLocked()
	c.fakeipMu.Unlock()
}

func (c *FakeIpStore) FlushFakeIP() error {
	if c == nil || c.CacheFile == nil || c.DB == nil {
		return nil
	}
	if err := c.FlushFakeIPPending(); err != nil {
		return err
	}

	bucketKey := string(c.bucketName)
	c.fakeipFlushMu.Lock()
	defer c.fakeipFlushMu.Unlock()

	c.fakeipMu.Lock()
	if c.fakeipPending != nil {
		if bm := c.fakeipPending[bucketKey]; len(bm) > 0 {
			c.fakeipPendingCount -= len(bm)
			if c.fakeipPendingCount < 0 {
				c.fakeipPendingCount = 0
			}
			delete(c.fakeipPending, bucketKey)
		}
	}
	if c.fakeipPendingCount == 0 && c.fakeipFlushTimer != nil {
		c.fakeipFlushTimer.Stop()
		c.fakeipTimerArmed = false
	}
	c.fakeipMu.Unlock()

	return c.DB.Update(func(t *bbolt.Tx) error {
		bucket := t.Bucket(c.bucketName)
		if bucket == nil {
			return nil
		}
		return t.DeleteBucket(c.bucketName)
	})
}
