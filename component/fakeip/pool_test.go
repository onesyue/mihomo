package fakeip

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"

	"github.com/metacubex/bbolt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createPools(options Options) ([]*Pool, string, error) {
	pool, err := New(options)
	if err != nil {
		return nil, "", err
	}
	filePool, tempfile, err := createCachefileStore(options)
	if err != nil {
		return nil, "", err
	}

	return []*Pool{pool, filePool}, tempfile, nil
}

func createCachefileStore(options Options) (*Pool, string, error) {
	pool, err := New(options)
	if err != nil {
		return nil, "", err
	}
	f, err := os.CreateTemp("", "mihomo")
	if err != nil {
		return nil, "", err
	}

	db, err := bbolt.Open(f.Name(), 0o666, &bbolt.Options{Timeout: time.Second, NoStatistics: true})
	if err != nil {
		return nil, "", err
	}

	pool.store = newCachefileStore(&cachefile.CacheFile{DB: db}, options.IPNet)
	return pool, f.Name(), nil
}

func TestPool_Basic(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.0/28")
	pools, tempfile, err := createPools(Options{
		IPNet: ipnet,
		Size:  10,
	})
	assert.Nil(t, err)
	defer os.Remove(tempfile)

	for _, pool := range pools {
		first := pool.Lookup("foo.com")
		last := pool.Lookup("bar.com")
		bar, exist := pool.LookBack(last)

		assert.Equal(t, first, netip.AddrFrom4([4]byte{192, 168, 0, 4}))
		assert.Equal(t, pool.Lookup("foo.com"), netip.AddrFrom4([4]byte{192, 168, 0, 4}))
		assert.Equal(t, last, netip.AddrFrom4([4]byte{192, 168, 0, 5}))
		assert.True(t, exist)
		assert.Equal(t, bar, "bar.com")
		assert.Equal(t, pool.Gateway(), netip.AddrFrom4([4]byte{192, 168, 0, 1}))
		assert.Equal(t, pool.Broadcast(), netip.AddrFrom4([4]byte{192, 168, 0, 15}))
		assert.Equal(t, pool.IPNet().String(), ipnet.String())
		assert.True(t, pool.Exist(netip.AddrFrom4([4]byte{192, 168, 0, 5})))
		assert.False(t, pool.Exist(netip.AddrFrom4([4]byte{192, 168, 0, 6})))
		assert.False(t, pool.Exist(netip.MustParseAddr("::1")))
	}
}

func TestPool_BasicV6(t *testing.T) {
	ipnet := netip.MustParsePrefix("2001:4860:4860::8888/118")
	pools, tempfile, err := createPools(Options{
		IPNet: ipnet,
		Size:  10,
	})
	assert.Nil(t, err)
	defer os.Remove(tempfile)

	for _, pool := range pools {
		first := pool.Lookup("foo.com")
		last := pool.Lookup("bar.com")
		bar, exist := pool.LookBack(last)

		assert.Equal(t, first, netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8804"))
		assert.Equal(t, pool.Lookup("foo.com"), netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8804"))
		assert.Equal(t, last, netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8805"))
		assert.True(t, exist)
		assert.Equal(t, bar, "bar.com")
		assert.Equal(t, pool.Gateway(), netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8801"))
		assert.Equal(t, pool.Broadcast(), netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8bff"))
		assert.Equal(t, pool.IPNet().String(), ipnet.String())
		assert.True(t, pool.Exist(netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8805")))
		assert.False(t, pool.Exist(netip.MustParseAddr("2001:4860:4860:0000:0000:0000:0000:8806")))
		assert.False(t, pool.Exist(netip.MustParseAddr("127.0.0.1")))
	}
}

func TestPool_Case_Insensitive(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/29")
	pools, tempfile, err := createPools(Options{
		IPNet: ipnet,
		Size:  10,
	})
	assert.Nil(t, err)
	defer os.Remove(tempfile)

	for _, pool := range pools {
		first := pool.Lookup("foo.com")
		last := pool.Lookup("Foo.Com")
		foo, exist := pool.LookBack(last)

		assert.Equal(t, first, pool.Lookup("Foo.Com"))
		assert.Equal(t, pool.Lookup("fOo.cOM"), first)
		assert.True(t, exist)
		assert.Equal(t, foo, "foo.com")
	}
}

func TestPool_CycleUsed(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.16/28")
	pools, tempfile, err := createPools(Options{
		IPNet: ipnet,
		Size:  10,
	})
	assert.Nil(t, err)
	defer os.Remove(tempfile)

	for _, pool := range pools {
		foo := pool.Lookup("foo.com")
		bar := pool.Lookup("bar.com")
		for i := 0; i < 9; i++ {
			pool.Lookup(fmt.Sprintf("%d.com", i))
		}
		baz := pool.Lookup("baz.com")
		next := pool.Lookup("foo.com")
		assert.Equal(t, foo, baz)
		assert.Equal(t, next, bar)
	}
}

func TestPool_MaxCacheSize(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/24")
	pool, _ := New(Options{
		IPNet: ipnet,
		Size:  2,
	})

	first := pool.Lookup("foo.com")
	pool.Lookup("bar.com")
	pool.Lookup("baz.com")
	next := pool.Lookup("foo.com")

	assert.NotEqual(t, first, next)
}

func TestPool_DoubleMapping(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/24")
	pool, _ := New(Options{
		IPNet: ipnet,
		Size:  2,
	})

	// fill cache
	fooIP := pool.Lookup("foo.com")
	bazIP := pool.Lookup("baz.com")

	// make foo.com hot
	pool.Lookup("foo.com")

	// should drop baz.com
	barIP := pool.Lookup("bar.com")

	_, fooExist := pool.LookBack(fooIP)
	_, bazExist := pool.LookBack(bazIP)
	_, barExist := pool.LookBack(barIP)

	newBazIP := pool.Lookup("baz.com")

	assert.True(t, fooExist)
	assert.False(t, bazExist)
	assert.True(t, barExist)

	assert.NotEqual(t, bazIP, newBazIP)
}

func TestPool_Clone(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/24")
	pool, _ := New(Options{
		IPNet: ipnet,
		Size:  2,
	})

	first := pool.Lookup("foo.com")
	last := pool.Lookup("bar.com")
	assert.Equal(t, first, netip.AddrFrom4([4]byte{192, 168, 0, 4}))
	assert.Equal(t, last, netip.AddrFrom4([4]byte{192, 168, 0, 5}))

	newPool, _ := New(Options{
		IPNet: ipnet,
		Size:  2,
	})
	newPool.CloneFrom(pool)
	_, firstExist := newPool.LookBack(first)
	_, lastExist := newPool.LookBack(last)
	assert.True(t, firstExist)
	assert.True(t, lastExist)
}

func TestPool_CloneKeepsAllocationState(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/24")
	pool, _ := New(Options{
		IPNet: ipnet,
		Size:  10,
	})

	foo := pool.Lookup("foo.com")
	bar := pool.Lookup("bar.com")

	newPool, _ := New(Options{
		IPNet: ipnet,
		Size:  10,
	})
	newPool.CloneFrom(pool)

	// a fresh allocation must not overwrite the retained mappings
	baz := newPool.Lookup("baz.com")
	assert.NotEqual(t, foo, baz)
	assert.NotEqual(t, bar, baz)
	assert.Equal(t, foo, newPool.Lookup("foo.com"))
	assert.Equal(t, bar, newPool.Lookup("bar.com"))
	host, ok := newPool.LookBack(foo)
	assert.True(t, ok)
	assert.Equal(t, "foo.com", host)
}

func TestPool_CloneFromSelf(t *testing.T) {
	pool, err := New(Options{IPNet: netip.MustParsePrefix("198.18.0.0/24"), Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	ip := pool.Lookup("example.invalid")
	done := make(chan struct{})
	go func() {
		pool.CloneFrom(pool)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cloning a pool to itself deadlocked")
	}
	assert.Equal(t, ip, pool.Lookup("example.invalid"))
}

func TestPool_Error(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/31")
	_, err := New(Options{
		IPNet: ipnet,
		Size:  10,
	})

	assert.Error(t, err)
}

func TestPool_FlushFileCache(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/28")
	pools, tempfile, err := createPools(Options{
		IPNet: ipnet,
		Size:  10,
	})
	assert.Nil(t, err)
	defer os.Remove(tempfile)

	for _, pool := range pools {
		foo := pool.Lookup("foo.com")
		bar := pool.Lookup("baz.com")
		bax := pool.Lookup("baz.com")
		fox := pool.Lookup("foo.com")

		err = pool.FlushFakeIP()
		assert.Nil(t, err)

		next := pool.Lookup("baz.com")
		baz := pool.Lookup("foo.com")
		nero := pool.Lookup("foo.com")

		assert.Equal(t, foo, fox)
		assert.Equal(t, foo, next)
		assert.NotEqual(t, foo, baz)
		assert.Equal(t, bar, bax)
		assert.Equal(t, bar, baz)
		assert.NotEqual(t, bar, next)
		assert.Equal(t, baz, nero)
	}
}

func TestPool_FlushMemoryCache(t *testing.T) {
	ipnet := netip.MustParsePrefix("192.168.0.1/28")
	pool, _ := New(Options{
		IPNet: ipnet,
		Size:  10,
	})

	foo := pool.Lookup("foo.com")
	bar := pool.Lookup("baz.com")
	bax := pool.Lookup("baz.com")
	fox := pool.Lookup("foo.com")

	err := pool.FlushFakeIP()
	assert.Nil(t, err)

	next := pool.Lookup("baz.com")
	baz := pool.Lookup("foo.com")
	nero := pool.Lookup("foo.com")

	assert.Equal(t, foo, fox)
	assert.Equal(t, foo, next)
	assert.NotEqual(t, foo, baz)
	assert.Equal(t, bar, bax)
	assert.Equal(t, bar, baz)
	assert.NotEqual(t, bar, next)
	assert.Equal(t, baz, nero)
}

func TestPool_ConcurrentLookupLookBackFlushAndStoreState(t *testing.T) {
	ipnet := netip.MustParsePrefix("198.18.0.0/24")

	memPool, err := New(Options{
		IPNet: ipnet,
		Size:  128,
	})
	require.NoError(t, err)

	filePool, err := New(Options{
		IPNet: ipnet,
		Size:  128,
	})
	require.NoError(t, err)
	tempDBFile, err := os.CreateTemp(t.TempDir(), "fakeip-concurrent-*.db")
	require.NoError(t, err)
	require.NoError(t, tempDBFile.Close())
	db, err := bbolt.Open(tempDBFile.Name(), 0o600, &bbolt.Options{
		Timeout:      time.Second,
		NoStatistics: true,
	})
	require.NoError(t, err)
	db.MaxBatchDelay = 100 * time.Microsecond
	t.Cleanup(func() { _ = db.Close() })
	filePool.store = newCachefileStore(&cachefile.CacheFile{DB: db}, ipnet)

	runStorm := func(t *testing.T, pool *Pool, workers, iters int) {
		t.Helper()
		var wg sync.WaitGroup

		// Workers hammering Lookup + LookBack + Exist.
		for w := 0; w < workers; w++ {
			w := w
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < iters; i++ {
					host := fmt.Sprintf("Host-%d-%d.Example.COM", w, i%24)
					ip := pool.Lookup(host)
					require.True(t, ipnet.Contains(ip))
					require.NotEqual(t, pool.Gateway(), ip)
					require.NotEqual(t, pool.Broadcast(), ip)

					if gotHost, ok := pool.LookBack(ip); ok {
						require.True(t, strings.HasSuffix(gotHost, ".example.com"))
						require.Equal(t, strings.ToLower(gotHost), gotHost)
					}
					_ = pool.Exist(ip)
				}
			}()
		}

		// Concurrent FlushFakeIP worker.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters/4; i++ {
				require.NoError(t, pool.FlushFakeIP())
			}
		}()

		// Concurrent StoreState worker.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters/2; i++ {
				pool.StoreState()
			}
		}()

		wg.Wait()

		// After the flush storm settles, flush once cleanly and verify concurrent
		// Lookup + LookBack + StoreState maintains strict bidirectional bijection.
		require.NoError(t, pool.FlushFakeIP())
		const distinctHosts = 64
		assigned := make([]netip.Addr, distinctHosts)
		var verifyWG sync.WaitGroup
		for i := 0; i < distinctHosts; i++ {
			i := i
			verifyWG.Add(1)
			go func() {
				defer verifyWG.Done()
				host := fmt.Sprintf("Verify-%02d.Example.ORG", i)
				ip := pool.Lookup(host)
				assigned[i] = ip
				pool.StoreState()
				gotHost, ok := pool.LookBack(ip)
				require.True(t, ok)
				require.Equal(t, strings.ToLower(host), gotHost)
			}()
		}
		verifyWG.Wait()

		seenIPs := make(map[netip.Addr]string, distinctHosts)
		for i, ip := range assigned {
			expectedHost := fmt.Sprintf("verify-%02d.example.org", i)
			prevHost, dup := seenIPs[ip]
			require.False(t, dup, "IP %s collided between %s and %s", ip, prevHost, expectedHost)
			seenIPs[ip] = expectedHost

			require.Equal(t, ip, pool.Lookup(expectedHost))
			gotHost, ok := pool.LookBack(ip)
			require.True(t, ok)
			require.Equal(t, expectedHost, gotHost)
		}
	}

	t.Run("memoryStore", func(t *testing.T) {
		runStorm(t, memPool, 8, 200)
	})
	t.Run("cachefileStore", func(t *testing.T) {
		runStorm(t, filePool, 4, 40)
	})
}
