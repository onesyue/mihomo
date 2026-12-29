package cachefile

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/profile"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

var (
	initOnce        sync.Once
	fileMode        os.FileMode = 0o666
	defaultCache    *CacheFile
	defaultCachePtr atomic.Pointer[CacheFile]

	bucketSelected         = []byte("selected")
	bucketFakeip           = []byte("fakeip")
	bucketFakeip6          = []byte("fakeip6")
	bucketETag             = []byte("etag")
	bucketSubscriptionInfo = []byte("subscriptioninfo")
	bucketStorage          = []byte("storage")
)

// CacheFile store and update the cache file
type CacheFile struct {
	DB *bbolt.DB

	// Read-through / write-behind coalesced Fake-IP overlay.
	// Lock order: fakeipFlushMu -> fakeipMu (fakeipMu is never held during bbolt I/O).
	fakeipFlushMu      sync.Mutex
	fakeipMu           sync.Mutex
	fakeipPending      map[string]map[string]fakeipOverlayEntry
	fakeipFlushing     map[string]map[string]fakeipOverlayEntry
	fakeipPendingCount int
	fakeipFlushTimer   *time.Timer
	fakeipTimerArmed   bool
	fakeipFlushRunning bool
	fakeipClosed       bool
	fakeipCommitHook   func(func() error) error
}

func (c *CacheFile) SetSelected(group, selected string) {
	if !profile.StoreSelected.Load() {
		return
	} else if c.DB == nil {
		return
	}

	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(bucketSelected)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(group), []byte(selected))
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
		return
	}
}

func (c *CacheFile) SelectedMap() map[string]string {
	if !profile.StoreSelected.Load() {
		return nil
	} else if c.DB == nil {
		return nil
	}

	mapping := map[string]string{}
	c.DB.View(func(t *bbolt.Tx) error {
		bucket := t.Bucket(bucketSelected)
		if bucket == nil {
			return nil
		}

		c := bucket.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			mapping[string(k)] = string(v)
		}
		return nil
	})
	return mapping
}

func (c *CacheFile) Close() error {
	if c == nil || c.DB == nil {
		return nil
	}

	c.fakeipFlushMu.Lock()
	c.fakeipMu.Lock()
	c.fakeipClosed = true
	if c.fakeipFlushTimer != nil {
		c.fakeipFlushTimer.Stop()
	}
	c.fakeipTimerArmed = false
	snapshot := c.fakeipPending
	c.fakeipFlushing = snapshot
	c.fakeipPending = nil
	c.fakeipPendingCount = 0
	c.fakeipMu.Unlock()

	if len(snapshot) > 0 {
		if err := c.commitFakeipSnapshot(snapshot); err != nil && !isBboltNotOpenErr(err) {
			log.Warnln("[CacheFile] final fakeip flush on close to %s failed: %s", c.DB.Path(), err.Error())
		}
	}

	c.fakeipMu.Lock()
	c.fakeipFlushing = nil
	c.fakeipMu.Unlock()
	c.fakeipFlushMu.Unlock()

	return c.DB.Close()
}

func initCache() {
	options := bbolt.Options{Timeout: time.Second, NoStatistics: true}
	db, err := bbolt.Open(C.Path.Cache(), fileMode, &options)
	switch err {
	case bbolt.ErrInvalid, bbolt.ErrChecksum, bbolt.ErrVersionMismatch:
		if err = os.Remove(C.Path.Cache()); err != nil {
			log.Warnln("[CacheFile] remove invalid cache file error: %s", err.Error())
			break
		}
		log.Infoln("[CacheFile] remove invalid cache file and create new one")
		db, err = bbolt.Open(C.Path.Cache(), fileMode, &options)
	}
	if err != nil {
		log.Warnln("[CacheFile] can't open cache file: %s", err.Error())
	}

	defaultCache = &CacheFile{
		DB: db,
	}
	defaultCachePtr.Store(defaultCache)
}

// Cache return singleton of CacheFile
func Cache() *CacheFile {
	initOnce.Do(initCache)

	return defaultCache
}

// FlushDefaultFakeIPPending synchronously flushes pending Fake-IP mutations if
// the singleton CacheFile has already been initialized, without opening cache.db
// when persistence is unused.
func FlushDefaultFakeIPPending() error {
	if c := defaultCachePtr.Load(); c != nil {
		return c.FlushFakeIPPending()
	}
	return nil
}
