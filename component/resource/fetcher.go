package resource

import (
	"context"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/slowdown"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/fswatch"
	"github.com/samber/lo"
)

const (
	initialRemoteFetchTimeout = 2500 * time.Millisecond
	defaultMinRetryBackoff    = 10 * time.Second
	defaultMaxRetryBackoff    = 5 * time.Minute
)

type Parser[V any] func([]byte) (V, error)
type BundleFile func() (fs.File, error)

type Fetcher[V any] struct {
	ctx                  context.Context
	ctxCancel            context.CancelFunc
	resourceType         string
	name                 string
	vehicle              P.Vehicle
	bundleFile           BundleFile
	metaMu               sync.RWMutex
	updatedAt            time.Time
	hash                 utils.HashType
	parser               Parser[V]
	interval             time.Duration
	initialRemoteTimeout time.Duration
	onUpdate             func(V)
	watcher              *fswatch.Watcher
	loadBufMutex         sync.Mutex
	backoff              slowdown.Backoff
}

func (f *Fetcher[V]) Name() string {
	return f.name
}

func (f *Fetcher[V]) Vehicle() P.Vehicle {
	return f.vehicle
}

func (f *Fetcher[V]) VehicleType() P.VehicleType {
	return f.vehicle.Type()
}

func (f *Fetcher[V]) UpdatedAt() time.Time {
	f.metaMu.RLock()
	t := f.updatedAt
	f.metaMu.RUnlock()
	return t
}

func (f *Fetcher[V]) setUpdatedAt(t time.Time) {
	f.metaMu.Lock()
	f.updatedAt = t
	f.metaMu.Unlock()
}

func (f *Fetcher[V]) getHash() utils.HashType {
	f.metaMu.RLock()
	h := f.hash
	f.metaMu.RUnlock()
	return h
}

func (f *Fetcher[V]) setMeta(updatedAt time.Time, hash utils.HashType) {
	f.metaMu.Lock()
	f.updatedAt = updatedAt
	f.hash = hash
	f.metaMu.Unlock()
}

func (f *Fetcher[V]) effectiveInitialRemoteTimeout() time.Duration {
	if f.initialRemoteTimeout > 0 {
		return f.initialRemoteTimeout
	}
	return initialRemoteFetchTimeout
}

func (f *Fetcher[V]) Initial() (V, error) {
	if stat, fErr := os.Stat(f.vehicle.Path()); fErr == nil {
		// local file exists, use it first
		if buf, rErr := os.ReadFile(f.vehicle.Path()); rErr == nil {
			modTime := stat.ModTime()
			contents, _, err := f.loadBuf(buf, utils.MakeHash(buf), false)
			f.setUpdatedAt(modTime) // reset updatedAt to file's modTime

			if err == nil {
				err = f.startPullLoop(f.interval > 0 && time.Since(modTime) > f.interval)
				if err != nil {
					return lo.Empty[V](), err
				}
				return contents, nil
			}
		}
	}

	// parse local file error, fallback to bundle file
	if f.bundleFile != nil {
		// bundle file exists, use it first
		if file, fErr := f.bundleFile(); fErr == nil {
			defer file.Close()
			if buf, rErr := io.ReadAll(file); rErr == nil {
				var modTime time.Time
				if stat, sErr := file.Stat(); sErr == nil {
					modTime = stat.ModTime()
				}
				contents, _, err := f.loadBuf(buf, utils.MakeHash(buf), true)
				f.setUpdatedAt(modTime) // reset updatedAt to file's modTime

				if err == nil {
					log.Infoln("[Provider] %s extract successful from bundle file", f.Name())
					err = f.startPullLoop(f.interval > 0 && time.Since(modTime) > f.interval)
					if err != nil {
						return lo.Empty[V](), err
					}
					return contents, nil
				}
				log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), err.Error())
			} else {
				log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), rErr.Error())
			}
		} else {
			log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), fErr.Error())
		}
	}

	// parse local file error, fallback to remote
	var (
		contents  V
		updateErr error
	)
	if f.vehicle.Type() != P.File {
		contents, _, updateErr = f.updateWithTimeout(f.effectiveInitialRemoteTimeout())
	} else {
		contents, _, updateErr = f.Update()
	}

	// start the pull loop even if initial remote fetch timed out or failed
	err := f.startPullLoop(updateErr != nil)
	if err != nil {
		return lo.Empty[V](), err
	}

	if updateErr != nil {
		return lo.Empty[V](), updateErr
	}

	return contents, nil
}

func (f *Fetcher[V]) Update() (V, bool, error) {
	return f.updateWithContext(f.ctx)
}

func (f *Fetcher[V]) updateWithTimeout(timeout time.Duration) (V, bool, error) {
	ctx, cancel := context.WithTimeout(f.ctx, timeout)
	defer cancel()
	return f.updateWithContext(ctx)
}

func (f *Fetcher[V]) updateWithContext(ctx context.Context) (V, bool, error) {
	buf, hash, err := f.vehicle.Read(ctx, f.getHash())
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		return lo.Empty[V](), false, err
	}
	return f.loadBuf(buf, hash, f.vehicle.Type() != P.File)
}

func (f *Fetcher[V]) SideUpdate(buf []byte) (V, bool, error) {
	return f.loadBuf(buf, utils.MakeHash(buf), true)
}

func (f *Fetcher[V]) loadBuf(buf []byte, hash utils.HashType, updateFile bool) (V, bool, error) {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()

	now := time.Now()
	if f.getHash().Equal(hash) {
		if updateFile {
			_ = os.Chtimes(f.vehicle.Path(), now, now)
		}
		f.setUpdatedAt(now)
		f.backoff.Reset() // no error, reset backoff
		return lo.Empty[V](), true, nil
	}

	if buf == nil { // f.hash has been changed between f.vehicle.Read but should not happen (cause by concurrent)
		return lo.Empty[V](), true, nil
	}

	contents, err := f.parser(buf)
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		return lo.Empty[V](), false, err
	}
	f.backoff.Reset() // no error, reset backoff

	if updateFile {
		if err = f.vehicle.Write(buf); err != nil {
			return lo.Empty[V](), false, err
		}
	}
	f.setMeta(now, hash)

	if f.onUpdate != nil {
		f.onUpdate(contents)
	}

	return contents, false, nil
}

func (f *Fetcher[V]) Close() error {
	f.ctxCancel()
	if f.watcher != nil {
		_ = f.watcher.Close()
	}
	return nil
}

func (f *Fetcher[V]) nextPullInterval(useElapsed bool) (time.Duration, bool) {
	if attempt := f.backoff.Attempt(); attempt > 0 {
		retryAttempt := attempt - 1
		if retryAttempt < 0 {
			retryAttempt = 0
		}
		delay := f.backoff.ForAttempt(retryAttempt)
		if f.interval > 0 && f.interval < delay {
			delay = f.interval
		}
		if delay <= 0 {
			delay = defaultMinRetryBackoff
		}
		return delay, true
	}
	if f.interval <= 0 {
		return 0, false
	}
	if useElapsed {
		if updatedAt := f.UpdatedAt(); !updatedAt.IsZero() {
			wait := f.interval - time.Since(updatedAt)
			if wait > f.interval {
				wait = f.interval
			}
			if wait < 0 {
				wait = 0
			}
			return wait, true
		}
	}
	return f.interval, true
}

func (f *Fetcher[V]) pullLoop(forceUpdate bool) {
	if forceUpdate {
		if f.UpdatedAt().IsZero() {
			log.Infoln("[Provider] %s initial remote fetch failed, retrying in background", f.Name())
		} else {
			log.Warnln("[Provider] %s not updated for a long time, force refresh", f.Name())
		}
		f.updateWithLog()
		if f.ctx.Err() != nil {
			return
		}
	}

	initialInterval, ok := f.nextPullInterval(!forceUpdate)
	if !ok {
		return
	}

	timer := time.NewTimer(initialInterval)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			f.updateWithLog()
			interval, cont := f.nextPullInterval(false)
			if !cont {
				return
			}
			timer.Reset(interval)
		case <-f.ctx.Done():
			return
		}
	}
}

func (f *Fetcher[V]) startPullLoop(forceUpdate bool) (err error) {
	// pull contents automatically
	if f.vehicle.Type() == P.File {
		f.watcher, err = fswatch.NewWatcher(fswatch.Options{
			Path:     []string{f.vehicle.Path()},
			Callback: f.updateCallback,
		})
		if err != nil {
			return err
		}
		err = f.watcher.Start()
		if err != nil {
			return err
		}
	} else if f.interval > 0 || forceUpdate {
		go f.pullLoop(forceUpdate)
	}
	return
}

func (f *Fetcher[V]) updateCallback(path string) {
	f.updateWithLog()
}

func (f *Fetcher[V]) updateWithLog() {
	_, same, err := f.Update()
	if err != nil {
		log.Errorln("[Provider] %s pull error: %s", f.Name(), err.Error())
		return
	}

	if same {
		log.Debugln("[Provider] %s's content doesn't change", f.Name())
		return
	}

	log.Infoln("[Provider] %s's content update", f.Name())
	return
}

func NewFetcher[V any](name string, interval time.Duration, vehicle P.Vehicle, bundleFile BundleFile, parser Parser[V], onUpdate func(V)) *Fetcher[V] {
	ctx, cancel := context.WithCancel(context.Background())
	minBackoff := defaultMinRetryBackoff
	if interval > 0 && interval < minBackoff {
		minBackoff = interval
	}
	maxBackoff := interval
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxRetryBackoff
	}
	return &Fetcher[V]{
		ctx:                  ctx,
		ctxCancel:            cancel,
		name:                 name,
		bundleFile:           bundleFile,
		vehicle:              vehicle,
		parser:               parser,
		onUpdate:             onUpdate,
		interval:             interval,
		initialRemoteTimeout: initialRemoteFetchTimeout,
		backoff: slowdown.Backoff{
			Factor: 2,
			Jitter: false,
			Min:    minBackoff,
			Max:    maxBackoff,
		},
	}
}
