package resource

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func setupTestHomeDir(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	require.NoError(t, os.MkdirAll(home, 0o755))
	prev := C.Path.HomeDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(prev) })
	return home
}

type gatedHTTPVehicle struct {
	path      string
	onRead    func(ctx context.Context, call int32) ([]byte, error)
	readCalls atomic.Int32
}

func (v *gatedHTTPVehicle) Type() P.VehicleType { return P.HTTP }
func (v *gatedHTTPVehicle) Path() string        { return v.path }
func (v *gatedHTTPVehicle) Url() string         { return "https://rules.example.invalid/ruleset.mrs" }
func (v *gatedHTTPVehicle) Proxy() string       { return "" }
func (v *gatedHTTPVehicle) Write(buf []byte) error {
	return safeWrite(v.path, buf)
}

func (v *gatedHTTPVehicle) Read(ctx context.Context, _ utils.HashType) ([]byte, utils.HashType, error) {
	call := v.readCalls.Add(1)
	buf, err := v.onRead(ctx, call)
	if err != nil {
		return nil, utils.HashType{}, err
	}
	return buf, utils.MakeHash(buf), nil
}

func TestFetcherInitialLoadsLocalCacheAndBundleFileImmediately(t *testing.T) {
	home := setupTestHomeDir(t)

	// (a1) Local cached .mrs file loads synchronously and instantly without touching remote.
	cachedPath := filepath.Join(home, "rules", "cached.mrs")
	require.NoError(t, safeWrite(cachedPath, []byte("cached-mrs-payload")))

	var remoteCalls atomic.Int32
	vCached := &gatedHTTPVehicle{
		path: cachedPath,
		onRead: func(ctx context.Context, _ int32) ([]byte, error) {
			remoteCalls.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	var updatedCached atomic.Value
	fCached := NewFetcher[string](
		"cached-rule",
		24*time.Hour,
		vCached,
		nil,
		func(b []byte) (string, error) { return string(b), nil },
		func(s string) { updatedCached.Store(s) },
	)
	t.Cleanup(func() { _ = fCached.Close() })

	start := time.Now()
	got, err := fCached.Initial()
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Equal(t, "cached-mrs-payload", got)
	require.Equal(t, "cached-mrs-payload", updatedCached.Load())
	require.Less(t, elapsed, 100*time.Millisecond, "local cached file load must be instant")
	require.Zero(t, remoteCalls.Load(), "fresh local cache must not hit remote during Initial")

	// (a2) Missing local file falls back to bundleFile synchronously and instantly without hitting remote.
	bundlePath := filepath.Join(home, "rules", "bundled.mrs")
	memFS := fstest.MapFS{
		"bundled.mrs": &fstest.MapFile{
			Data:    []byte("bundle-mrs-payload"),
			Mode:    0o644,
			ModTime: time.Now(),
		},
	}
	vBundle := &gatedHTTPVehicle{
		path: bundlePath,
		onRead: func(ctx context.Context, _ int32) ([]byte, error) {
			remoteCalls.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	fBundle := NewFetcher[string](
		"bundled-rule",
		24*time.Hour,
		vBundle,
		func() (fs.File, error) { return memFS.Open("bundled.mrs") },
		func(b []byte) (string, error) { return string(b), nil },
		nil,
	)
	t.Cleanup(func() { _ = fBundle.Close() })

	startBundle := time.Now()
	gotBundle, err := fBundle.Initial()
	elapsedBundle := time.Since(startBundle)
	require.NoError(t, err)
	require.Equal(t, "bundle-mrs-payload", gotBundle)
	require.Less(t, elapsedBundle, 100*time.Millisecond, "bundleFile fallback must be instant")
	require.Zero(t, remoteCalls.Load(), "fresh bundleFile load must not hit remote during Initial")
	written, err := os.ReadFile(bundlePath)
	require.NoError(t, err)
	require.Equal(t, "bundle-mrs-payload", string(written))
}

func TestFetcherInitialBlackholedHTTPVehicleBailsOutIn2500msAndHealsInBackground(t *testing.T) {
	home := setupTestHomeDir(t)
	cachePath := filepath.Join(home, "rules", "unseeded-cn.mrs")

	var blackholed atomic.Bool
	blackholed.Store(true)
	unblockGate := make(chan struct{})
	var reqCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if n == 1 || blackholed.Load() {
			// Simulate GFW-blackholed handshake/response: stall up to 30s unless
			// either the caller's context expires or the network heals (for the
			// background pull after Initial() returns).
			if n == 1 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(30 * time.Second):
					return
				}
			}
			select {
			case <-unblockGate:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("recovered-remote-ruleset"))
	}))
	t.Cleanup(srv.Close)

	// Configure a 30-second vehicle timeout (matching slow cold-start HTTP timeouts)
	// and a 24-hour refresh interval (realistic rule-provider config).
	vehicle := NewHTTPVehicle(srv.URL+"/unseeded.mrs", cachePath, "", nil, 30*time.Second, 0)

	delivered := make(chan string, 1)
	fetcher := NewFetcher[string](
		"cn-unseeded-rule",
		24*time.Hour,
		vehicle,
		nil,
		func(b []byte) (string, error) {
			if len(b) == 0 {
				return "", errors.New("empty payload")
			}
			return string(b), nil
		},
		func(v string) {
			select {
			case delivered <- v:
			default:
			}
		},
	)
	t.Cleanup(func() { _ = fetcher.Close() })

	start := time.Now()
	_, err := fetcher.Initial()
	elapsed := time.Since(start)

	require.Error(t, err, "blackholed initial remote fetch must time out instead of blocking startup")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.GreaterOrEqual(t, elapsed, 2200*time.Millisecond, "Initial() should wait for initialRemoteFetchTimeout (~2.5s)")
	require.Less(t, elapsed, 4500*time.Millisecond, "Initial() must bail out near 2.5s instead of hanging 30s")

	// Simulate tunnel/network becoming reachable shortly after StartCore & :9090 bind.
	blackholed.Store(false)
	close(unblockGate)

	select {
	case val := <-delivered:
		require.Equal(t, "recovered-remote-ruleset", val)
	case <-time.After(5 * time.Second):
		t.Fatal("background pull loop did not asynchronously heal the rule-provider after remote became reachable")
	}

	require.False(t, fetcher.UpdatedAt().IsZero(), "UpdatedAt must be populated once background pull succeeds")
	diskBytes, readErr := os.ReadFile(cachePath)
	require.NoError(t, readErr)
	require.Equal(t, "recovered-remote-ruleset", string(diskBytes))
}

func TestFetcherBackgroundBackoffRetriesWithoutTightSpinAndHealsZeroInterval(t *testing.T) {
	home := setupTestHomeDir(t)
	cachePath := filepath.Join(home, "rules", "backoff-heal.mrs")

	var reachable atomic.Bool
	firstBgFailDone := make(chan struct{})
	vehicle := &gatedHTTPVehicle{
		path: cachePath,
		onRead: func(ctx context.Context, call int32) ([]byte, error) {
			switch {
			case call == 1:
				// Initial() stalls until its short initialRemoteTimeout fires.
				<-ctx.Done()
				return nil, ctx.Err()
			case !reachable.Load():
				if call == 2 {
					close(firstBgFailDone)
				}
				return nil, errors.New("upstream connection reset")
			default:
				return []byte("healed-after-backoff"), nil
			}
		},
	}

	healed := make(chan string, 1)
	// Test interval == 0 as well: even a provider without periodic refresh must
	// heal asynchronously after Initial() times out and then stop polling (0 Hz).
	fetcher := NewFetcher[string](
		"zero-interval-remote",
		0,
		vehicle,
		nil,
		func(b []byte) (string, error) { return string(b), nil },
		func(v string) {
			select {
			case healed <- v:
			default:
			}
		},
	)
	fetcher.initialRemoteTimeout = 60 * time.Millisecond
	fetcher.backoff.Min = 80 * time.Millisecond
	fetcher.backoff.Max = 200 * time.Millisecond
	t.Cleanup(func() { _ = fetcher.Close() })

	_, err := fetcher.Initial()
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// Wait for the first immediate background pull attempt (#2) to fail.
	select {
	case <-firstBgFailDone:
	case <-time.After(2 * time.Second):
		t.Fatal("immediate background retry did not run")
	}

	// Verify there is NO tight spin loop while backoff timer waits (~80ms).
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(2), vehicle.readCalls.Load(), "backoff must prevent a tight background retry spin loop")

	// Flip remote to reachable before the backoff timer fires.
	reachable.Store(true)

	select {
	case got := <-healed:
		require.Equal(t, "healed-after-backoff", got)
	case <-time.After(2 * time.Second):
		t.Fatal("backoff retry did not heal provider when remote recovered")
	}

	callsAtHeal := vehicle.readCalls.Load()
	// Since interval == 0, once healed the background goroutine must exit (0 Hz idle).
	time.Sleep(150 * time.Millisecond)
	require.Equal(t, callsAtHeal, vehicle.readCalls.Load(), "interval=0 provider must stop polling once healed")
}
