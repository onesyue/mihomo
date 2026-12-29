package provider

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type suspendProbeProxy struct {
	C.Proxy
	name     string
	calls    atomic.Int32
	entered  chan struct{}
	canceled chan struct{}
	release  chan struct{}
}

func (p *suspendProbeProxy) Name() string { return p.name }

func (p *suspendProbeProxy) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.calls.Add(1)
	if p.entered != nil {
		select {
		case p.entered <- struct{}{}:
		default:
		}
	}
	if p.release != nil {
		select {
		case <-p.release:
			return 20, nil
		case <-ctx.Done():
			if p.canceled != nil {
				select {
				case p.canceled <- struct{}{}:
				default:
				}
			}
			return 0, ctx.Err()
		}
	}
	return 15, nil
}

func (p *suspendProbeProxy) AliveForTestUrl(string) bool       { return true }
func (p *suspendProbeProxy) LastDelayForTestUrl(string) uint16 { return 15 }

func TestHealthCheckSuspendZeroHzCancelsPeriodicAndAllowsManual(t *testing.T) {
	SetHealthChecksSuspended(false)
	t.Cleanup(func() { SetHealthChecksSuspended(false) })

	// 1) Start suspended: periodic process() must fire 0 background checks, while manual check() succeeds.
	SetHealthChecksSuspended(true)
	require.True(t, HealthChecksSuspended())

	fastProxy := &suspendProbeProxy{
		name: "fast-node",
	}
	hc := NewHealthCheck([]C.Proxy{fastProxy}, "http://health.suspend.test/204", 1000, 1, false, nil)
	hc.interval = 25 * time.Millisecond
	go hc.process()
	t.Cleanup(hc.close)

	time.Sleep(110 * time.Millisecond)
	require.Zero(t, fastProxy.calls.Load(), "suspended HealthCheck.process must remain at 0 Hz with zero background probes")

	// Explicit manual check() must run even while suspended!
	hc.check()
	require.Equal(t, int32(1), fastProxy.calls.Load())

	// 2) Resume -> periodic checks immediately wake and tick.
	SetHealthChecksSuspended(false)
	require.False(t, HealthChecksSuspended())
	require.Eventually(t, func() bool {
		return fastProxy.calls.Load() >= 2
	}, time.Second, 10*time.Millisecond)
	hc.close()

	// 3) In-flight periodic check is canceled immediately on SetHealthChecksSuspended(true),
	//    while an in-flight explicit manual check() is NOT canceled!
	periodicProxy := &suspendProbeProxy{
		name:     "periodic-inflight",
		entered:  make(chan struct{}, 1),
		canceled: make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
	hcPeriodic := NewHealthCheck([]C.Proxy{periodicProxy}, "http://health.suspend.test/periodic", 5000, 1, false, nil)
	t.Cleanup(hcPeriodic.close)

	periodicDone := make(chan struct{})
	go func() {
		defer close(periodicDone)
		hcPeriodic.periodicCheck()
	}()
	select {
	case <-periodicProxy.entered:
	case <-time.After(time.Second):
		t.Fatal("periodic check did not start")
	}

	manualProxy := &suspendProbeProxy{
		name:     "manual-inflight",
		entered:  make(chan struct{}, 1),
		canceled: make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
	hcManual := NewHealthCheck([]C.Proxy{manualProxy}, "http://health.suspend.test/manual", 5000, 0, false, nil)
	t.Cleanup(hcManual.close)

	manualDone := make(chan struct{})
	go func() {
		defer close(manualDone)
		hcManual.check()
	}()
	select {
	case <-manualProxy.entered:
	case <-time.After(time.Second):
		t.Fatal("manual check did not start")
	}

	// Suspend now! Periodic check must cancel immediately; manual check must remain alive!
	SetHealthChecksSuspended(true)

	select {
	case <-periodicProxy.canceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight periodic check was not canceled on SetHealthChecksSuspended(true)")
	}
	<-periodicDone

	select {
	case <-manualProxy.canceled:
		t.Fatal("explicit manual hc.check() must NOT be canceled by SetHealthChecksSuspended(true)")
	case <-time.After(40 * time.Millisecond):
	}
	close(manualProxy.release)
	select {
	case <-manualDone:
	case <-time.After(time.Second):
		t.Fatal("manual check did not finish")
	}
}
