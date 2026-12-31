package dialer

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/probestage"
	"github.com/metacubex/mihomo/component/reachhook"
	"github.com/metacubex/mihomo/component/resolver"
)

type hookRecord struct {
	phase string
	dst   netip.AddrPort
	err   error
}

func TestReachHookObservesTCPConnects(t *testing.T) {
	var mu sync.Mutex
	var got []hookRecord
	reachhook.SetObserver(func(phase string, dst netip.AddrPort, _ time.Duration, err error) {
		mu.Lock()
		got = append(got, hookRecord{phase, dst, err})
		mu.Unlock()
	})
	defer reachhook.SetObserver(nil)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	okAddr := ln.Addr().String()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	c, err := DialContext(context.Background(), "tcp4", okAddr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	ln.Close()

	// A closed port: refused, and still reported.
	_, _ = DialContext(context.Background(), "tcp4", okAddr)

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("observations = %+v", got)
	}
	want := netip.MustParseAddrPort(okAddr)
	if got[0].phase != reachhook.PhaseTCP || got[0].dst != want || got[0].err != nil {
		t.Fatalf("success observation = %+v", got[0])
	}
	if got[1].dst != want || got[1].err == nil {
		t.Fatalf("failure observation = %+v", got[1])
	}
}

func TestReachHookIsNoOpWithoutObserver(t *testing.T) {
	reachhook.SetObserver(nil)
	if reachhook.Enabled() {
		t.Fatal("observer unexpectedly installed")
	}
	// Must not panic or allocate an observer.
	reachhook.Observe(reachhook.PhaseTCP, netip.MustParseAddrPort("203.0.113.1:443"), time.Millisecond, nil)
}

func TestDualStackHappyEyeballs150msTimerPreAndPostExpiryFallback(t *testing.T) {
	if dualStackFallbackTimeout != 150*time.Millisecond {
		t.Fatalf("dualStackFallbackTimeout = %v, want 150ms", dualStackFallbackTimeout)
	}
	ips := []netip.Addr{
		netip.MustParseAddr("198.51.100.1"),
		netip.MustParseAddr("2001:db8::1"),
	}

	// Case 1: Primary (IPv6) hangs until ctx closes; fallback (IPv4) connects at 30ms -> returns around ~150ms.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel1()
	start1 := time.Now()
	c1, err := dualStackDialContext(ctx1, func(ctx context.Context, _ string, addrs []netip.Addr, _ string, _ option) (net.Conn, error) {
		if addrs[0].Is6() {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		time.Sleep(30 * time.Millisecond)
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}, "tcp", ips, "443", option{prefer: 6})
	elapsed1 := time.Since(start1)
	if err != nil {
		t.Fatalf("pre-150ms fallback failed: %v", err)
	}
	_ = c1.Close()
	if elapsed1 < 130*time.Millisecond || elapsed1 >= 280*time.Millisecond {
		t.Fatalf("expected ~150ms fallback (well under legacy 300ms), got %v", elapsed1)
	}

	// Case 2: Timer fires at 150ms BEFORE fallback finishes at 190ms while primary hangs -> returns at ~190ms!
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	start2 := time.Now()
	c2, err := dualStackDialContext(ctx2, func(ctx context.Context, _ string, addrs []netip.Addr, _ string, _ option) (net.Conn, error) {
		if addrs[0].Is6() {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		time.Sleep(190 * time.Millisecond)
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}, "tcp", ips, "443", option{prefer: 6})
	elapsed2 := time.Since(start2)
	if err != nil {
		t.Fatalf("post-150ms fallback failed: %v", err)
	}
	_ = c2.Close()
	if elapsed2 < 180*time.Millisecond || elapsed2 >= 350*time.Millisecond {
		t.Fatalf("post-timer fallback must return as soon as fallback connects (~190ms), got %v", elapsed2)
	}
}

func TestDialContextRecordsProbeRelayAttemptAndSkipsDirectResolver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	ctx, trace := probestage.New(ctx)

	// Dialing a TEST-NET IP with a tight deadline records the attempted relay
	// hash even when the dial fails/times out.
	_, _ = DialContext(ctx, "tcp4", "203.0.113.10:443")
	if got := trace.RelayHash(); got != "70feae6c" {
		t.Fatalf("proxy dial relay hash = %q, want 70feae6c", got)
	}

	// DirectHostResolver dials target URLs directly and must never emit a relay hash.
	directCtx, directCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer directCancel()
	directCtx, directTrace := probestage.New(directCtx)
	_, _ = DialContext(directCtx, "tcp4", "203.0.113.10:443", WithResolver(resolver.DirectHostResolver))
	if got := directTrace.RelayHash(); got != "" {
		t.Fatalf("direct resolver must not record relay hash, got %q", got)
	}
}
