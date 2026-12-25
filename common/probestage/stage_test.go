package probestage

import (
	"context"
	"sync"
	"testing"
)

func TestTraceIsolationAndUnsupported(t *testing.T) {
	a, ta := New(context.Background())
	b, tb := New(context.Background())
	Mark(b, TLSHandshake)
	if tb.FailureStage() != "unknown" {
		t.Fatal("unsupported transport inferred")
	}
	Begin(a)
	Mark(a, TLSHandshake)
	if ta.FailureStage() != "tls_handshake" || tb.FailureStage() != "unknown" {
		t.Fatal("cross-request attribution")
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); Mark(a, WSUpgrade); Mark(a, VLESSFirstPacket); _ = ta.FailureStage() }()
	}
	wg.Wait()
	Mark(a, TLSHandshake)
	if ta.FailureStage() != "vless_first_packet" {
		t.Fatal("stage regressed")
	}
	Mark(context.Background(), TargetResponse)
}

func TestSharedMirrorKeepsSeparateRecorders(t *testing.T) {
	leaderCtx, leader := New(context.Background())
	sharedCtx, root := StartShared(leaderCtx)
	joinerCtx, joiner := New(context.Background())
	_ = joinerCtx
	Begin(sharedCtx)
	if leader.FailureStage() != "tcp_connect" {
		t.Fatalf("leader: %q", leader.FailureStage())
	}
	if joiner.FailureStage() != "unknown" {
		t.Fatal("joiner should not see stages before Mirror")
	}
	root.Mirror(joiner)
	if joiner.FailureStage() != "tcp_connect" {
		t.Fatalf("late joiner should inherit the closed stage, got %q", joiner.FailureStage())
	}
	Mark(sharedCtx, TLSHandshake)
	if leader.FailureStage() != "tls_handshake" || joiner.FailureStage() != "tls_handshake" {
		t.Fatalf("fan-out failed: leader=%q joiner=%q", leader.FailureStage(), joiner.FailureStage())
	}
	if FromContext(sharedCtx) == leader {
		t.Fatal("shared context must use the fan-out root, not alias the leader pointer")
	}
}

func TestStoppedWaiterKeepsItsLastStage(t *testing.T) {
	ctx, departing := New(context.Background())
	sharedCtx, shared := StartShared(ctx)
	_, active := New(context.Background())
	shared.Mirror(active)
	shared.Mirror(active) // another waiter explicitly reused the same recorder
	Begin(sharedCtx)
	shared.StopMirroring(departing)
	shared.StopMirroring(active)
	Mark(sharedCtx, TLSHandshake)
	if departing.FailureStage() != "tcp_connect" || active.FailureStage() != "tls_handshake" {
		t.Fatalf("departing=%s active=%s", departing.FailureStage(), active.FailureStage())
	}
	shared.StopMirroring(active)
	Mark(sharedCtx, WSUpgrade)
	if got := active.FailureStage(); got != "tls_handshake" {
		t.Fatalf("final waiter acquired a later stage: %s", got)
	}
}

func TestWaterfallIsolationMirroringAndUninstrumentedSilence(t *testing.T) {
	_, uninstrumented := New(context.Background())
	uninstrumented.RecordTotalOnFailure(120_000_000)
	if uninstrumented.HasWaterfall() {
		t.Fatal("uninstrumented synthetic failure must not emit waterfall fields")
	}
	emptyWF := uninstrumented.Waterfall()
	if emptyWF.DNSMS != nil || emptyWF.ConnectMS != nil || emptyWF.TLSMS != nil || emptyWF.TTFBMS != nil || emptyWF.TotalMS != nil {
		t.Fatalf("expected all nil pointers on uninstrumented trace, got %+v", emptyWF)
	}

	leaderCtx, leader := New(context.Background())
	sharedCtx, root := StartShared(leaderCtx)
	_, joiner := New(context.Background())

	BeginDNS(sharedCtx)
	EndDNS(sharedCtx, 4_000_000) // 4ms
	BeginConnect(sharedCtx)
	EndConnect(sharedCtx, 18_000_000) // 18ms
	root.Mirror(joiner)

	BeginTLS(sharedCtx)
	EndTLS(sharedCtx, 25_000_000) // 25ms proxy TLS
	root.StopMirroring(leader)    // leader leaves before target TLS & TTFB

	BeginTLS(sharedCtx)
	EndTLS(sharedCtx, 30_000_000) // +30ms target HTTPS TLS = 55ms
	BeginTTFB(sharedCtx)
	EndTTFB(sharedCtx, 40_000_000)            // 40ms TTFB
	root.EnsureCompleteOnSuccess(120_000_000) // 120ms total
	root.StopMirroring(joiner)

	leaderWF := leader.Waterfall()
	if leaderWF.DNSMS == nil || *leaderWF.DNSMS != 4 ||
		leaderWF.ConnectMS == nil || *leaderWF.ConnectMS != 18 ||
		leaderWF.TLSMS == nil || *leaderWF.TLSMS != 25 ||
		leaderWF.TTFBMS != nil || leaderWF.TotalMS != nil {
		t.Fatalf("departed leader acquired post-stop waterfall timings: %+v", leaderWF)
	}

	joinerWF := joiner.Waterfall()
	if joinerWF.DNSMS == nil || *joinerWF.DNSMS != 4 ||
		joinerWF.ConnectMS == nil || *joinerWF.ConnectMS != 18 ||
		joinerWF.TLSMS == nil || *joinerWF.TLSMS != 55 ||
		joinerWF.TTFBMS == nil || *joinerWF.TTFBMS != 40 ||
		joinerWF.TotalMS == nil || *joinerWF.TotalMS != 120 {
		t.Fatalf("active joiner missed waterfall accumulation: %+v", joinerWF)
	}
}
