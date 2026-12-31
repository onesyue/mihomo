package probestage

import (
	"context"
	"net"
	"net/netip"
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

func TestRelayIPHashCrossCheckVectorsAndFilters(t *testing.T) {
	// Cross-check vectors shared with Dart NodeTelemetry.relayIpHash
	// (test/shared/node_telemetry_test.dart):
	// hex(sha256("relay-v1|" + canonicalIP))[0:8].
	vectors := []struct {
		input string
		want  string
	}{
		{"203.0.113.10", "70feae6c"},
		{"  198.51.100.42 \n\t ", "2de2dce1"},
		{"192.0.2.10", "213281f3"},
		{"203.0.113.7", "7f31a5d2"},
		{"::ffff:203.0.113.7", "7f31a5d2"},
		{"2001:db8::1", "442b1fe9"},
		{"2001:0DB8:0000:0000:0000:0000:0000:0001", "442b1fe9"},
		{"  2001:DB8::1  ", "442b1fe9"},
	}
	for _, tc := range vectors {
		if got := RelayIPHashString(tc.input); got != tc.want {
			t.Fatalf("RelayIPHashString(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}

	// NetAddr extraction matches RelayIPHashString and unmaps 16-byte IPv4-in-IPv6.
	if got := RelayNetAddrHash(&net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}); got != "70feae6c" {
		t.Fatalf("TCPAddr hash = %q, want 70feae6c", got)
	}
	if got := RelayNetAddrHash(&net.UDPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 443}); got != "7f31a5d2" {
		t.Fatalf("UDPAddr IPv4-mapped hash = %q, want 7f31a5d2", got)
	}
	if got := RelayNetAddrHash(&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443, Zone: "en0"}); got != "" {
		t.Fatalf("zone-scoped TCPAddr must be skipped, got %q", got)
	}

	rejected := []string{
		"",
		"   ",
		"not-an-ip",
		"203.0.113.10:443",
		"127.0.0.1",
		"127.1.2.3",
		"::1",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"::",
		"::ffff:0.0.0.0",
		"169.254.0.1",
		"169.254.169.254",
		"::ffff:169.254.1.1",
		"fe80::1",
		"febf:ffff::1",
		"fe80::1%en0",
		"2001:db8::1%en0",
	}
	for _, raw := range rejected {
		if got := RelayIPHashString(raw); got != "" {
			t.Fatalf("RelayIPHashString(%q) = %q, want empty", raw, got)
		}
	}
}

func TestRelayHashPrecedenceAndMultiHopMirroring(t *testing.T) {
	// Simulate Hysteria2 nesting: offerTrace -> shared -> callerTrace.
	callerCtx, caller := New(context.Background())
	sharedCtx, shared := StartShared(callerCtx)
	offerCtx, offer := New(context.Background())
	offer.Mirror(shared)
	_ = sharedCtx

	attemptIP := netip.MustParseAddr("192.0.2.10")
	winningIP := netip.MustParseAddr("203.0.113.10")
	lateLoserIP := netip.MustParseAddr("198.51.100.42")

	// Tentative attempt propagates through multi-hop mirrors immediately.
	RecordRelayIPAttempt(offerCtx, attemptIP)
	if caller.RelayHash() != "213281f3" {
		t.Fatalf("caller tentative relay hash = %q, want 213281f3", caller.RelayHash())
	}

	// Confirmed winning relay overwrites tentative attempt.
	RecordRelayIP(offerCtx, winningIP)
	if caller.RelayHash() != "70feae6c" {
		t.Fatalf("caller confirmed relay hash = %q, want 70feae6c", caller.RelayHash())
	}

	// A late tentative attempt from a losing racer must not overwrite confirmed.
	RecordRelayIPAttempt(offerCtx, lateLoserIP)
	if caller.RelayHash() != "70feae6c" || offer.RelayHash() != "70feae6c" {
		t.Fatalf("tentative attempt overwrote confirmed hash: caller=%q offer=%q", caller.RelayHash(), offer.RelayHash())
	}

	// Late joiner inherits confirmed relay hash immediately on Mirror.
	_, joiner := New(context.Background())
	shared.Mirror(joiner)
	if joiner.RelayHash() != "70feae6c" {
		t.Fatalf("late joiner relay hash = %q, want 70feae6c", joiner.RelayHash())
	}

	// Loopback must never erase a valid relay hash.
	RecordRelayIP(offerCtx, netip.MustParseAddr("127.0.0.1"))
	if caller.RelayHash() != "70feae6c" {
		t.Fatalf("loopback erased relay hash: %q", caller.RelayHash())
	}
}
