package outboundgroup

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type hedgedTestConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *hedgedTestConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

type hedgedTestProxy struct {
	*measuredProxy
	kind      C.AdapterType
	safeRetry bool
	udp       bool
	dials     atomic.Int32
	udpDials  atomic.Int32
	history   []C.DelayHistory
	dialFn    func(ctx context.Context, m *C.Metadata) (C.Conn, error)
	packetFn  func(ctx context.Context, m *C.Metadata) (C.PacketConn, error)
}

func (p *hedgedTestProxy) Type() C.AdapterType         { return p.kind }
func (p *hedgedTestProxy) Adapter() C.ProxyAdapter     { return p }
func (p *hedgedTestProxy) SupportsSafeDialRetry() bool { return p.safeRetry }
func (p *hedgedTestProxy) SupportUDP() bool            { return p.udp }
func (p *hedgedTestProxy) DelayHistoryForTestUrl(string) []C.DelayHistory {
	return append([]C.DelayHistory(nil), p.history...)
}
func (p *hedgedTestProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	p.dials.Add(1)
	return p.dialFn(ctx, m)
}
func (p *hedgedTestProxy) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	p.udpDials.Add(1)
	if p.packetFn == nil {
		return nil, C.ErrNotSupport
	}
	return p.packetFn(ctx, m)
}

func newPipeOutboundConn(name string, kind C.AdapterType) (*hedgedTestConn, net.Conn, C.Conn) {
	left, right := net.Pipe()
	tracked := &hedgedTestConn{Conn: left}
	wrapped := outbound.NewConn(tracked, outbound.NewBase(outbound.BaseOption{Name: name, Type: kind}))
	return tracked, right, wrapped
}

func TestAdaptiveHedgeDelayClamping(t *testing.T) {
	require.Equal(t, 1500*time.Millisecond, adaptiveHedgeDelay(0))
	require.Equal(t, 1500*time.Millisecond, adaptiveHedgeDelay(0xffff))
	require.Equal(t, 1200*time.Millisecond, adaptiveHedgeDelay(40))
	require.Equal(t, 1200*time.Millisecond, adaptiveHedgeDelay(300))
	require.Equal(t, 1800*time.Millisecond, adaptiveHedgeDelay(450))
	require.Equal(t, 2400*time.Millisecond, adaptiveHedgeDelay(600))
	require.Equal(t, 2400*time.Millisecond, adaptiveHedgeDelay(900))
}

func TestURLTestAndFallbackStaggeredHedgedFailoverClosesLatePrimaryAndIncrementsCounter(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var primaryCanceled atomic.Bool
				lateTracked, latePeer, lateWrapped := newPipeOutboundConn("primary", C.Hysteria2)
				defer latePeer.Close()

				winTracked, winPeer, winWrapped := newPipeOutboundConn("secondary", C.Vless)
				defer winPeer.Close()

				primary := &hedgedTestProxy{
					measuredProxy: &measuredProxy{name: "primary", delay: 80, alive: true},
					kind:          C.Hysteria2,
					safeRetry:     true,
					dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
						// Simulate a slow/stalled primary that exceeds the 280ms hedge timer,
						// observes cancel(), and still races a late connection return to verify
						// background Close() cleans up late sockets without leaking.
						<-ctx.Done()
						primaryCanceled.Store(true)
						return lateWrapped, nil
					},
				}
				secondary := &hedgedTestProxy{
					measuredProxy: &measuredProxy{name: "secondary", delay: 110, alive: true},
					kind:          C.Vless,
					safeRetry:     true,
					dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
						time.Sleep(30 * time.Millisecond)
						return winWrapped, nil
					},
				}

				provider := &countingHealthProvider{measuredProvider: &measuredProvider{proxies: []C.Proxy{primary, secondary}, version: 1}}
				opt := GroupCommonOption{Name: "auto-" + kind, URL: "https://probe.invalid/"}
				var dialFn func(context.Context, *C.Metadata) (C.Conn, error)
				var nowFn func() string
				if kind == "url-test" {
					g, err := NewURLTest(opt, URLTestOption{Tolerance: 50}, primary, []P.ProxyProvider{provider})
					require.NoError(t, err)
					dialFn = g.DialContext
					nowFn = g.Now
				} else {
					g, err := NewFallback(opt, FallbackOption{}, primary, []P.ProxyProvider{provider})
					require.NoError(t, err)
					dialFn = g.DialContext
					nowFn = g.Now
				}

				require.Equal(t, "primary", nowFn())
				beforeFailovers := GroupFastFailovers()
				started := time.Now()

				conn, err := dialFn(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 443})
				require.NoError(t, err)
				elapsed := time.Since(started)

				// Primary RTT=80ms => hedgeDelay=1200ms + secondary 30ms = 1230ms.
				require.Equal(t, 1230*time.Millisecond, elapsed)
				require.Equal(t, int32(1), primary.dials.Load())
				require.Equal(t, int32(1), secondary.dials.Load())
				require.Greater(t, GroupFastFailovers(), beforeFailovers)

				synctest.Wait()
				require.True(t, primaryCanceled.Load(), "losing primary context must be canceled immediately")
				require.True(t, lateTracked.closed.Load(), "late losing connection must be closed cleanly in background")
				require.False(t, winTracked.closed.Load(), "winning connection must remain open for caller")

				// Stall penalty (+600ms for 8s) must shift subsequent Now() immediately to secondary.
				require.Equal(t, "secondary", nowFn())
				require.NoError(t, conn.Close())
			})
		})
	}
}

func TestHedgedFailoverSkipsNonSafeSecondaryToPreventSideEffects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pTracked, pPeer, pWrapped := newPipeOutboundConn("primary", C.Hysteria2)
		defer pPeer.Close()
		defer pTracked.Close()

		primary := &hedgedTestProxy{
			measuredProxy: &measuredProxy{name: "primary", delay: 60, alive: true},
			kind:          C.Hysteria2,
			safeRetry:     true,
			dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				time.Sleep(1500 * time.Millisecond)
				return pWrapped, nil
			},
		}
		bareUnsafe := &hedgedTestProxy{
			measuredProxy: &measuredProxy{name: "bare-socks", delay: 90, alive: true},
			kind:          C.Socks5,
			safeRetry:     false,
			dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				t.Fatal("unsafe secondary must never be hedged")
				return nil, nil
			},
		}

		provider := &countingHealthProvider{measuredProvider: &measuredProvider{proxies: []C.Proxy{primary, bareUnsafe}, version: 1}}
		g, err := NewURLTest(GroupCommonOption{Name: "auto", URL: "https://probe.invalid/"}, URLTestOption{}, primary, []P.ProxyProvider{provider})
		require.NoError(t, err)

		conn, err := g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 443})
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		require.Equal(t, int32(1), primary.dials.Load())
		require.Zero(t, bareUnsafe.dials.Load())
	})
}

func TestPassiveSoftCircuitBreakerFailOpenNoDeadlockAndRecoveryReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var failN1, failN2, failN3 atomic.Bool
		failN1.Store(true)
		failN2.Store(true)
		failN3.Store(true)

		makeNode := func(name string, delay uint16, shouldFail *atomic.Bool) *hedgedTestProxy {
			return &hedgedTestProxy{
				measuredProxy: &measuredProxy{name: name, delay: delay, alive: true},
				kind:          C.Vless,
				safeRetry:     false, // test sequential dial selection & breaker transitions deterministically
				dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
					if shouldFail.Load() {
						return nil, errors.New("dial timeout")
					}
					_, peer, wrapped := newPipeOutboundConn(name, C.Vless)
					_ = peer.Close()
					return wrapped, nil
				},
			}
		}

		n1 := makeNode("n1-40ms", 40, &failN1)
		n2 := makeNode("n2-100ms", 100, &failN2)
		n3 := makeNode("n3-900ms", 900, &failN3)

		provider := &countingHealthProvider{measuredProvider: &measuredProvider{proxies: []C.Proxy{n1, n2, n3}, version: 1}}
		g, err := NewURLTest(
			GroupCommonOption{Name: "auto-breaker", URL: "https://probe.invalid/"},
			URLTestOption{Tolerance: 50},
			n1,
			[]P.ProxyProvider{provider},
		)
		require.NoError(t, err)
		require.Equal(t, "n1-40ms", g.Now())

		// 1) Single failure on n1 (40ms -> 640ms for 8s): n2 (100ms) immediately takes over; n3 (900ms) still behind n1.
		_, err = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.Error(t, err)
		require.Equal(t, "n2-100ms", g.Now())

		// 2) Two consecutive failures on n2: n2 enters 20s soft quarantine (ranked behind even 900ms n3 and 640ms n1).
		_, err = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.Error(t, err)
		// After 1st failure on n2 (100+600=700ms > n1's 40+600=640ms), n1 becomes Now(); fail n1 a 2nd time to quarantine n1!
		require.Equal(t, "n1-40ms", g.Now())
		_, err = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.Error(t, err)

		// Now n1 is in 20s quarantine; n2 has 1 failure (700ms < n3 900ms), fail n2 a 2nd time so n2 ALSO enters 20s quarantine!
		require.Equal(t, "n2-100ms", g.Now())
		_, err = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.Error(t, err)

		// Both n1 and n2 are now soft-quarantined for 20s -> healthy n3 (900ms) is selected!
		require.Equal(t, "n3-900ms", g.Now())

		// 3) Fail n3 twice so ALL 3 candidates in the group are soft-quarantined simultaneously.
		_, err = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.Error(t, err)
		_, err = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.Error(t, err)

		// FAIL-OPEN IRON RULE: with all candidates quarantined, quarantine MUST be bypassed
		// immediately (no deadlock!), restoring best-RTT candidate n1-40ms!
		require.Equal(t, "n1-40ms", g.Now(), "all-quarantined group must immediately Fail-Open without deadlock")

		// 4) Once n1 succeeds on a real connection, its failure count & quarantine clear immediately,
		//    and once n3 recovers via probe history (URLTest), n3 clears too.
		failN1.Store(false)
		conn, err := g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "a.test", DstPort: 443})
		require.NoError(t, err)
		_ = conn.Close()

		pen, quar := g.breaker.stateFor(n1, g.testUrl, time.Now())
		require.False(t, pen)
		require.False(t, quar)

		// Simulate newer URLTest probe success on n2 clearing n2's quarantine immediately.
		time.Sleep(10 * time.Millisecond)
		n2.history = []C.DelayHistory{{Time: time.Now(), Delay: 95}}
		pen2, quar2 := g.breaker.stateFor(n2, g.testUrl, time.Now())
		require.False(t, pen2)
		require.False(t, quar2)
		synctest.Wait()
	})
}

func TestUDPListenPacketFastFailoverUnsupportedAndTimeout(t *testing.T) {
	udpSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpSocket.Close()

	makePacketConn := func(owner *outbound.Base) C.PacketConn {
		pc, perr := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, perr)
		return outbound.NewPacketConn(pc, owner)
	}

	// Case 1: Primary does not support UDP, secondary supports UDP.
	noUDPPrimary := &hedgedTestProxy{
		measuredProxy: &measuredProxy{name: "no-udp", delay: 20, alive: true},
		kind:          C.Vless,
		udp:           false,
	}
	udpBase := outbound.NewBase(outbound.BaseOption{Name: "udp-backup", Type: C.Hysteria2, UDP: true})
	udpBackup := &hedgedTestProxy{
		measuredProxy: &measuredProxy{name: "udp-backup", delay: 45, alive: true},
		kind:          C.Hysteria2,
		udp:           true,
		packetFn: func(context.Context, *C.Metadata) (C.PacketConn, error) {
			return makePacketConn(udpBase), nil
		},
	}

	provider := &countingHealthProvider{measuredProvider: &measuredProvider{proxies: []C.Proxy{noUDPPrimary, udpBackup}, version: 1}}
	g, err := NewURLTest(GroupCommonOption{Name: "udp-group", URL: "https://probe.invalid/"}, URLTestOption{}, noUDPPrimary, []P.ProxyProvider{provider})
	require.NoError(t, err)
	require.True(t, g.SupportUDP(), "group must report UDP support when a healthy secondary member supports UDP")

	before := GroupFastFailovers()
	meta := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: uint16(udpSocket.LocalAddr().(*net.UDPAddr).Port)}
	pc, err := g.ListenPacketContext(t.Context(), meta)
	require.NoError(t, err)
	require.NoError(t, pc.Close())
	require.Zero(t, noUDPPrimary.udpDials.Load())
	require.Equal(t, int32(1), udpBackup.udpDials.Load())
	require.Greater(t, GroupFastFailovers(), before)

	// Case 2: Primary supports UDP but fails/times out -> immediately fails over to secondary.
	failingUDPPrimary := &hedgedTestProxy{
		measuredProxy: &measuredProxy{name: "failing-udp", delay: 15, alive: true},
		kind:          C.Hysteria2,
		udp:           true,
		packetFn: func(ctx context.Context, _ *C.Metadata) (C.PacketConn, error) {
			return nil, context.DeadlineExceeded
		},
	}
	provider2 := &countingHealthProvider{measuredProvider: &measuredProvider{proxies: []C.Proxy{failingUDPPrimary, udpBackup}, version: 1}}
	fb, err := NewFallback(GroupCommonOption{Name: "udp-fb", URL: "https://probe.invalid/"}, FallbackOption{}, failingUDPPrimary, []P.ProxyProvider{provider2})
	require.NoError(t, err)

	before2 := GroupFastFailovers()
	pc2, err := fb.ListenPacketContext(t.Context(), meta)
	require.NoError(t, err)
	require.NoError(t, pc2.Close())
	require.Equal(t, int32(1), failingUDPPrimary.udpDials.Load())
	require.Equal(t, int32(2), udpBackup.udpDials.Load())
	require.Greater(t, GroupFastFailovers(), before2)
}

func TestPerGroupPrimarySingleInFlightExploratoryHedgeGuardBlocks12SocketStorm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var maxConcurrentSecondary atomic.Int32
		var activeSecondary atomic.Int32

		primary := &hedgedTestProxy{
			measuredProxy: &measuredProxy{name: "cold-primary", delay: 80, alive: true},
			kind:          C.Hysteria2,
			safeRetry:     true,
			dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				// Simulate a cold 2-RTT + DNS handshake taking 1350ms (> 1200ms hedgeMinDelay)
				// while the 1 exploratory secondary dial is still running (300ms -> 1500ms).
				timer := time.NewTimer(1350 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-timer.C:
					_, peer, wrapped := newPipeOutboundConn("cold-primary", C.Hysteria2)
					_ = peer.Close()
					return wrapped, nil
				}
			},
		}
		secondary := &hedgedTestProxy{
			measuredProxy: &measuredProxy{name: "backup-secondary", delay: 120, alive: true},
			kind:          C.Vless,
			safeRetry:     true,
			dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				cur := activeSecondary.Add(1)
				for {
					prev := maxConcurrentSecondary.Load()
					if cur <= prev || maxConcurrentSecondary.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer activeSecondary.Add(-1)
				timer := time.NewTimer(300 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-timer.C:
					_, peer, wrapped := newPipeOutboundConn("backup-secondary", C.Vless)
					_ = peer.Close()
					return wrapped, nil
				}
			},
		}

		provider := &countingHealthProvider{measuredProvider: &measuredProvider{proxies: []C.Proxy{primary, secondary}, version: 1}}
		g, err := NewURLTest(GroupCommonOption{Name: "auto-burst", URL: "https://probe.invalid/"}, URLTestOption{}, primary, []P.ProxyProvider{provider})
		require.NoError(t, err)

		const parallelSockets = 12
		var wg sync.WaitGroup
		errCh := make(chan error, parallelSockets)
		for range parallelSockets {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, derr := g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "burst.example", DstPort: 443})
				if derr != nil {
					errCh <- derr
					return
				}
				_ = c.Close()
			}()
		}
		wg.Wait()
		close(errCh)
		for derr := range errCh {
			require.NoError(t, derr)
		}
		synctest.Wait()

		require.Equal(t, int32(parallelSockets), primary.dials.Load())
		require.Equal(t, int32(1), secondary.dials.Load(), "12 parallel sockets must fire at most 1 concurrent exploratory secondary hedge dial")
		require.Equal(t, int32(1), maxConcurrentSecondary.Load())
	})
}

func TestRemoteTargetErrorVsTLSAlertClassificationInCircuitBreaker(t *testing.T) {
	var breaker passiveCircuitBreaker
	hy2Node := &hedgedTestProxy{
		measuredProxy: &measuredProxy{name: "hy2-healthy", delay: 45, alive: true},
		kind:          C.Hysteria2,
	}
	now := time.Now()

	// 1) HY2 ReadTCPResponse target-side refusals ("remote error: ...") prove the tunnel is alive.
	for range 5 {
		recorded := breaker.recordFailure(hy2Node, context.Background(), errors.New("remote error: dial tcp 127.0.0.1:9999: connect: connection refused"), now)
		require.False(t, recorded, "target-side remote error must never penalize or quarantine a healthy HY2 node")
	}
	pen, quar := breaker.stateFor(hy2Node, "https://probe.invalid/", now)
	require.False(t, pen)
	require.False(t, quar)

	// 2) Local closed socket / canceled caller context must also be ignored.
	require.False(t, breaker.recordFailure(hy2Node, context.Background(), net.ErrClosed, now))

	// 3) Go TLS alert OpErrors ("remote error: tls: ...") ARE real proxy handshake failures and MUST record failure.
	tlsAlertErr := &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}
	require.False(t, isHY2RemoteTargetError(tlsAlertErr))
	require.True(t, breaker.recordFailure(hy2Node, context.Background(), tlsAlertErr, now))
	require.True(t, breaker.recordFailure(hy2Node, context.Background(), errors.New("remote error: tls: internal error"), now))
	pen, quar = breaker.stateFor(hy2Node, "https://probe.invalid/", now)
	require.True(t, pen)
	require.True(t, quar)
}
