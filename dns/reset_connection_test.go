package dns

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type resetGateClient struct {
	ctx         context.Context
	queries     chan chan byte
	resetting   chan struct{}
	finishReset chan struct{}
}

func (c *resetGateClient) Address() string { return "fixture" }

func (c *resetGateClient) ResetConnection() {
	close(c.resetting)
	select {
	case <-c.finishReset:
	case <-c.ctx.Done():
	}
}

func (c *resetGateClient) ExchangeContext(ctx context.Context, req *D.Msg) (*D.Msg, error) {
	answer := make(chan byte, 1)
	select {
	case c.queries <- answer:
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	}
	select {
	case id := <-answer:
		reply := new(D.Msg)
		reply.SetReply(req)
		reply.Answer = []D.RR{&D.A{
			Hdr: D.RR_Header{Name: req.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, id),
		}}
		return reply, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	}
}

func TestResetConnectionFencesInflightAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c := &resetGateClient{ctx: ctx, queries: make(chan chan byte, 3), resetting: make(chan struct{}), finishReset: make(chan struct{})}
	resolver := NewResolverFromClient(c)
	ask := func() <-chan string {
		result := make(chan string, 1)
		go func() {
			q := new(D.Msg)
			q.SetQuestion("reset.test.", D.TypeA)
			msg, err := resolver.ExchangeContext(ctx, q)
			if err != nil {
				result <- err.Error()
				return
			}
			result <- msg.Answer[0].(*D.A).A.String()
		}()
		return result
	}
	next := func() chan byte {
		t.Helper()
		select {
		case lookup := <-c.queries:
			return lookup
		case <-ctx.Done():
			t.Fatal("lookup joined a previous network generation")
			return nil
		}
	}

	before := ask()
	old := next()
	resetDone := make(chan struct{})
	go func() { resolver.ResetConnection(); close(resetDone) }()
	<-c.resetting
	during := ask()
	retiring := next()
	close(c.finishReset)
	<-resetDone

	after := ask()
	next() <- 3
	require.Equal(t, "192.0.2.3", <-after)
	retiring <- 2
	require.Equal(t, "192.0.2.2", <-during)
	old <- 1
	require.Equal(t, "192.0.2.1", <-before)
	require.Equal(t, "192.0.2.3", <-ask())
}

type resetTrackingResolver struct {
	*Resolver
	resetDone chan struct{}
	once      sync.Once
}

func (r *resetTrackingResolver) ResetConnection() {
	defer r.once.Do(func() { close(r.resetDone) })
	r.Resolver.ResetConnection()
}

func TestTunnelResetOutboundTransportsAndDNSNonBlockingDuringRealDoHHandshake(t *testing.T) {
	// Save/restore global resolvers first so LIFO t.Cleanup restores them last,
	// after all background goroutines and sockets have terminated.
	origDefault := resolver.DefaultResolver
	origProxy := resolver.ProxyServerHostResolver
	origDirect := resolver.DirectHostResolver
	origSystem := resolver.SystemResolver
	t.Cleanup(func() {
		resolver.DefaultResolver = origDefault
		resolver.ProxyServerHostResolver = origProxy
		resolver.DirectHostResolver = origDirect
		resolver.SystemResolver = origSystem
	})

	// TCP listener accepts and stalls TLS ServerHello for 5s; UDP socket drops packets.
	// With preferH3=true, doh.getClient -> createTransport -> probeH3 holds doh.clientMu
	// across the entire 5-second handshake.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = tcpLn.Close() })
	tcpAddr := tcpLn.Addr().(*net.TCPAddr)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcpAddr.Port})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpConn.Close() })

	accepted := make(chan net.Conn, 1)
	releaseHandshake := make(chan struct{})
	go func() {
		c, err := tcpLn.Accept()
		if err != nil {
			return
		}
		accepted <- c
		select {
		case <-releaseHandshake:
		case <-time.After(5 * time.Second):
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}()

	doh := newDoHClient("https://"+tcpLn.Addr().String()+"/dns-query", nil, true,
		map[string]string{"skip-cert-verify": "true"}, nil, "").(*dnsOverHTTPS)
	t.Cleanup(func() { _ = doh.Close() })

	res := NewResolverFromClient(doh)
	trackedRes := &resetTrackingResolver{
		Resolver:  res,
		resetDone: make(chan struct{}),
	}

	// Seed a cached DNS answer that must be synchronously evicted by ResetOutboundTransportsAndDNS.
	cachedQ := D.Question{Name: "stale.example.", Qtype: D.TypeA, Qclass: D.ClassINET}
	cachedReply := new(D.Msg)
	cachedReply.SetQuestion(cachedQ.Name, cachedQ.Qtype)
	cachedReply.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: cachedQ.Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 300},
		A:   net.IPv4(198, 51, 100, 9),
	}}
	res.cacheMu.Lock()
	putMsgToCache(res.cache, cachedQ, cachedReply)
	res.cacheMu.Unlock()

	resolver.DefaultResolver = trackedRes
	resolver.ProxyServerHostResolver = trackedRes
	resolver.DirectHostResolver = nil
	resolver.SystemResolver = nil

	queryCtx, queryCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer queryCancel()
	queryDone := make(chan struct{})
	go func() {
		defer close(queryDone)
		q := new(D.Msg)
		q.SetQuestion("inflight.example.", D.TypeA)
		_, _ = doh.ExchangeContext(queryCtx, q)
	}()

	var srvConn net.Conn
	select {
	case srvConn = <-accepted:
		t.Cleanup(func() { _ = srvConn.Close() })
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight DoH probe did not reach loopback TCP peer")
	}

	start := time.Now()
	tunnel.ResetOutboundTransportsAndDNS()
	elapsed := time.Since(start)
	require.Less(t, elapsed, 50*time.Millisecond, "ResetOutboundTransportsAndDNS must return in <50ms while doh.clientMu is held")

	res.cacheMu.Lock()
	_, _, hit := getMsgFromCache(res.cache, cachedQ)
	res.cacheMu.Unlock()
	require.False(t, hit, "stale DNS cache entry must already be evicted synchronously before return")

	queryCancel()
	close(releaseHandshake)
	_ = srvConn.Close()
	<-queryDone

	select {
	case <-trackedRes.resetDone:
	case <-time.After(2 * time.Second):
		t.Fatal("async ResetConnection did not complete after releasing stalled DoH handshake")
	}
}
