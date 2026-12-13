package dns

import (
	"context"
	"net"
	"testing"
	"time"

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
