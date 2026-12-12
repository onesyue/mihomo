package dns

import (
	"context"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type stubDNSService struct {
	ip net.IP
}

func (s stubDNSService) ServeMsg(_ context.Context, req *D.Msg) (*D.Msg, error) {
	resp := new(D.Msg)
	resp.SetReply(req)
	if len(req.Question) > 0 {
		resp.Answer = []D.RR{
			&D.A{
				Hdr: D.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: D.TypeA,
					Class:  D.ClassINET,
					Ttl:    60,
				},
				A: s.ip,
			},
		}
	}
	return resp, nil
}

func freeDNSLoopbackAddr(t *testing.T) string {
	t.Helper()
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := tl.Addr().String()
	require.NoError(t, tl.Close())
	return addr
}

func TestReCreateServerImmediateShutdownReleasesPorts(t *testing.T) {
	t.Cleanup(func() { ReCreateServer("", nil, nil) })

	lc := inbound.NewListenConfig()
	svc := stubDNSService{ip: net.IPv4(198, 18, 0, 2)}
	addr := freeDNSLoopbackAddr(t)

	for range 25 {
		ReCreateServer(addr, lc, svc)
		ReCreateServer("", nil, nil)

		ul, err := net.ListenPacket("udp", addr)
		require.NoError(t, err, "UDP DNS port must be released synchronously on ReCreateServer shutdown")
		require.NoError(t, ul.Close())

		if runtime.GOOS != "windows" {
			tl, err := net.Listen("tcp", addr)
			require.NoError(t, err, "TCP DNS port must be released synchronously on ReCreateServer shutdown")
			require.NoError(t, tl.Close())
		}
	}
}

func TestReCreateServerConcurrentRaceFree(t *testing.T) {
	t.Cleanup(func() { ReCreateServer("", nil, nil) })

	lc := inbound.NewListenConfig()
	addrA := freeDNSLoopbackAddr(t)
	addrB := freeDNSLoopbackAddr(t)
	svcA := stubDNSService{ip: net.IPv4(198, 18, 0, 10)}
	svcB := stubDNSService{ip: net.IPv4(198, 18, 0, 11)}

	// Verify active UDP + TCP queries and in-place SetService work before stress.
	ReCreateServer(addrA, lc, svcA)
	client := &D.Client{Timeout: time.Second}
	query := new(D.Msg)
	query.SetQuestion("example.com.", D.TypeA)

	resp, _, err := client.Exchange(query, addrA)
	require.NoError(t, err)
	require.Len(t, resp.Answer, 1)
	require.Equal(t, "198.18.0.10", resp.Answer[0].(*D.A).A.String())

	// Same-address service swap must update without rebinding.
	ReCreateServer(addrA, lc, svcB)
	tcpClient := &D.Client{Net: "tcp", Timeout: time.Second}
	resp, _, err = tcpClient.Exchange(query, addrA)
	require.NoError(t, err)
	require.Len(t, resp.Answer, 1)
	require.Equal(t, "198.18.0.11", resp.Answer[0].(*D.A).A.String())

	// Concurrent ReCreateServer / shutdown / query stress under -race.
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				switch (id + i) % 4 {
				case 0:
					ReCreateServer(addrA, lc, svcA)
				case 1:
					ReCreateServer(addrA, lc, svcB)
				case 2:
					ReCreateServer(addrB, lc, svcA)
				default:
					ReCreateServer("", nil, nil)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		qClient := &D.Client{Timeout: 50 * time.Millisecond}
		for range 30 {
			m := new(D.Msg)
			m.SetQuestion("race.example.", D.TypeA)
			_, _, _ = qClient.Exchange(m, addrA)
		}
	}()
	wg.Wait()

	ReCreateServer("", nil, nil)
	ul, err := net.ListenPacket("udp", addrA)
	require.NoError(t, err)
	require.NoError(t, ul.Close())
	ulB, err := net.ListenPacket("udp", addrB)
	require.NoError(t, err)
	require.NoError(t, ulB.Close())
}
