package main

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func exchange(t *testing.T, domain string, tp uint16) []dns.RR {
	t.Helper()
	client := dns.Client{}
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(domain), tp)
	reply, _, err := client.Exchange(query, "127.0.0.1:8553")
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, reply.Rcode)
	return reply.Answer
}

func upstreamDNS(t *testing.T) string {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(query)
		if len(query.Question) != 1 {
			reply.Rcode = dns.RcodeFormatError
		} else {
			q := query.Question[0]
			hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
			switch {
			case q.Name == "dual.example.test." && q.Qtype == dns.TypeAAAA:
				reply.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::1")}}
			case (q.Name == "dual.example.test." || q.Name == "v4.example.test.") && q.Qtype == dns.TypeA:
				reply.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, 1)}}
			case q.Name != "dual.example.test." && q.Name != "v4.example.test.":
				reply.Rcode = dns.RcodeNameError
			}
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Errorf("write DNS fixture response: %v", err)
		}
	})}
	ready := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("start DNS fixture: %v", err)
	}
	t.Cleanup(func() {
		require.NoError(t, server.Shutdown())
		require.NoError(t, <-done)
	})
	return socket.LocalAddr().String()
}

func TestMihomo_DNS(t *testing.T) {
	basic := fmt.Sprintf(`
log-level: silent
dns:
  enable: true
  listen: 127.0.0.1:8553
  ipv6: false
  nameserver:
    - %s
`, upstreamDNS(t))
	require.NoError(t, parseAndApply(basic))
	defer cleanup()
	time.Sleep(waitTime)

	rr := exchange(t, "dual.example.test", dns.TypeA)
	require.Len(t, rr, 1)
	require.IsType(t, &dns.A{}, rr[0])
	assert.Equal(t, "192.0.2.1", rr[0].(*dns.A).A.String())
	assert.Empty(t, exchange(t, "dual.example.test", dns.TypeAAAA))
}

func TestMihomo_DNSPublicResolver(t *testing.T) {
	require.NoError(t, parseAndApply(`
log-level: silent
dns:
  enable: true
  listen: 127.0.0.1:8553
  nameserver:
    - 119.29.29.29
`))
	defer cleanup()
	time.Sleep(waitTime)

	rr := exchange(t, "example.org", dns.TypeSOA)
	require.Len(t, rr, 1)
	require.IsType(t, &dns.SOA{}, rr[0])
	soa := rr[0].(*dns.SOA)
	assert.Equal(t, "example.org.", soa.Hdr.Name)
	assert.NotEmpty(t, soa.Ns)
	assert.NotZero(t, soa.Serial)
}

func TestMihomo_DNSHostAndFakeIP(t *testing.T) {
	basic := fmt.Sprintf(`
log-level: silent
hosts:
  foo.mihomo.dev: 1.1.1.1
dns:
  enable: true
  listen: 127.0.0.1:8553
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - .example.test
  nameserver:
    - %s
`, upstreamDNS(t))

	err := parseAndApply(basic)
	require.NoError(t, err)
	defer cleanup()

	time.Sleep(waitTime)

	type domainPair struct {
		domain string
		ip     string
	}

	list := []domainPair{
		{"foo.org", "198.18.0.4"},
		{"bar.org", "198.18.0.5"},
		{"foo.org", "198.18.0.4"},
		{"foo.mihomo.dev", "1.1.1.1"},
	}

	for _, pair := range list {
		rr := exchange(t, pair.domain, dns.TypeA)
		require.Len(t, rr, 1)
		require.IsType(t, &dns.A{}, rr[0])
		assert.Equal(t, pair.ip, rr[0].(*dns.A).A.String())
	}

	rr := exchange(t, "dual.example.test", dns.TypeAAAA)
	require.Len(t, rr, 1)
	require.IsType(t, &dns.AAAA{}, rr[0])
	assert.Equal(t, "2001:db8::1", rr[0].(*dns.AAAA).AAAA.String())
	assert.Empty(t, exchange(t, "v4.example.test", dns.TypeAAAA))
}
