package sing_tun

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/checksum"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/tunnel"
	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
	"github.com/stretchr/testify/require"
)

type captureTun struct {
	mu      sync.Mutex
	packets [][]byte
	protos  []tcpip.NetworkProtocolNumber
	notify  chan []byte
}

func newCaptureTun() *captureTun {
	return &captureTun{notify: make(chan []byte, 32)}
}

func (c *captureTun) Read([]byte) (int, error) { return 0, nil }
func (c *captureTun) Close() error             { return nil }

func (c *captureTun) Write(p []byte) (int, error) {
	raw := p
	if tun.PacketOffset > 0 && len(raw) >= tun.PacketOffset {
		raw = raw[tun.PacketOffset:]
	}
	cp := bytes.Clone(raw)
	c.mu.Lock()
	c.packets = append(c.packets, cp)
	c.mu.Unlock()
	select {
	case c.notify <- cp:
	default:
	}
	return len(p), nil
}

func (c *captureTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	joined := bytes.Join(pkt.AsSlices(), nil)
	c.mu.Lock()
	c.packets = append(c.packets, joined)
	c.protos = append(c.protos, pkt.NetworkProtocolNumber)
	c.mu.Unlock()
	select {
	case c.notify <- joined:
	default:
	}
	return len(joined), nil
}

func (c *captureTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return nil, stack.NICOptions{}, nil
}

func (c *captureTun) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.packets)
}

type noopPacketWriter struct{}

func (noopPacketWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}

type singleProxyProvider struct {
	P.ProxyProvider
	name    string
	proxies []C.Proxy
}

func (p *singleProxyProvider) Name() string               { return p.name }
func (p *singleProxyProvider) Proxies() []C.Proxy         { return p.proxies }
func (p *singleProxyProvider) VehicleType() P.VehicleType { return P.Compatible }
func (p *singleProxyProvider) Type() P.ProviderType       { return P.Proxy }
func (p *singleProxyProvider) Initial() error             { return nil }
func (p *singleProxyProvider) Update() error              { return nil }
func (p *singleProxyProvider) Touch()                     {}
func (p *singleProxyProvider) HealthCheck()               {}
func (p *singleProxyProvider) Version() uint32            { return 1 }

func TestBuildICMPv4PortUnreachablePacket(t *testing.T) {
	src := netip.MustParseAddrPort("198.18.0.1:54321")
	dst := netip.MustParseAddrPort("198.18.0.42:443")
	payload := bytes.Repeat([]byte{0xc3, 0x00, 0x00, 0x01, 0x08, 0xaa, 0xbb, 0xcc}, 150) // 1200-byte QUIC Initial

	raw, ipVer, ok := buildICMPPortUnreachablePacket(src, dst, payload, []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")})
	require.True(t, ok)
	require.Equal(t, header.IPv4Version, ipVer)

	outerIP := header.IPv4(raw)
	require.True(t, outerIP.IsValid(len(raw)))
	require.True(t, outerIP.IsChecksumValid())
	require.Equal(t, uint8(header.ICMPv4ProtocolNumber), outerIP.Protocol())
	require.Equal(t, tcpip.AddrFrom4(dst.Addr().As4()), outerIP.SourceAddress())
	require.Equal(t, tcpip.AddrFrom4(src.Addr().As4()), outerIP.DestinationAddress())

	icmp4 := header.ICMPv4(outerIP.Payload())
	require.Equal(t, header.ICMPv4DstUnreachable, icmp4.Type())
	require.Equal(t, header.ICMPv4PortUnreachable, icmp4.Code())
	require.Equal(t, uint16(0xffff), checksum.Checksum(icmp4, 0))

	embedded := icmp4.Payload()
	require.Equal(t, header.IPv4MinimumSize+header.UDPMinimumSize+maxICMPv4QuotedUDPPayload, len(embedded))
	innerIP := header.IPv4(embedded[:header.IPv4MinimumSize])
	require.Equal(t, int(header.IPv4MinimumSize), int(innerIP.HeaderLength()))
	require.True(t, innerIP.IsChecksumValid())
	require.Equal(t, uint8(header.UDPProtocolNumber), innerIP.Protocol())
	require.Equal(t, uint16(header.IPv4MinimumSize+header.UDPMinimumSize+len(payload)), innerIP.TotalLength())
	require.Equal(t, tcpip.AddrFrom4(src.Addr().As4()), innerIP.SourceAddress())
	require.Equal(t, tcpip.AddrFrom4(dst.Addr().As4()), innerIP.DestinationAddress())

	innerUDP := header.UDP(embedded[header.IPv4MinimumSize : header.IPv4MinimumSize+header.UDPMinimumSize])
	require.Equal(t, src.Port(), innerUDP.SourcePort())
	require.Equal(t, dst.Port(), innerUDP.DestinationPort())
	require.Equal(t, uint16(header.UDPMinimumSize+len(payload)), innerUDP.Length())
	require.True(t, innerUDP.IsChecksumValid(innerIP.SourceAddress(), innerIP.DestinationAddress(), checksum.Checksum(payload, 0)))
	require.Equal(t, payload[:maxICMPv4QuotedUDPPayload], embedded[header.IPv4MinimumSize+header.UDPMinimumSize:])
}

func TestBuildICMPv6PortUnreachablePacket(t *testing.T) {
	src := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:55123")
	dst := netip.MustParseAddrPort("[2607:f8b0:4005:80a::200e]:443")
	payload := bytes.Repeat([]byte{0xc0, 0x00, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef}, 150) // 1200-byte QUIC Initial

	raw, ipVer, ok := buildICMPPortUnreachablePacket(src, dst, payload, nil)
	require.True(t, ok)
	require.Equal(t, header.IPv6Version, ipVer)
	require.LessOrEqual(t, len(raw), header.IPv6MinimumMTU)

	outerIP := header.IPv6(raw)
	require.True(t, outerIP.IsValid(len(raw)))
	require.Equal(t, header.ICMPv6ProtocolNumber, outerIP.TransportProtocol())
	require.Equal(t, tcpip.AddrFrom16(dst.Addr().As16()), outerIP.SourceAddress())
	require.Equal(t, tcpip.AddrFrom16(src.Addr().As16()), outerIP.DestinationAddress())

	icmp6 := header.ICMPv6(outerIP.Payload())
	require.Equal(t, header.ICMPv6DstUnreachable, icmp6.Type())
	require.Equal(t, header.ICMPv6PortUnreachable, icmp6.Code())
	pseudo := header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, outerIP.SourceAddress(), outerIP.DestinationAddress(), uint16(len(icmp6)))
	require.Equal(t, uint16(0xffff), checksum.Checksum(icmp6, pseudo))

	embedded := icmp6.Payload()
	require.Equal(t, header.IPv6MinimumSize+header.UDPMinimumSize+maxICMPv6QuotedUDPPayload, len(embedded))
	innerIP := header.IPv6(embedded[:header.IPv6MinimumSize])
	require.Equal(t, header.UDPProtocolNumber, innerIP.TransportProtocol())
	require.Equal(t, uint16(header.UDPMinimumSize+len(payload)), innerIP.PayloadLength())
	require.Equal(t, tcpip.AddrFrom16(src.Addr().As16()), innerIP.SourceAddress())
	require.Equal(t, tcpip.AddrFrom16(dst.Addr().As16()), innerIP.DestinationAddress())

	innerUDP := header.UDP(embedded[header.IPv6MinimumSize : header.IPv6MinimumSize+header.UDPMinimumSize])
	require.Equal(t, src.Port(), innerUDP.SourcePort())
	require.Equal(t, dst.Port(), innerUDP.DestinationPort())
	require.Equal(t, uint16(header.UDPMinimumSize+len(payload)), innerUDP.Length())
	require.True(t, innerUDP.IsChecksumValid(innerIP.SourceAddress(), innerIP.DestinationAddress(), checksum.Checksum(payload, 0)))
	require.Equal(t, payload[:maxICMPv6QuotedUDPPayload], embedded[header.IPv6MinimumSize+header.UDPMinimumSize:])
}

func TestCanSendICMPPortUnreachableExclusionsAndRateLimit(t *testing.T) {
	subnets := []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}
	cases := []struct {
		name string
		src  string
		dst  string
	}{
		{name: "ipv4_unspecified_src", src: "0.0.0.0:12345", dst: "1.1.1.1:443"},
		{name: "ipv4_unspecified_dst", src: "172.19.0.1:12345", dst: "0.0.0.0:443"},
		{name: "ipv4_this_network", src: "0.1.2.3:12345", dst: "1.1.1.1:443"},
		{name: "ipv4_multicast_dst", src: "172.19.0.1:12345", dst: "224.0.0.251:5353"},
		{name: "ipv4_multicast_src", src: "239.255.255.250:1900", dst: "1.1.1.1:443"},
		{name: "ipv4_limited_broadcast", src: "172.19.0.1:12345", dst: "255.255.255.255:443"},
		{name: "ipv4_subnet_directed_broadcast", src: "172.19.0.1:12345", dst: "172.19.0.3:443"},
		{name: "ipv6_unspecified_src", src: "[::]:12345", dst: "[2606:4700:4700::1111]:443"},
		{name: "ipv6_multicast_dst", src: "[fdfe:dcba:9876::1]:12345", dst: "[ff02::fb]:5353"},
		{name: "zero_port", src: "172.19.0.1:0", dst: "1.1.1.1:443"},
		{name: "family_mismatch", src: "172.19.0.1:12345", dst: "[2606:4700:4700::1111]:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := buildICMPPortUnreachablePacket(netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst), []byte("quic"), subnets)
			require.False(t, ok)
		})
	}

	limiter := newUDPRejectLimiter(10, 3)
	now := time.Unix(1700000000, 0)
	require.True(t, limiter.allow(now))
	require.True(t, limiter.allow(now))
	require.True(t, limiter.allow(now))
	require.False(t, limiter.allow(now))
	require.True(t, limiter.allow(now.Add(150*time.Millisecond)))
}

func TestTunnelUDPRejectEmitsICMPWhileRejectDropStaysSilent(t *testing.T) {
	prevStatus := tunnel.Status()
	prevMode := tunnel.Mode()
	prevFindProcess := tunnel.FindProcessMode()
	prevProxies := tunnel.Proxies()
	prevProviders := tunnel.Providers()
	prevRules := tunnel.Rules()
	prevRuleProviders := tunnel.RuleProviders()
	t.Cleanup(func() {
		tunnel.UpdateRules(prevRules, nil, prevRuleProviders)
		tunnel.UpdateProxies(prevProxies, prevProviders)
		tunnel.SetMode(prevMode)
		tunnel.SetFindProcessMode(prevFindProcess)
		switch prevStatus {
		case tunnel.Suspend:
			tunnel.OnSuspend()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		case tunnel.Running:
			tunnel.OnRunning()
		}
	})

	rejectProxy := adapter.NewProxy(outbound.NewReject())
	rejectDropProxy := adapter.NewProxy(outbound.NewRejectDrop())
	directProxy := adapter.NewProxy(outbound.NewDirect())
	groupProvider := &singleProxyProvider{name: "test-group", proxies: []C.Proxy{rejectProxy, rejectDropProxy}}
	rawSelector, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: "QUIC-GROUP"},
		outboundgroup.SelectorOption{},
		rejectProxy,
		[]P.ProxyProvider{groupProvider},
	)
	require.NoError(t, err)
	groupReject := adapter.NewProxy(rawSelector)

	rReject, err := rules.ParseRule("DST-PORT", "443", "REJECT", nil, nil)
	require.NoError(t, err)
	rGroupReject, err := rules.ParseRule("DST-PORT", "8443", "QUIC-GROUP", nil, nil)
	require.NoError(t, err)
	rRejectDrop, err := rules.ParseRule("DST-PORT", "9443", "REJECT-DROP", nil, nil)
	require.NoError(t, err)

	tunnel.SetFindProcessMode(process.FindProcessOff)
	tunnel.SetMode(tunnel.Rule)
	tunnel.UpdateProxies(map[string]C.Proxy{
		"DIRECT":      directProxy,
		"REJECT":      rejectProxy,
		"REJECT-DROP": rejectDropProxy,
		"QUIC-GROUP":  groupReject,
	}, nil)
	tunnel.UpdateRules([]C.Rule{rReject, rGroupReject, rRejectDrop}, nil, nil)
	tunnel.OnRunning()

	capTun := newCaptureTun()
	l := &Listener{
		options: LC.Tun{
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		},
		tunIf:         capTun,
		rejectLimiter: newDefaultUDPRejectLimiter(),
	}
	handler, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:       tunnel.Tunnel,
		Type:         C.TUN,
		RejectPacket: l.rejectUDPPacket,
	})
	require.NoError(t, err)

	sendTUNUDP := func(src, dst string, body []byte) {
		srcAP := netip.MustParseAddrPort(src)
		dstAP := netip.MustParseAddrPort(dst)
		b := buf.NewSize(len(body))
		_, _ = b.Write(body)
		handler.NewPacket(
			context.Background(),
			srcAP,
			b,
			M.Metadata{
				Source:      M.SocksaddrFromNetIP(srcAP),
				Destination: M.SocksaddrFromNetIP(dstAP),
			},
			func(N.PacketConn) N.PacketWriter { return noopPacketWriter{} },
		)
	}

	// 1. REJECT on IPv4 UDP/443 -> emits ICMPv4 Port Unreachable (3/3)
	sendTUNUDP("198.18.0.1:50001", "198.18.0.99:443", []byte("quic-initial-v4"))
	select {
	case pkt := <-capTun.notify:
		ip4 := header.IPv4(pkt)
		require.True(t, ip4.IsChecksumValid())
		icmp4 := header.ICMPv4(ip4.Payload())
		require.Equal(t, header.ICMPv4DstUnreachable, icmp4.Type())
		require.Equal(t, header.ICMPv4PortUnreachable, icmp4.Code())
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for IPv4 ICMP Port Unreachable on C.Reject")
	}

	// 2. Selector -> REJECT on IPv6 UDP/8443 -> emits ICMPv6 Port Unreachable (1/4)
	sendTUNUDP("[fdfe:dcba:9876::1]:50002", "[2606:4700:4700::1111]:8443", []byte("quic-initial-v6"))
	select {
	case pkt := <-capTun.notify:
		ip6 := header.IPv6(pkt)
		require.True(t, ip6.IsValid(len(pkt)))
		icmp6 := header.ICMPv6(ip6.Payload())
		require.Equal(t, header.ICMPv6DstUnreachable, icmp6.Type())
		require.Equal(t, header.ICMPv6PortUnreachable, icmp6.Code())
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for IPv6 ICMPv6 Port Unreachable on Selector->C.Reject")
	}

	// 3. REJECT-DROP, multicast, and directed broadcast must NOT emit any ICMP response
	before := capTun.count()
	sendTUNUDP("198.18.0.1:50003", "198.18.0.99:9443", []byte("reject-drop-silent"))
	sendTUNUDP("198.18.0.1:50004", "224.0.0.251:443", []byte("multicast-silent"))
	sendTUNUDP("198.18.0.1:50005", "198.18.0.3:443", []byte("broadcast-silent"))
	time.Sleep(80 * time.Millisecond)
	require.Equal(t, before, capTun.count())

	// 4. Closed listener must never write to tunIf
	require.NoError(t, l.Close())
	require.False(t, l.rejectUDPPacket(
		netip.MustParseAddrPort("198.18.0.1:50006"),
		netip.MustParseAddrPort("198.18.0.99:443"),
		[]byte("after-close"),
	))
	require.Equal(t, before, capTun.count())
}
