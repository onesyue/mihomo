package tunnel

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	rc "github.com/metacubex/mihomo/rules/common"
	"github.com/stretchr/testify/require"
)

func TestResolveMetadataAndroidTUNFakeIPPackageAttribution(t *testing.T) {
	origResolver := process.DefaultPackageNameResolver
	origFindProcessMode := FindProcessMode()
	origMode := Mode()
	origProxies := Proxies()
	origProviders := Providers()
	origRules := Rules()
	origRuleProviders := RuleProviders()
	t.Cleanup(func() {
		process.DefaultPackageNameResolver = origResolver
		SetFindProcessMode(origFindProcessMode)
		SetMode(origMode)
		UpdateProxies(origProxies, origProviders)
		UpdateRules(origRules, nil, origRuleProviders)
	})

	var dummyResets atomic.Int32
	directProxy := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "DIRECT", resets: &dummyResets}}
	proxyOut := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "PROXY", resets: &dummyResets}}
	UpdateProxies(map[string]C.Proxy{"DIRECT": directProxy, "GLOBAL": directProxy, "PROXY": proxyOut}, nil)
	UpdateRules(nil, nil, nil)
	SetMode(Direct)

	// 1) FindProcessOff + DefaultPackageNameResolver installed + C.TUN TCP Fake-IP:
	//    preHandleMetadata cleared DstIP to netip.Addr{}, while RawDstAddr still holds
	//    198.18.0.42:443. Resolver must see DstIP == 198.18.0.42 (unmapped), populate
	//    metadata.Process, and leave metadata.DstIP invalid so Fake-IP routing holds.
	var resolverCalls atomic.Int32
	var seenLookup C.Metadata
	process.DefaultPackageNameResolver = func(m *C.Metadata) (string, error) {
		resolverCalls.Add(1)
		seenLookup = *m
		return "com.openai.chatgpt", nil
	}
	SetFindProcessMode(process.FindProcessOff)

	tcpFakeIPMeta := &C.Metadata{
		NetWork:    C.TCP,
		Type:       C.TUN,
		SrcIP:      netip.MustParseAddr("172.19.0.1"),
		SrcPort:    54321,
		DstIP:      netip.Addr{},
		DstPort:    443,
		Host:       "api.openai.com",
		DNSMode:    C.DNSFakeIP,
		RawDstAddr: &net.TCPAddr{IP: net.IPv4(198, 18, 0, 42), Port: 443},
	}

	_, _, err := resolveMetadata(tcpFakeIPMeta)
	require.NoError(t, err)
	require.Equal(t, int32(1), resolverCalls.Load())
	require.Equal(t, C.TCP, seenLookup.NetWork)
	require.Equal(t, netip.MustParseAddr("172.19.0.1"), seenLookup.SrcIP)
	require.Equal(t, uint16(54321), seenLookup.SrcPort)
	require.Equal(t, netip.MustParseAddr("198.18.0.42"), seenLookup.DstIP)
	require.True(t, seenLookup.DstIP.Is4(), "net.IPv4 slice must be unmapped to 4-byte IPv4 netip.Addr")
	require.Equal(t, uint16(443), seenLookup.DstPort)
	require.Equal(t, "com.openai.chatgpt", tcpFakeIPMeta.Process)
	require.False(t, tcpFakeIPMeta.DstIP.IsValid(), "Fake-IP metadata.DstIP must remain cleared for outbound dialing")

	// 2) C.TUN UDP Fake-IP with *net.UDPAddr RawDstAddr also resolves cleanly and keeps DstIP invalid.
	udpFakeIPMeta := &C.Metadata{
		NetWork:    C.UDP,
		Type:       C.TUN,
		SrcIP:      netip.MustParseAddr("172.19.0.1"),
		SrcPort:    55555,
		DstIP:      netip.Addr{},
		DstPort:    443,
		Host:       "quic.openai.com",
		DNSMode:    C.DNSFakeIP,
		RawDstAddr: &net.UDPAddr{IP: net.IPv4(198, 18, 0, 99), Port: 443},
	}
	_, _, err = resolveMetadata(udpFakeIPMeta)
	require.NoError(t, err)
	require.Equal(t, int32(2), resolverCalls.Load())
	require.Equal(t, C.UDP, seenLookup.NetWork)
	require.Equal(t, netip.MustParseAddr("198.18.0.99"), seenLookup.DstIP)
	require.Equal(t, "com.openai.chatgpt", udpFakeIPMeta.Process)
	require.False(t, udpFakeIPMeta.DstIP.IsValid())

	// 3) Under FindProcessOff, non-TUN connections (e.g. HTTP/SOCKS mixed-port) must NOT invoke resolver.
	nonTunMeta := &C.Metadata{
		NetWork:    C.TCP,
		Type:       C.HTTP,
		SrcIP:      netip.MustParseAddr("127.0.0.1"),
		SrcPort:    51234,
		DstIP:      netip.Addr{},
		DstPort:    443,
		Host:       "example.com",
		RawDstAddr: &net.TCPAddr{IP: net.IPv4(198, 18, 0, 50), Port: 443},
	}
	_, _, err = resolveMetadata(nonTunMeta)
	require.NoError(t, err)
	require.Equal(t, int32(2), resolverCalls.Load())
	require.Empty(t, nonTunMeta.Process)

	// 4) Under FindProcessOff when DefaultPackageNameResolver == nil, metadata.Process stays "".
	process.DefaultPackageNameResolver = nil
	noResolverMeta := &C.Metadata{
		NetWork:    C.TCP,
		Type:       C.TUN,
		SrcIP:      netip.MustParseAddr("172.19.0.1"),
		SrcPort:    54322,
		DstIP:      netip.Addr{},
		DstPort:    443,
		Host:       "api.openai.com",
		DNSMode:    C.DNSFakeIP,
		RawDstAddr: &net.TCPAddr{IP: net.IPv4(198, 18, 0, 42), Port: 443},
	}
	_, _, err = resolveMetadata(noResolverMeta)
	require.NoError(t, err)
	require.Empty(t, noResolverMeta.Process)
	require.False(t, noResolverMeta.DstIP.IsValid())

	// 5) Under FindProcessAlways when OS FindProcessName fails (e.g. Android 10+ /proc/net SELinux block
	//    or unowned synthetic TUN tuple), FindProcess falls back to resolvePackageFromResolver with Fake-IP RawDstAddr.
	process.DefaultPackageNameResolver = func(m *C.Metadata) (string, error) {
		resolverCalls.Add(1)
		seenLookup = *m
		return "org.telegram.messenger", nil
	}
	SetFindProcessMode(process.FindProcessAlways)
	alwaysMeta := &C.Metadata{
		NetWork:    C.TCP,
		Type:       C.TUN,
		SrcIP:      netip.MustParseAddr("172.19.0.1"),
		SrcPort:    65431,
		DstIP:      netip.Addr{},
		DstPort:    443,
		Host:       "web.telegram.org",
		DNSMode:    C.DNSFakeIP,
		RawDstAddr: &net.TCPAddr{IP: net.IPv4(198, 18, 1, 88), Port: 443},
	}
	_, _, err = resolveMetadata(alwaysMeta)
	require.NoError(t, err)
	require.Equal(t, int32(3), resolverCalls.Load())
	require.Equal(t, netip.MustParseAddr("198.18.1.88"), seenLookup.DstIP)
	require.Equal(t, "org.telegram.messenger", alwaysMeta.Process)
	require.False(t, alwaysMeta.DstIP.IsValid())

	// 6) Under FindProcessStrict in Rule mode, a real PROCESS-NAME rule invokes helper.FindProcess()
	//    which resolves the Android package via RawDstAddr Fake-IP and matches the rule.
	SetFindProcessMode(process.FindProcessStrict)
	SetMode(Rule)
	procRule, err := rc.NewProcess("org.telegram.messenger", "PROXY", C.ProcessName)
	require.NoError(t, err)
	UpdateRules([]C.Rule{procRule}, nil, nil)
	strictMeta := &C.Metadata{
		NetWork:    C.TCP,
		Type:       C.TUN,
		SrcIP:      netip.MustParseAddr("172.19.0.1"),
		SrcPort:    65432,
		DstIP:      netip.Addr{},
		DstPort:    443,
		Host:       "api.telegram.org",
		DNSMode:    C.DNSFakeIP,
		RawDstAddr: &net.TCPAddr{IP: net.IPv4(198, 18, 1, 89), Port: 443},
	}
	matchedProxy, _, err := resolveMetadata(strictMeta)
	require.NoError(t, err)
	require.Same(t, proxyOut, matchedProxy)
	require.Equal(t, int32(4), resolverCalls.Load())
	require.Equal(t, netip.MustParseAddr("198.18.1.89"), seenLookup.DstIP)
	require.Equal(t, "org.telegram.messenger", strictMeta.Process)
	require.False(t, strictMeta.DstIP.IsValid())
}
