package common

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Flutter writes through a private temporary file and renames only after SHA-256 verification.
// The active rule must adopt it without requiring a native updater event or a restart.
func TestDNSSeedAdoptsExternallyInstalledFullFile(t *testing.T) {
	oldHome, oldSource := C.Path.HomeDir(), geodata.GeoSiteUrl()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	geodata.SetGeoSiteUrl("https://geo.yuetong.app/geox/geosite.dat")
	geodata.ClearGeoSiteCache()
	t.Cleanup(func() { geodata.ClearGeoSiteCache(); geodata.SetGeoSiteUrl(oldSource); C.SetHomeDir(oldHome) })
	rule, err := NewDNSGEOSITE("private", "dns.nameserver-policy", true)
	require.NoError(t, err)
	require.True(t, rule.MatchDomain("office-printer"))
	require.False(t, rule.MatchDomain("new.example.com"))
	data, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{CountryCode: "PRIVATE", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "new.example.com"}}}}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gEosIte.dAt"), data, 0600))
	rule.dnsSource.nextProbe.Store(0)
	require.True(t, rule.MatchDomain("new.example.com"))
	require.False(t, rule.MatchDomain("office-printer"))
	require.Equal(t, "gEosIte.dAt", *rule.dnsSource.live.Load())
}

func TestDNSSeedAdoptsMixedCaseIPv4AndIPv6(t *testing.T) {
	oldHome, oldSource, oldMode := C.Path.HomeDir(), geodata.GeoIpUrl(), geodata.GeodataMode()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	geodata.SetGeodataMode(true)
	geodata.SetGeoIpUrl("https://geo.yuetong.app/geox/geoip.dat")
	geodata.ClearGeoIPCache()
	t.Cleanup(func() {
		geodata.ClearGeoIPCache()
		geodata.SetGeoIpUrl(oldSource)
		geodata.SetGeodataMode(oldMode)
		C.SetHomeDir(oldHome)
	})
	rule, err := NewDNSGEOIP("cn", "dns.fallback-filter.geoip", false, true, true)
	require.NoError(t, err)
	filter := rule.DnsFallbackFilter()
	v4, v6 := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:4860:4860::8888")
	require.True(t, filter.MatchIp(v4))
	require.True(t, filter.MatchIp(v6))
	full := &router.GeoIPList{Entry: []*router.GeoIP{{CountryCode: "CN", Cidr: []*router.CIDR{{Ip: v4.AsSlice(), Prefix: 32}, {Ip: v6.AsSlice(), Prefix: 128}}}}}
	data, err := proto.Marshal(full)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gEOIp.DaT"), data, 0600))
	rule.dnsSource.nextProbe.Store(0)
	require.False(t, filter.MatchIp(v4))
	require.False(t, filter.MatchIp(v6))
	require.Equal(t, "gEOIp.DaT", *rule.dnsSource.live.Load())
}

func TestStandardRulesUseEmbeddedGeoSeedWhenDatMissing(t *testing.T) {
	oldHome, oldSite, oldIP, oldMode := C.Path.HomeDir(), geodata.GeoSiteUrl(), geodata.GeoIpUrl(), geodata.GeodataMode()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	geodata.SetGeodataMode(true)
	geodata.SetGeoSiteUrl("https://geo.yuetong.app/geox/geosite.dat")
	geodata.SetGeoIpUrl("https://geo.yuetong.app/geox/geoip.dat")
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()
	t.Cleanup(func() {
		geodata.ClearGeoSiteCache()
		geodata.ClearGeoIPCache()
		geodata.SetGeoSiteUrl(oldSite)
		geodata.SetGeoIpUrl(oldIP)
		geodata.SetGeodataMode(oldMode)
		C.SetHomeDir(oldHome)
	})

	for _, code := range []string{"cn", "private", "geolocation-!cn", "gfw"} {
		gs, err := NewGEOSITE(code, "DIRECT")
		require.NoError(t, err, "NewGEOSITE(%q) must start offline via embedded seed", code)
		require.Greater(t, gs.GetRecodeSize(), 0, code)
	}
	require.NoFileExists(t, filepath.Join(dir, "GeoSite.dat"))

	cnIP, err := NewGEOIP("CN", "DIRECT", false, true)
	require.NoError(t, err)
	require.True(t, cnIP.MatchIp(netip.MustParseAddr("223.5.5.5")))
	require.False(t, cnIP.MatchIp(netip.MustParseAddr("8.8.8.8")))
	require.NoFileExists(t, filepath.Join(dir, "GeoIP.dat"))
}

func TestCorruptExistingGeoDatSelfHealsAndFallsBackToEmbeddedDNSSeed(t *testing.T) {
	oldHome, oldSite, oldIP, oldMode := C.Path.HomeDir(), geodata.GeoSiteUrl(), geodata.GeoIpUrl(), geodata.GeodataMode()
	oldSiteName, oldIPName := C.GeositeName, C.GeoipName
	dir := t.TempDir()
	C.SetHomeDir(dir)
	geodata.SetGeodataMode(true)
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()
	t.Cleanup(func() {
		geodata.ClearGeoSiteCache()
		geodata.ClearGeoIPCache()
		geodata.SetGeoSiteUrl(oldSite)
		geodata.SetGeoIpUrl(oldIP)
		geodata.SetGeodataMode(oldMode)
		C.GeositeName, C.GeoipName = oldSiteName, oldIPName
		C.SetHomeDir(oldHome)
	})

	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			// HTTP 502 HTML error response
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(bytes.Repeat([]byte("<html>502 Bad Gateway</html>"), 80))
		case 1:
			// HTTP 200 with >=1024B and 0x0a leading byte, so downloadToPath succeeds,
			// BUT corrupt inner protobuf payload so post-download Verify() MUST fail
			// and remove the invalid .dat file from disk!
			w.WriteHeader(http.StatusOK)
			corruptProto := append([]byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x7f}, bytes.Repeat([]byte{0xab}, 2048)...)
			_, _ = w.Write(corruptProto)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1) Pre-existing corrupt GeoSite.dat + HTTP 502 retry download:
	//    InitGeoSite must remove the corrupt GeoSite.dat and leave no .dat or .tmp behind.
	corruptSitePath := filepath.Join(dir, "GeoSite.dat")
	require.NoError(t, os.WriteFile(corruptSitePath, []byte("<html>403 Forbidden</html>"), 0o600))
	geodata.SetGeoSiteUrl(srv.URL + "/geosite.dat")
	mode.Store(0)
	require.Error(t, geodata.InitGeoSite())
	require.NoFileExists(t, corruptSitePath, "corrupt GeoSite.dat must be removed when retry download fails with 502")
	require.NoFileExists(t, corruptSitePath+".tmp")

	// 2) Pre-existing mixed-case corrupt gEosIte.dAt + HTTP 200 invalid protobuf body (>=1024B, 0x0a):
	//    post-download Verify() must reject AND remove the newly downloaded corrupt file!
	mixedSitePath := filepath.Join(dir, "gEosIte.dAt")
	require.NoError(t, os.WriteFile(mixedSitePath, []byte("corrupt-geosite-bytes"), 0o600))
	geodata.ClearGeoSiteCache()
	mode.Store(1)
	require.Error(t, geodata.InitGeoSite())
	require.NoFileExists(t, mixedSitePath)
	require.NoFileExists(t, corruptSitePath, "post-download Verify failure must remove invalid GeoSite.dat")
	require.NoFileExists(t, corruptSitePath+".tmp")

	// 3) Same two checks for GeoIP.dat (502 retry failure AND post-download Verify failure):
	corruptIPPath := filepath.Join(dir, "GeoIP.dat")
	require.NoError(t, os.WriteFile(corruptIPPath, []byte("<html>502</html>"), 0o600))
	geodata.SetGeoIpUrl(srv.URL + "/geoip.dat")
	geodata.ClearGeoIPCache()
	mode.Store(0)
	require.Error(t, geodata.InitGeoIP())
	require.NoFileExists(t, corruptIPPath, "corrupt GeoIP.dat must be removed when retry download fails with 502")

	require.NoError(t, os.WriteFile(corruptIPPath, []byte("corrupt-geoip-bytes"), 0o600))
	geodata.ClearGeoIPCache()
	mode.Store(1)
	require.Error(t, geodata.InitGeoIP())
	require.NoFileExists(t, corruptIPPath, "post-download Verify failure must remove invalid GeoIP.dat")

	// 4) Because corrupt GeoSite.dat and GeoIP.dat were cleaned up from disk,
	//    seed-eligible NewGEOSITE and NewGEOIP rules immediately fall back to
	//    embedded DNS geo seeds offline with zero leftover poison!
	geodata.SetGeoSiteUrl("https://geo.yuetong.app/geox/geosite.dat")
	geodata.SetGeoIpUrl("https://geo.yuetong.app/geox/geoip.dat")
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()

	for _, code := range []string{"cn", "private", "geolocation-!cn", "gfw"} {
		gs, err := NewGEOSITE(code, "DIRECT")
		require.NoError(t, err, "NewGEOSITE(%q) must fall back to embedded seed after corrupt .dat cleanup", code)
		require.Greater(t, gs.GetRecodeSize(), 0, code)
	}
	require.True(t, func() bool {
		gsCN, err := NewGEOSITE("cn", "DIRECT")
		require.NoError(t, err)
		return gsCN.MatchDomain("www.baidu.com")
	}())

	cnIP, err := NewGEOIP("CN", "DIRECT", false, true)
	require.NoError(t, err)
	require.True(t, cnIP.MatchIp(netip.MustParseAddr("223.5.5.5")))
	require.False(t, cnIP.MatchIp(netip.MustParseAddr("8.8.8.8")))
}
