package geodata

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func buildValidPaddedGeoSitePayload(t *testing.T, code string) []byte {
	t.Helper()
	domains := make([]*router.Domain, 0, 64)
	for i := range 64 {
		domains = append(domains, &router.Domain{
			Type:  router.Domain_Full,
			Value: "mirror-node-entry-" + string(rune('a'+(i%26))) + ".geodata-verification.example.com",
		})
	}
	raw, err := proto.Marshal(&router.GeoSiteList{
		Entry: []*router.GeoSite{
			{
				CountryCode: code,
				Domain:      domains,
			},
		},
	})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw), int(minGeoDataDownloadBytes))
	require.Equal(t, byte(0x0a), raw[0])
	return raw
}

func TestDownloadToPathAtomicValidationAndErrorRejection(t *testing.T) {
	require.Equal(t, 12*time.Second, defaultGeoDownloadTimeout)
	require.Equal(t, 12*time.Second, geoDownloadTimeout)

	oldHome := C.Path.HomeDir()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	t.Cleanup(func() {
		C.SetHomeDir(oldHome)
	})

	validPayload := buildValidPaddedGeoSitePayload(t, "CN")

	type responseSpec struct {
		status int
		body   []byte
	}
	var currentResp responseSpec

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(currentResp.status)
		if len(currentResp.body) > 0 {
			_, _ = w.Write(currentResp.body)
		}
	}))
	defer srv.Close()

	targetRel := "GeoSite.dat"
	targetAbs := filepath.Join(dir, targetRel)
	tmpAbs := targetAbs + ".tmp"

	badCases := []struct {
		name    string
		spec    responseSpec
		wantErr string
	}{
		{
			name: "HTTP 502 Bad Gateway HTML",
			spec: responseSpec{
				status: http.StatusBadGateway,
				body:   bytes.Repeat([]byte("<html><body>502 Bad Gateway</body></html>\n"), 64),
			},
			wantErr: "unexpected HTTP status 502",
		},
		{
			name: "HTTP 404 Not Found",
			spec: responseSpec{
				status: http.StatusNotFound,
				body:   bytes.Repeat([]byte("404 not found\n"), 128),
			},
			wantErr: "unexpected HTTP status 404",
		},
		{
			name: "HTTP 200 HTML captive portal bad magic byte",
			spec: responseSpec{
				status: http.StatusOK,
				body:   bytes.Repeat([]byte("<!DOCTYPE html><html>captive portal</html>"), 64),
			},
			wantErr: "invalid protobuf header byte",
		},
		{
			name: "HTTP 200 truncated protobuf below 1024 bytes",
			spec: responseSpec{
				status: http.StatusOK,
				body:   append([]byte{0x0a}, bytes.Repeat([]byte{0x01}, 1022)...),
			},
			wantErr: "geodata payload too small",
		},
		{
			name: "HTTP 200 empty body",
			spec: responseSpec{
				status: http.StatusOK,
				body:   nil,
			},
			wantErr: "geodata payload too small",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			currentResp = tc.spec
			err := downloadToPath(srv.URL, targetRel)
			require.Error(t, err)
			require.ErrorContains(t, err, tc.wantErr)
			require.NoFileExists(t, targetAbs, "failed download must never create GeoSite.dat")
			require.NoFileExists(t, tmpAbs, "failed download must clean up .tmp file")
		})
	}

	// Valid >=1024B protobuf starting with 0x0a commits atomically via .tmp -> GeoSite.dat.
	currentResp = responseSpec{
		status: http.StatusOK,
		body:   validPayload,
	}
	require.NoError(t, downloadToPath(srv.URL, targetRel))
	require.FileExists(t, targetAbs)
	require.NoFileExists(t, tmpAbs)
	gotBytes, err := os.ReadFile(targetAbs)
	require.NoError(t, err)
	require.Equal(t, validPayload, gotBytes)

	// A subsequent failed download (e.g. 502 or HTML) MUST NOT corrupt or truncate
	// the previously committed valid GeoSite.dat on disk!
	currentResp = responseSpec{
		status: http.StatusBadGateway,
		body:   bytes.Repeat([]byte("<html>502</html>"), 128),
	}
	require.Error(t, downloadToPath(srv.URL, targetRel))
	require.NoFileExists(t, tmpAbs)
	after502Bytes, err := os.ReadFile(targetAbs)
	require.NoError(t, err)
	require.Equal(t, validPayload, after502Bytes, "atomic .tmp download must leave existing GeoSite.dat untouched on failure")

	currentResp = responseSpec{
		status: http.StatusOK,
		body:   bytes.Repeat([]byte("<html>200 captive portal</html>"), 128),
	}
	require.Error(t, downloadToPath(srv.URL, targetRel))
	require.NoFileExists(t, tmpAbs)
	afterHTMLBytes, err := os.ReadFile(targetAbs)
	require.NoError(t, err)
	require.Equal(t, validPayload, afterHTMLBytes, "bad-magic .tmp download must leave existing GeoSite.dat untouched")
}

func TestDownloadToPathFastBoundedTimeoutAndSymlinkConfinement(t *testing.T) {
	oldHome := C.Path.HomeDir()
	oldTimeout := geoDownloadTimeout
	oldDialTimeout := geoDownloadDialTimeout
	oldTLSTimeout := geoDownloadTLSTimeout
	dir := t.TempDir()
	C.SetHomeDir(dir)
	geoDownloadTimeout = 150 * time.Millisecond
	geoDownloadDialTimeout = 100 * time.Millisecond
	geoDownloadTLSTimeout = 100 * time.Millisecond
	t.Cleanup(func() {
		geoDownloadTimeout = oldTimeout
		geoDownloadDialTimeout = oldDialTimeout
		geoDownloadTLSTimeout = oldTLSTimeout
		C.SetHomeDir(oldHome)
	})

	releaseServer := make(chan struct{})
	defer close(releaseServer)
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x0a, 0x01, 0x02})
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-releaseServer:
		case <-r.Context().Done():
		}
	}))
	defer stalledSrv.Close()

	start := time.Now()
	err := downloadToPath(stalledSrv.URL, "GeoIP.dat")
	elapsed := time.Since(start)
	require.Error(t, err)
	require.Less(t, elapsed, 2*time.Second, "stalled geodata download must fail within bounded timeout")
	require.NoFileExists(t, filepath.Join(dir, "GeoIP.dat"))
	require.NoFileExists(t, filepath.Join(dir, "GeoIP.dat.tmp"))

	// Directory traversal outside HomeDir must be rejected by SafeRoot confinement.
	outsideFile := filepath.Join(t.TempDir(), "escaped.dat")
	err = downloadToPath(stalledSrv.URL, outsideFile)
	require.Error(t, err)
	require.NoFileExists(t, outsideFile)

	// Final-component symlink inside HomeDir must be rejected with ErrSymlinkTarget.
	victim := filepath.Join(dir, "victim.txt")
	require.NoError(t, os.WriteFile(victim, []byte("keep-safe"), 0o600))
	linkPath := filepath.Join(dir, "GeoSite.dat")
	if symlinkErr := os.Symlink(victim, linkPath); symlinkErr != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink requires privilege on Windows runner: %v", symlinkErr)
		}
		t.Fatal(symlinkErr)
	}

	validPayload := buildValidPaddedGeoSitePayload(t, "CN")
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(validPayload)
	}))
	defer okSrv.Close()

	err = downloadToPath(okSrv.URL, "GeoSite.dat")
	require.Error(t, err)
	require.True(t, errors.Is(err, C.ErrSymlinkTarget), "got %v, want ErrSymlinkTarget", err)
	victimData, readErr := os.ReadFile(victim)
	require.NoError(t, readErr)
	require.Equal(t, "keep-safe", string(victimData))
}
