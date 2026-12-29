package geodata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	stdatomic "sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	mihomoHttp "github.com/metacubex/mihomo/component/http"
	"github.com/metacubex/mihomo/component/mmdb"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
)

const (
	defaultGeoDownloadTimeout     = 12 * time.Second
	defaultGeoDownloadDialTimeout = 5 * time.Second
	defaultGeoDownloadTLSTimeout  = 5 * time.Second

	minGeoDataDownloadBytes int64 = 1024
	maxGeoDataDownloadBytes int64 = 128 << 20

	// GeoSiteList and GeoIPList protobuf messages begin with repeated field 1
	// (wire type 2 length-delimited -> tag (1<<3)|2 = 0x0a).
	protoField1LengthDelimitedTag byte = 0x0a
)

var (
	geoDownloadTimeout     = defaultGeoDownloadTimeout
	geoDownloadDialTimeout = defaultGeoDownloadDialTimeout
	geoDownloadTLSTimeout  = defaultGeoDownloadTLSTimeout

	initGeoSite      bool
	initGeoSiteEpoch uint64
	initGeoSitePath  string

	initGeoIP      int
	initGeoIPEpoch uint64
	initGeoIPPath  string

	initASN     bool
	initASNPath string

	geoSiteCacheEpoch stdatomic.Uint64
	geoIPCacheEpoch   stdatomic.Uint64

	initGeoSiteMutex sync.Mutex
	initGeoIPMutex   sync.Mutex
	initASNMutex     sync.Mutex

	geoIpEnable   atomic.Bool
	geoSiteEnable atomic.Bool
	asnEnable     atomic.Bool

	geoIpUrl   string
	mmdbUrl    string
	geoSiteUrl string
	asnUrl     string
)

func GeoIpUrl() string {
	return geoIpUrl
}

func SetGeoIpUrl(url string) {
	geoIpUrl = url
}

func MmdbUrl() string {
	return mmdbUrl
}

func SetMmdbUrl(url string) {
	mmdbUrl = url
}

func GeoSiteUrl() string {
	return geoSiteUrl
}

func SetGeoSiteUrl(url string) {
	geoSiteUrl = url
}

func ASNUrl() string {
	return asnUrl
}

func SetASNUrl(url string) {
	asnUrl = url
}

type geoDownloadInspector struct {
	w         io.Writer
	written   int64
	firstByte byte
	hasFirst  bool
}

func (g *geoDownloadInspector) Write(p []byte) (int, error) {
	if len(p) > 0 && !g.hasFirst {
		g.firstByte = p[0]
		g.hasFirst = true
	}
	n, err := g.w.Write(p)
	g.written += int64(n)
	return n, err
}

func isMMDBAssetPath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".mmdb", ".metadb", ".db":
		return true
	default:
		return false
	}
}

func newGeoDownloadHTTPClient(timeout time.Duration) (*http.Client, *http.Transport, error) {
	if timeout <= 0 {
		timeout = defaultGeoDownloadTimeout
	}
	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return nil, nil, err
	}

	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			ExpectContinueTimeout: time.Second,
		}
	}

	dialBudget := min(geoDownloadDialTimeout, timeout)
	tlsBudget := min(geoDownloadTLSTimeout, timeout)
	transport.DisableKeepAlives = true
	transport.TLSHandshakeTimeout = tlsBudget
	transport.ResponseHeaderTimeout = timeout
	transport.TLSClientConfig = tlsConfig
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, dialBudget)
		defer cancel()
		return dialer.DialContext(dialCtx, network, address)
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, transport, nil
}

func checkSafeWriteTarget(path string) error {
	root, rel, ok := C.Path.SafeRoot(path)
	if !ok {
		if C.Path.AllowUnsafePath() {
			return nil
		}
		return C.Path.ErrNotSafePath(path)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	if fi, err := r.Lstat(rel); err == nil && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%s: %w", path, C.ErrSymlinkTarget)
	}
	return nil
}

func renameGeoTempFileBeneath(tmpPath, targetPath string) error {
	targetRoot, targetRel, targetOK := C.Path.SafeRoot(targetPath)
	tmpRoot, tmpRel, tmpOK := C.Path.SafeRoot(tmpPath)
	if !targetOK || !tmpOK || targetRoot != tmpRoot {
		if C.Path.AllowUnsafePath() {
			return os.Rename(C.Path.Resolve(tmpPath), C.Path.Resolve(targetPath))
		}
		return C.Path.ErrNotSafePath(targetPath)
	}
	r, err := os.OpenRoot(targetRoot)
	if err != nil {
		return err
	}
	defer r.Close()
	if fi, err := r.Lstat(targetRel); err == nil && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%s: %w", targetPath, C.ErrSymlinkTarget)
	}
	return r.Rename(tmpRel, targetRel)
}

func removeGeoFileIfExists(path string) error {
	if path == "" {
		return nil
	}
	resolved := C.Path.Resolve(path)
	if root, rel, ok := C.Path.SafeRoot(resolved); ok {
		r, err := os.OpenRoot(root)
		if err == nil {
			defer r.Close()
			if rmErr := r.Remove(rel); rmErr == nil || errors.Is(rmErr, fs.ErrNotExist) {
				return nil
			} else {
				return rmErr
			}
		}
	} else if !C.Path.AllowUnsafePath() {
		return C.Path.ErrNotSafePath(path)
	}
	if err := os.Remove(resolved); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func removeCorruptGeoAsset(canonicalName, currentPath string) error {
	var firstErr error
	if err := removeGeoFileIfExists(currentPath); err != nil {
		firstErr = err
	}
	if canonicalName != "" {
		if err := removeGeoFileIfExists(C.Path.Resolve(canonicalName)); err != nil && firstErr == nil {
			firstErr = err
		}
		for {
			actual, err := FindDNSGeoFile(canonicalName)
			if err != nil || actual == "" {
				break
			}
			if rmErr := removeGeoFileIfExists(C.Path.Resolve(actual)); rmErr != nil {
				if firstErr == nil {
					firstErr = rmErr
				}
				break
			}
		}
	}
	return firstErr
}

func downloadToPath(url string, path string) (err error) {
	if err := checkSafeWriteTarget(path); err != nil {
		return err
	}

	timeout := geoDownloadTimeout
	if timeout <= 0 {
		timeout = defaultGeoDownloadTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client, transport, err := newGeoDownloadHTTPClient(timeout)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if ua := mihomoHttp.UA(); ua != "" {
		req.Header.Set("User-Agent", ua)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	tmpPath := path + ".tmp"
	f, err := C.Path.OpenFileBeneath(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if !committed {
			_ = removeGeoFileIfExists(tmpPath)
		}
	}()

	inspector := &geoDownloadInspector{w: f}
	_, copyErr := io.Copy(inspector, io.LimitReader(resp.Body, maxGeoDataDownloadBytes+1))
	closeErr := f.Close()
	f = nil
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if inspector.written > maxGeoDataDownloadBytes {
		return fmt.Errorf("geodata payload exceeds %d bytes limit", maxGeoDataDownloadBytes)
	}
	if inspector.written < minGeoDataDownloadBytes {
		return fmt.Errorf("geodata payload too small (%d bytes < %d)", inspector.written, minGeoDataDownloadBytes)
	}
	if !isMMDBAssetPath(path) && (!inspector.hasFirst || inspector.firstByte != protoField1LengthDelimitedTag) {
		return fmt.Errorf("invalid protobuf header byte 0x%02x", inspector.firstByte)
	}

	if err := renameGeoTempFileBeneath(tmpPath, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func InitGeoSite() error { return InitGeoSiteWithDNSSeed(false) }

func InitGeoSiteWithDNSSeed(seed bool) error {
	geoSiteEnable.Store(true)
	initGeoSiteMutex.Lock()
	defer initGeoSiteMutex.Unlock()
	if seed && dnsGeoFileMissing("GeoSite.dat") {
		dnsSeedUsed.Store(true)
		return nil
	}

	geoSitePath := C.Path.Resolve(C.Path.GeoSite())
	epoch := geoSiteCacheEpoch.Load()
	downloadedFresh := false
	if _, err := os.Stat(geoSitePath); os.IsNotExist(err) {
		log.Infoln("Can't find GeoSite.dat, start download")
		if err := downloadToPath(GeoSiteUrl(), C.Path.GeoSite()); err != nil {
			_ = removeCorruptGeoAsset("GeoSite.dat", C.Path.GeoSite())
			return fmt.Errorf("can't download GeoSite.dat: %s", err.Error())
		}
		log.Infoln("Download GeoSite.dat finish")
		clearGeoSiteCachesOnly()
		initGeoSite = false
		downloadedFresh = true
		geoSitePath = C.Path.Resolve(C.Path.GeoSite())
	} else if err != nil {
		return fmt.Errorf("can't stat GeoSite.dat: %s", err.Error())
	}

	if !initGeoSite || initGeoSiteEpoch != epoch || initGeoSitePath != geoSitePath {
		if err := Verify(C.GeositeName); err != nil {
			if downloadedFresh {
				log.Warnln("Downloaded GeoSite.dat invalid, removing corrupt file: %s", err)
				_ = removeCorruptGeoAsset("GeoSite.dat", geoSitePath)
				clearGeoSiteCachesOnly()
				initGeoSite = false
				initGeoSitePath = ""
				return fmt.Errorf("invalid GeoSite.dat: %s", err.Error())
			}
			log.Warnln("GeoSite.dat invalid, remove and download: %s", err)
			if rmErr := removeCorruptGeoAsset("GeoSite.dat", geoSitePath); rmErr != nil {
				return fmt.Errorf("can't remove invalid GeoSite.dat: %s", rmErr.Error())
			}
			clearGeoSiteCachesOnly()
			initGeoSite = false
			initGeoSitePath = ""
			if seed && dnsGeoFileMissing("GeoSite.dat") {
				dnsSeedUsed.Store(true)
				return nil
			}
			if dlErr := downloadToPath(GeoSiteUrl(), C.Path.GeoSite()); dlErr != nil {
				_ = removeCorruptGeoAsset("GeoSite.dat", C.Path.GeoSite())
				clearGeoSiteCachesOnly()
				return fmt.Errorf("can't download GeoSite.dat: %s", dlErr.Error())
			}
			clearGeoSiteCachesOnly()
			geoSitePath = C.Path.Resolve(C.Path.GeoSite())
			if verifyErr := Verify(C.GeositeName); verifyErr != nil {
				log.Warnln("Re-downloaded GeoSite.dat invalid, removing corrupt file: %s", verifyErr)
				_ = removeCorruptGeoAsset("GeoSite.dat", geoSitePath)
				clearGeoSiteCachesOnly()
				return fmt.Errorf("invalid GeoSite.dat: %s", verifyErr.Error())
			}
		}
		initGeoSite = true
		initGeoSiteEpoch = geoSiteCacheEpoch.Load()
		initGeoSitePath = geoSitePath
	}
	return nil
}

func InitGeoIP() error { return InitGeoIPWithDNSSeed(false) }

func InitGeoIPWithDNSSeed(seed bool) error {
	geoIpEnable.Store(true)
	initGeoIPMutex.Lock()
	defer initGeoIPMutex.Unlock()
	if seed && dnsGeoFileMissing("GeoIP.dat") {
		dnsSeedUsed.Store(true)
		return nil
	}
	if GeodataMode() {
		geoIPPath := C.Path.Resolve(C.Path.GeoIP())
		epoch := geoIPCacheEpoch.Load()
		downloadedFresh := false
		if _, err := os.Stat(geoIPPath); os.IsNotExist(err) {
			log.Infoln("Can't find GeoIP.dat, start download")
			if err := downloadToPath(GeoIpUrl(), C.Path.GeoIP()); err != nil {
				_ = removeCorruptGeoAsset("GeoIP.dat", C.Path.GeoIP())
				return fmt.Errorf("can't download GeoIP.dat: %s", err.Error())
			}
			log.Infoln("Download GeoIP.dat finish")
			clearGeoIPCachesOnly()
			initGeoIP = 0
			downloadedFresh = true
			geoIPPath = C.Path.Resolve(C.Path.GeoIP())
		} else if err != nil {
			return fmt.Errorf("can't stat GeoIP.dat: %s", err.Error())
		}

		if initGeoIP != 1 || initGeoIPEpoch != epoch || initGeoIPPath != geoIPPath {
			if err := Verify(C.GeoipName); err != nil {
				if downloadedFresh {
					log.Warnln("Downloaded GeoIP.dat invalid, removing corrupt file: %s", err)
					_ = removeCorruptGeoAsset("GeoIP.dat", geoIPPath)
					clearGeoIPCachesOnly()
					initGeoIP = 0
					initGeoIPPath = ""
					return fmt.Errorf("invalid GeoIP.dat: %s", err.Error())
				}
				log.Warnln("GeoIP.dat invalid, remove and download: %s", err)
				if rmErr := removeCorruptGeoAsset("GeoIP.dat", geoIPPath); rmErr != nil {
					return fmt.Errorf("can't remove invalid GeoIP.dat: %s", rmErr.Error())
				}
				clearGeoIPCachesOnly()
				initGeoIP = 0
				initGeoIPPath = ""
				if seed && dnsGeoFileMissing("GeoIP.dat") {
					dnsSeedUsed.Store(true)
					return nil
				}
				if dlErr := downloadToPath(GeoIpUrl(), C.Path.GeoIP()); dlErr != nil {
					_ = removeCorruptGeoAsset("GeoIP.dat", C.Path.GeoIP())
					clearGeoIPCachesOnly()
					return fmt.Errorf("can't download GeoIP.dat: %s", dlErr.Error())
				}
				clearGeoIPCachesOnly()
				geoIPPath = C.Path.Resolve(C.Path.GeoIP())
				if verifyErr := Verify(C.GeoipName); verifyErr != nil {
					log.Warnln("Re-downloaded GeoIP.dat invalid, removing corrupt file: %s", verifyErr)
					_ = removeCorruptGeoAsset("GeoIP.dat", geoIPPath)
					clearGeoIPCachesOnly()
					return fmt.Errorf("invalid GeoIP.dat: %s", verifyErr.Error())
				}
			}
			initGeoIP = 1
			initGeoIPEpoch = geoIPCacheEpoch.Load()
			initGeoIPPath = geoIPPath
		}
		return nil
	}

	mmdbPath := C.Path.Resolve(C.Path.MMDB())
	epoch := geoIPCacheEpoch.Load()
	downloadedFresh := false
	if _, err := os.Stat(mmdbPath); os.IsNotExist(err) {
		log.Infoln("Can't find MMDB, start download")
		if err := downloadToPath(MmdbUrl(), C.Path.MMDB()); err != nil {
			_ = removeGeoFileIfExists(C.Path.MMDB())
			return fmt.Errorf("can't download MMDB: %s", err.Error())
		}
		initGeoIP = 0
		downloadedFresh = true
		mmdbPath = C.Path.Resolve(C.Path.MMDB())
	} else if err != nil {
		return fmt.Errorf("can't stat MMDB: %s", err.Error())
	}

	if initGeoIP != 2 || initGeoIPEpoch != epoch || initGeoIPPath != mmdbPath {
		if !mmdb.Verify(mmdbPath) {
			if downloadedFresh {
				_ = removeGeoFileIfExists(mmdbPath)
				initGeoIP = 0
				initGeoIPPath = ""
				return errors.New("invalid downloaded MMDB")
			}
			log.Warnln("MMDB invalid, remove and download")
			if err := removeGeoFileIfExists(mmdbPath); err != nil {
				return fmt.Errorf("can't remove invalid MMDB: %s", err.Error())
			}
			initGeoIP = 0
			initGeoIPPath = ""
			if err := downloadToPath(MmdbUrl(), C.Path.MMDB()); err != nil {
				_ = removeGeoFileIfExists(C.Path.MMDB())
				return fmt.Errorf("can't download MMDB: %s", err.Error())
			}
			mmdbPath = C.Path.Resolve(C.Path.MMDB())
			if !mmdb.Verify(mmdbPath) {
				_ = removeGeoFileIfExists(mmdbPath)
				return errors.New("invalid downloaded MMDB")
			}
		}
		initGeoIP = 2
		initGeoIPEpoch = geoIPCacheEpoch.Load()
		initGeoIPPath = mmdbPath
	}
	return nil
}

func InitASN() error {
	asnEnable.Store(true)
	initASNMutex.Lock()
	defer initASNMutex.Unlock()
	asnPath := C.Path.Resolve(C.Path.ASN())
	downloadedFresh := false
	if _, err := os.Stat(asnPath); os.IsNotExist(err) {
		log.Infoln("Can't find ASN.mmdb, start download")
		if err := downloadToPath(ASNUrl(), C.Path.ASN()); err != nil {
			_ = removeGeoFileIfExists(C.Path.ASN())
			return fmt.Errorf("can't download ASN.mmdb: %s", err.Error())
		}
		log.Infoln("Download ASN.mmdb finish")
		initASN = false
		downloadedFresh = true
		asnPath = C.Path.Resolve(C.Path.ASN())
	} else if err != nil {
		return fmt.Errorf("can't stat ASN.mmdb: %s", err.Error())
	}
	if !initASN || initASNPath != asnPath {
		if !mmdb.Verify(asnPath) {
			if downloadedFresh {
				_ = removeGeoFileIfExists(asnPath)
				initASN = false
				initASNPath = ""
				return errors.New("invalid downloaded ASN")
			}
			log.Warnln("ASN invalid, remove and download")
			if err := removeGeoFileIfExists(asnPath); err != nil {
				return fmt.Errorf("can't remove invalid ASN: %s", err.Error())
			}
			initASN = false
			initASNPath = ""
			if err := downloadToPath(ASNUrl(), C.Path.ASN()); err != nil {
				_ = removeGeoFileIfExists(C.Path.ASN())
				return fmt.Errorf("can't download ASN: %s", err.Error())
			}
			asnPath = C.Path.Resolve(C.Path.ASN())
			if !mmdb.Verify(asnPath) {
				_ = removeGeoFileIfExists(asnPath)
				return errors.New("invalid downloaded ASN")
			}
		}
		initASN = true
		initASNPath = asnPath
	}
	return nil
}

func GeoIpEnable() bool {
	return geoIpEnable.Load()
}

func GeoSiteEnable() bool {
	return geoSiteEnable.Load()
}

func ASNEnable() bool {
	return asnEnable.Load()
}
