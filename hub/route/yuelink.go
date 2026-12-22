package route

import (
	"sync/atomic"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/recoveryprobe"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

var (
	yueLinkRecoveryReadyOverride atomic.Pointer[func() bool]
	yueLinkRecoveryEngine        = recoveryprobe.New(tunnel.GetProxy, isYueLinkRecoveryReady)
)

func isYueLinkRecoveryReady() bool {
	if fnPtr := yueLinkRecoveryReadyOverride.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)()
	}
	return tunnel.Status() == tunnel.Running
}

// SetYueLinkRecoveryReady allows an embedding FFI host (e.g., core/hub.go) to
// supply its own atomic running predicate; passing nil restores standalone
// tunnel.Status() == tunnel.Running readiness.
func SetYueLinkRecoveryReady(ready func() bool) {
	if ready == nil {
		yueLinkRecoveryReadyOverride.Store(nil)
		return
	}
	fn := ready
	yueLinkRecoveryReadyOverride.Store(&fn)
}

// RegisterYueLinkRoutes mounts YueLink's native recovery probe and network
// handoff endpoints inside the authenticated external-controller router so both
// embedded FFI builds and standalone desktop service binaries (yuelink-mihomo)
// expose identical routes without overlay divergence.
func RegisterYueLinkRoutes(r chi.Router) {
	r.Post("/yuelink/recovery/probe", yueLinkRecoveryEngine.ServeHTTP)
	r.Post("/yuelink/recovery/quic-dns-reset", postYueLinkQuicDNSReset)
	r.Post("/yuelink/network/changed", postYueLinkNetworkChanged)
	r.Get("/yuelink/diagnostics", getYueLinkDiagnostics)
}

type yueLinkDiagnosticsSnapshot struct {
	Hy2PortHops        uint64 `json:"hy2_port_hops"`
	GroupFastFailovers uint64 `json:"group_fast_failovers"`
	UploadTotal        int64  `json:"uploadTotal"`
	DownloadTotal      int64  `json:"downloadTotal"`
}

func getYueLinkDiagnostics(w http.ResponseWriter, r *http.Request) {
	up, down := statistic.DefaultManager.Total()
	render.JSON(w, r, yueLinkDiagnosticsSnapshot{
		Hy2PortHops:        statistic.Hy2PortHops(),
		GroupFastFailovers: statistic.GroupFastFailovers(),
		UploadTotal:        up,
		DownloadTotal:      down,
	})
}

func postYueLinkQuicDNSReset(w http.ResponseWriter, r *http.Request) {
	tunnel.ResetOutboundTransportsAndDNS()
	if isYueLinkRecoveryReady() {
		go tunnel.PreWarmActiveOutbounds()
	}
	render.NoContent(w, r)
}

func postYueLinkNetworkChanged(w http.ResponseWriter, r *http.Request) {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
	tunnel.ResetOutboundTransportsAndDNS()
	if isYueLinkRecoveryReady() {
		go tunnel.PreWarmActiveOutbounds()
	}
	render.NoContent(w, r)
}
