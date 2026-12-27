package statistic

import (
	"io"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/gofrs/uuid/v5"
)

type Tracker interface {
	ID() string
	Close() error
	Info() *TrackerInfo
	C.Connection
}

type TrackerInfo struct {
	UUID          uuid.UUID    `json:"id"`
	Metadata      *C.Metadata  `json:"metadata"`
	UploadTotal   atomic.Int64 `json:"upload"`
	DownloadTotal atomic.Int64 `json:"download"`
	Start         time.Time    `json:"start"`
	Chain         C.Chain      `json:"chains"`
	ProviderChain C.Chain      `json:"providerChains"`
	Rule          string       `json:"rule"`
	RulePayload   string       `json:"rulePayload"`

	// idStr caches UUID.String() at tracker creation so Join/Leave/ID() avoid
	// repeated hex formatting allocations on the hot connection lifecycle path.
	idStr string `json:"-"`

	// lastActive is the UnixNano of the newest byte moved in either direction.
	// Not serialized: the /connections API shape stays upstream-compatible.
	lastActive atomic.Int64
}

// ID returns the pre-cached canonical UUID string when available, falling back
// to formatting UUID for externally constructed TrackerInfo values.
func (t *TrackerInfo) ID() string {
	if t.idStr != "" {
		return t.idStr
	}
	return t.UUID.String()
}

// touch records traffic now. One monotonic clock read per I/O call is
// negligible next to the syscall it accompanies.
func (t *TrackerInfo) touch() {
	t.lastActive.Store(time.Now().UnixNano())
}

// LastActive is when the connection last moved a byte; Start until it does.
func (t *TrackerInfo) LastActive() time.Time {
	if v := t.lastActive.Load(); v != 0 {
		return time.Unix(0, v)
	}
	return t.Start
}

// isProxiedChain reports whether chains terminates at an actual proxy outbound
// rather than a built-in local/drop pseudo-adapter (DIRECT, COMPATIBLE, REJECT,
// REJECT-DROP, PASS, PASS-RULE). In mihomo, chains[0] is always the terminal
// leaf adapter appended first by outbound.NewConn / outbound.NewPacketConn.
func isProxiedChain(chains C.Chain) bool {
	if len(chains) == 0 {
		return false
	}
	leaf := strings.TrimSpace(chains[0])
	if leaf == "" {
		return false
	}
	switch {
	case strings.EqualFold(leaf, "DIRECT"),
		strings.EqualFold(leaf, C.Direct.String()),
		strings.EqualFold(leaf, "COMPATIBLE"),
		strings.EqualFold(leaf, C.Compatible.String()),
		strings.EqualFold(leaf, "REJECT"),
		strings.EqualFold(leaf, C.Reject.String()),
		strings.EqualFold(leaf, "REJECT-DROP"),
		strings.EqualFold(leaf, C.RejectDrop.String()),
		strings.EqualFold(leaf, "PASS"),
		strings.EqualFold(leaf, C.Pass.String()),
		strings.EqualFold(leaf, "PASS-RULE"),
		strings.EqualFold(leaf, C.PassRule.String()):
		return false
	default:
		return true
	}
}

type tcpTracker struct {
	C.Conn `json:"-"`
	*TrackerInfo
	manager *Manager

	pushToManager bool `json:"-"`
	pushProxy     bool `json:"-"`
}

func (tt *tcpTracker) ID() string {
	return tt.TrackerInfo.ID()
}

func (tt *tcpTracker) Info() *TrackerInfo {
	return tt.TrackerInfo
}

func (tt *tcpTracker) Read(b []byte) (int, error) {
	n, err := tt.Conn.Read(b)
	download := int64(n)
	if tt.pushToManager {
		tt.manager.PushDownloaded(download)
		if tt.pushProxy {
			tt.manager.PushProxyDownloaded(download)
		}
	}
	tt.DownloadTotal.Add(download)
	tt.touch()
	return n, err
}

func (tt *tcpTracker) ReadBuffer(buffer *buf.Buffer) (err error) {
	err = tt.Conn.ReadBuffer(buffer)
	download := int64(buffer.Len())
	if tt.pushToManager {
		tt.manager.PushDownloaded(download)
		if tt.pushProxy {
			tt.manager.PushProxyDownloaded(download)
		}
	}
	tt.DownloadTotal.Add(download)
	tt.touch()
	return
}

func (tt *tcpTracker) UnwrapReader() (io.Reader, []N.CountFunc) {
	return tt.Conn, []N.CountFunc{func(download int64) {
		if tt.pushToManager {
			tt.manager.PushDownloaded(download)
			if tt.pushProxy {
				tt.manager.PushProxyDownloaded(download)
			}
		}
		tt.DownloadTotal.Add(download)
		tt.touch()
	}}
}

func (tt *tcpTracker) Write(b []byte) (int, error) {
	n, err := tt.Conn.Write(b)
	upload := int64(n)
	if tt.pushToManager {
		tt.manager.PushUploaded(upload)
		if tt.pushProxy {
			tt.manager.PushProxyUploaded(upload)
		}
	}
	tt.UploadTotal.Add(upload)
	tt.touch()
	return n, err
}

func (tt *tcpTracker) WriteBuffer(buffer *buf.Buffer) (err error) {
	upload := int64(buffer.Len())
	err = tt.Conn.WriteBuffer(buffer)
	if tt.pushToManager {
		tt.manager.PushUploaded(upload)
		if tt.pushProxy {
			tt.manager.PushProxyUploaded(upload)
		}
	}
	tt.UploadTotal.Add(upload)
	tt.touch()
	return
}

func (tt *tcpTracker) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return tt.Conn, []N.CountFunc{func(upload int64) {
		if tt.pushToManager {
			tt.manager.PushUploaded(upload)
			if tt.pushProxy {
				tt.manager.PushProxyUploaded(upload)
			}
		}
		tt.UploadTotal.Add(upload)
		tt.touch()
	}}
}

func (tt *tcpTracker) Close() error {
	tt.manager.Leave(tt)
	return tt.Conn.Close()
}

func (tt *tcpTracker) Upstream() any {
	return tt.Conn
}

func NewTCPTracker(conn C.Conn, manager *Manager, metadata *C.Metadata, rule C.Rule, uploadTotal int64, downloadTotal int64, pushToManager bool) *tcpTracker {
	metadata.RemoteDst = conn.RemoteDestination()
	id := utils.NewUUIDV4()
	chains := conn.Chains()
	pushProxy := pushToManager && isProxiedChain(chains)

	t := &tcpTracker{
		Conn:    conn,
		manager: manager,
		TrackerInfo: &TrackerInfo{
			UUID:          id,
			idStr:         id.String(),
			Start:         time.Now(),
			Metadata:      metadata,
			Chain:         chains,
			ProviderChain: conn.ProviderChains(),
			Rule:          "",
			UploadTotal:   atomic.NewInt64(uploadTotal),
			DownloadTotal: atomic.NewInt64(downloadTotal),
		},
		pushToManager: pushToManager,
		pushProxy:     pushProxy,
	}

	if pushToManager {
		if uploadTotal > 0 {
			manager.PushUploaded(uploadTotal)
			if pushProxy {
				manager.PushProxyUploaded(uploadTotal)
			}
		}
		if downloadTotal > 0 {
			manager.PushDownloaded(downloadTotal)
			if pushProxy {
				manager.PushProxyDownloaded(downloadTotal)
			}
		}
	}

	if rule != nil {
		t.TrackerInfo.Rule = rule.RuleType().String()
		t.TrackerInfo.RulePayload = rule.Payload()
	}

	manager.Join(t)
	return t
}

type udpTracker struct {
	C.PacketConn `json:"-"`
	*TrackerInfo
	manager *Manager

	pushToManager bool `json:"-"`
	pushProxy     bool `json:"-"`
}

func (ut *udpTracker) ID() string {
	return ut.TrackerInfo.ID()
}

func (ut *udpTracker) Info() *TrackerInfo {
	return ut.TrackerInfo
}

func (ut *udpTracker) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := ut.PacketConn.ReadFrom(b)
	download := int64(n)
	if ut.pushToManager {
		ut.manager.PushDownloaded(download)
		if ut.pushProxy {
			ut.manager.PushProxyDownloaded(download)
		}
	}
	ut.DownloadTotal.Add(download)
	ut.touch()
	return n, addr, err
}

func (ut *udpTracker) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	data, put, addr, err = ut.PacketConn.WaitReadFrom()
	download := int64(len(data))
	if ut.pushToManager {
		ut.manager.PushDownloaded(download)
		if ut.pushProxy {
			ut.manager.PushProxyDownloaded(download)
		}
	}
	ut.DownloadTotal.Add(download)
	ut.touch()
	return
}

func (ut *udpTracker) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := ut.PacketConn.WriteTo(b, addr)
	upload := int64(n)
	if ut.pushToManager {
		ut.manager.PushUploaded(upload)
		if ut.pushProxy {
			ut.manager.PushProxyUploaded(upload)
		}
	}
	ut.UploadTotal.Add(upload)
	ut.touch()
	return n, err
}

func (ut *udpTracker) Close() error {
	ut.manager.Leave(ut)
	return ut.PacketConn.Close()
}

func (ut *udpTracker) Upstream() any {
	return ut.PacketConn
}

func NewUDPTracker(conn C.PacketConn, manager *Manager, metadata *C.Metadata, rule C.Rule, uploadTotal int64, downloadTotal int64, pushToManager bool) *udpTracker {
	metadata.RemoteDst = conn.RemoteDestination()
	id := utils.NewUUIDV4()
	chains := conn.Chains()
	pushProxy := pushToManager && isProxiedChain(chains)

	ut := &udpTracker{
		PacketConn: conn,
		manager:    manager,
		TrackerInfo: &TrackerInfo{
			UUID:          id,
			idStr:         id.String(),
			Start:         time.Now(),
			Metadata:      metadata,
			Chain:         chains,
			ProviderChain: conn.ProviderChains(),
			Rule:          "",
			UploadTotal:   atomic.NewInt64(uploadTotal),
			DownloadTotal: atomic.NewInt64(downloadTotal),
		},
		pushToManager: pushToManager,
		pushProxy:     pushProxy,
	}

	if pushToManager {
		if uploadTotal > 0 {
			manager.PushUploaded(uploadTotal)
			if pushProxy {
				manager.PushProxyUploaded(uploadTotal)
			}
		}
		if downloadTotal > 0 {
			manager.PushDownloaded(downloadTotal)
			if pushProxy {
				manager.PushProxyDownloaded(downloadTotal)
			}
		}
	}

	if rule != nil {
		ut.TrackerInfo.Rule = rule.RuleType().String()
		ut.TrackerInfo.RulePayload = rule.Payload()
	}

	manager.Join(ut)
	return ut
}
