package outbound

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/reachhook"
	C "github.com/metacubex/mihomo/constant"
)

// observeTLSHandshake reports the TLS/REALITY handshake of a VLESS outbound
// to component/reachhook. With no observer installed it is a plain call.
func observeTLSHandshake(conn net.Conn, handshake func() (net.Conn, error)) (net.Conn, error) {
	if !reachhook.Enabled() {
		return handshake()
	}
	start := time.Now()
	c, err := handshake()
	reachhook.Observe(reachhook.PhaseTLS, reachhook.AddrPortOf(conn.RemoteAddr()), time.Since(start), err)
	return c, err
}

// ErrReachProbeUnsupported is returned for outbounds reachprobe cannot pin.
var ErrReachProbeUnsupported = errors.New("reachprobe: unsupported outbound")

// ReachProbeServer returns the configured server host and port of a VLESS or
// Hysteria2 outbound, so the prober can match a signed entry target to the
// node configuration that owns it.
func ReachProbeServer(p C.ProxyAdapter) (host string, port int, proto string, ok bool) {
	switch v := p.(type) {
	case *Vless:
		return v.option.Server, v.option.Port, "vless", true
	case *Hysteria2:
		return v.option.Server, v.option.Port, "hy2", true
	}
	return "", 0, "", false
}

// CloneForReachProbe builds a fresh outbound with p's exact configuration
// (keys, REALITY parameters, obfuscation, auth) but pinned to ip, so a
// handshake against one entry IP of a multi-address pool is a real protocol
// handshake with that node's own credentials. The TLS server name keeps the
// original hostname when the configuration relied on it. The caller owns
// the returned adapter and must Close it.
func CloneForReachProbe(p C.ProxyAdapter, ip netip.Addr) (C.ProxyAdapter, error) {
	switch v := p.(type) {
	case *Vless:
		opt := *v.option
		if opt.ServerName == "" && !isIPLiteral(opt.Server) {
			opt.ServerName = opt.Server
		}
		opt.Server = ip.String()
		opt.Name = v.option.Name + " [reach]"
		return NewVless(opt)
	case *Hysteria2:
		opt := *v.option
		if opt.SNI == "" && !isIPLiteral(opt.Server) {
			opt.SNI = opt.Server
		}
		opt.Server = ip.String()
		// Probe one port the real client would use. With a hop range set,
		// the Hysteria2 client never dials `port`: it starts on a random port
		// of `ports` (sing-quic Client.dial) and hops inside that set. Pinning
		// the probe to `port` measured an address no user connection takes
		// (2026-12-10: hop entries with `port` outside the redirect window
		// read 2/312 in-app while real hopping clients passed). Hopping stays
		// off so one probe is one handshake on one port.
		if opt.Ports != "" {
			port, err := reachHopPort(opt.Ports)
			if err != nil {
				return nil, err
			}
			opt.Port = port
		}
		opt.Ports = ""
		opt.Name = v.option.Name + " [reach]"
		return NewHysteria2(opt)
	}
	return nil, ErrReachProbeUnsupported
}

func isIPLiteral(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// reachHopPick chooses an index in [0, n); tests replace it.
var reachHopPick = func(n int) int { return rand.IntN(n) }

// reachHopPort picks one port of a Hysteria2 `ports` hop set, uniformly, the
// way the client picks its first port.
func reachHopPort(ports string) (int, error) {
	ranges, err := utils.NewUnsignedRanges[uint16](ports)
	if err != nil {
		return 0, err
	}
	var all []uint16
	ranges.Range(func(p uint16) bool {
		all = append(all, p)
		return true
	})
	if len(all) == 0 {
		return 0, ErrReachProbeUnsupported
	}
	return int(all[reachHopPick(len(all))]), nil
}
