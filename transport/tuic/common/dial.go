package common

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/probestage"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/reachhook"
	"github.com/metacubex/mihomo/component/resolver"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

type PacketDialer interface {
	ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error)
}

type DialQuicOption struct {
	Early              bool
	ConnectionIDLength int
}

func DialQuic(ctx context.Context, address string, opts []dialer.Option, pDialer PacketDialer, tlsConf *tls.Config, conf *quic.Config, option DialQuicOption) (net.PacketConn, *quic.Conn, error) {
	d := dialer.NewDialer(
		dialer.WithOptions(opts...),
		dialer.WithNetDialer(dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			addrPort, err := netip.ParseAddrPort(address) // the dialer will resolve the domain to ip
			if err != nil {
				return nil, err
			}
			probestage.RecordRelayIPAttempt(ctx, addrPort.Addr())
			connectStart := time.Now()
			probestage.BeginConnect(ctx)
			defer func() {
				probestage.EndConnect(ctx, time.Since(connectStart))
			}()
			udpAddr := net.UDPAddrFromAddrPort(addrPort)
			packetConn, err := pDialer.ListenPacket(ctx, "udp", "", udpAddr.AddrPort())
			if err != nil {
				return nil, err
			}
			quic.ConfigurePacketConnBuffers(unwrapPacketConn(packetConn))
			transport := quic.Transport{
				Conn:               packetConn,
				ConnectionIDLength: option.ConnectionIDLength,
			}
			transport.SetCreatedConn(true) // auto close conn
			transport.SetSingleUse(true)   // auto close transport

			var quicConn *quic.Conn
			start := time.Now()
			if option.Early {
				quicConn, err = transport.DialEarly(ctx, udpAddr, tlsConf, conf)
			} else {
				quicConn, err = transport.Dial(ctx, udpAddr, tlsConf, conf)
			}
			reachhook.Observe(reachhook.PhaseQUIC, addrPort, time.Since(start), err) // YueLink reachprobe; no-op unless enabled
			if err != nil {
				_ = packetConn.Close()
				return nil, err
			}
			return quicNetConn{Conn: quicConn, pc: packetConn}, nil
		})),
	)
	ctxAliveBeforeDial := ctx.Err() == nil
	c, err := d.DialContext(ctx, "udp", address)
	if err != nil {
		if ctxAliveBeforeDial && !errors.Is(ctx.Err(), context.Canceled) {
			if host, _, splitErr := net.SplitHostPort(address); splitErr == nil {
				resolver.EvictProxyHost(host)
			}
		}
		return nil, nil, err
	}
	nc := c.(quicNetConn)
	if nc.Conn != nil {
		probestage.RecordRelayNetAddr(ctx, nc.Conn.RemoteAddr())
	}
	return nc.pc, nc.Conn, nil
}

type quicNetConn struct {
	*quic.Conn
	pc net.PacketConn
}

func (q quicNetConn) Close() error {
	err := q.Conn.CloseWithError(0, "")
	_ = q.pc.Close() // always close the packetConn
	return err
}

func (q quicNetConn) Read(b []byte) (n int, err error) {
	panic("should not call Read on quicNetConn")
}

func (q quicNetConn) Write(b []byte) (n int, err error) {
	panic("should not call Write on quicNetConn")
}

func (q quicNetConn) SetDeadline(t time.Time) error {
	panic("should not call SetDeadline on quicNetConn")
}

func (q quicNetConn) SetReadDeadline(t time.Time) error {
	panic("should not call SetReadDeadline on quicNetConn")
}

func (q quicNetConn) SetWriteDeadline(t time.Time) error {
	panic("should not call SetWriteDeadline on quicNetConn")
}

func unwrapPacketConn(pc net.PacketConn) net.PacketConn {
	for pc != nil {
		if u, ok := pc.(interface{ Upstream() any }); ok {
			if inner, ok := u.Upstream().(net.PacketConn); ok && inner != nil && inner != pc {
				pc = inner
				continue
			}
		}
		break
	}
	return pc
}

var _ net.Conn = quicNetConn{}
