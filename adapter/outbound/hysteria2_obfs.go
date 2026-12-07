package outbound

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/metacubex/quic-go"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	"golang.org/x/crypto/blake2b"
)

const (
	// defaultHY2UDPMTU matches quic-go/hysteria2's baseline MaxDatagramFrameSize (1200)
	// minus the 3-byte QUIC DATAGRAM frame header, avoiding fragmentation on 1280B paths.
	defaultHY2UDPMTU = 1200 - 3
	// minHY2UDPMTU guarantees positive payload space after Hysteria2's UDP header
	// (up to 265 bytes with a maximum-length FQDN) so fragUDPMessage always makes progress.
	minHY2UDPMTU = 512
	// maxHY2UDPMTU bounds caller overrides below the safe unfragmented QUIC datagram
	// payload budget on 1500B IPv6/PPPoE + Salamander paths (1400 - 3 = 1397).
	maxHY2UDPMTU = 1400 - 3

	// hy2MaxIdleTimeout must remain at Hysteria2's 120s ceiling so QUIC transport
	// parameter negotiation does not shrink the server's idle window.
	hy2MaxIdleTimeout  = 120 * time.Second
	hy2KeepAlivePeriod = 8 * time.Second

	salamanderSaltLen = 8
	salamanderBufSize = 2048
)

// hy2DeadPathTimeout bounds how long an active QUIC session may keep sending
// ack-eliciting packets (stream requests or keep-alive PINGs + PTO retries)
// with zero authenticated packets received from the server before new streams
// evict the dead session and dial a fresh 0-RTT connection.
var hy2DeadPathTimeout = 15 * time.Second

func normalizeHY2UDPMTU(mtu int) int {
	if mtu <= 0 {
		return defaultHY2UDPMTU
	}
	if mtu < minHY2UDPMTU {
		return minHY2UDPMTU
	}
	if mtu > maxHY2UDPMTU {
		return maxHY2UDPMTU
	}
	return mtu
}

func unwrapHY2RawPacketConn(pc net.PacketConn) net.PacketConn {
	for pc != nil {
		switch v := pc.(type) {
		case *hysteria2.SalamanderPacketConn:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		case *hysteria2.GeckoPacketConn:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		case *salamanderPacketConn:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		case *salamanderPacketConnUDP:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		}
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

type hy2PacketDialer struct {
	inner qtls.PacketDialer
}

func newHY2PacketDialer(inner qtls.PacketDialer) qtls.PacketDialer {
	return hy2PacketDialer{inner: inner}
}

func (d hy2PacketDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	pc, err := d.inner.ListenPacket(ctx, network, address, rAddrPort)
	if err != nil {
		return nil, err
	}
	quic.ConfigurePacketConnBuffers(unwrapHY2RawPacketConn(pc))
	return pc, nil
}

type udpSocketControlConn interface {
	net.PacketConn
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
	SyscallConn() (syscall.RawConn, error)
}

type salamanderPacketConn struct {
	net.PacketConn
	pskLen int

	readMu       sync.Mutex
	readKeyInput []byte
	readBuf      [salamanderBufSize]byte

	writeMu       sync.Mutex
	writeKeyInput []byte
	writeBuf      [salamanderBufSize]byte
}

// salamanderPacketConnUDP exposes SetReadBuffer, SetWriteBuffer and SyscallConn
// (for kernel UDP buffer sizing and DF / PMTUD setup) while deliberately NOT
// implementing quic.OOBCapablePacketConn so GSO stays disabled.
type salamanderPacketConnUDP struct {
	*salamanderPacketConn
	udp udpSocketControlConn
}

func (c *salamanderPacketConnUDP) SetReadBuffer(bytes int) error {
	return c.udp.SetReadBuffer(bytes)
}

func (c *salamanderPacketConnUDP) SetWriteBuffer(bytes int) error {
	return c.udp.SetWriteBuffer(bytes)
}

func (c *salamanderPacketConnUDP) SyscallConn() (syscall.RawConn, error) {
	return c.udp.SyscallConn()
}

func (c *salamanderPacketConnUDP) LocalAddr() net.Addr {
	return c.udp.LocalAddr()
}

func wrapSalamanderPacketConn(pc net.PacketConn, password []byte) net.PacketConn {
	readKeyInput := make([]byte, len(password)+salamanderSaltLen)
	copy(readKeyInput, password)
	writeKeyInput := make([]byte, len(password)+salamanderSaltLen)
	copy(writeKeyInput, password)

	base := &salamanderPacketConn{
		PacketConn:    pc,
		pskLen:        len(password),
		readKeyInput:  readKeyInput,
		writeKeyInput: writeKeyInput,
	}
	if udp, ok := unwrapHY2RawPacketConn(pc).(udpSocketControlConn); ok {
		return &salamanderPacketConnUDP{
			salamanderPacketConn: base,
			udp:                  udp,
		}
	}
	return base
}

func xorSalamanderBlocks(dst, src []byte, key *[blake2b.Size256]byte) {
	for len(src) >= blake2b.Size256 {
		subtle.XORBytes(dst[:blake2b.Size256], src[:blake2b.Size256], key[:])
		dst = dst[blake2b.Size256:]
		src = src[blake2b.Size256:]
	}
	if len(src) > 0 {
		subtle.XORBytes(dst, src, key[:len(src)])
	}
}

func (s *salamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		n, addr, err := s.PacketConn.ReadFrom(s.readBuf[:])
		if n <= salamanderSaltLen {
			if err != nil {
				return 0, addr, err
			}
			continue
		}
		copy(s.readKeyInput[s.pskLen:], s.readBuf[:salamanderSaltLen])
		key := blake2b.Sum256(s.readKeyInput)
		payloadLen := n - salamanderSaltLen
		if payloadLen > len(p) {
			payloadLen = len(p)
		}
		xorSalamanderBlocks(p[:payloadLen], s.readBuf[salamanderSaltLen:salamanderSaltLen+payloadLen], &key)
		return payloadLen, addr, err
	}
}

func (s *salamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	wireLen := salamanderSaltLen + len(p)

	s.writeMu.Lock()
	out := s.writeBuf[:]
	if wireLen > len(out) {
		out = make([]byte, wireLen)
	} else {
		out = out[:wireLen]
	}
	_, _ = rand.Read(out[:salamanderSaltLen])
	copy(s.writeKeyInput[s.pskLen:], out[:salamanderSaltLen])
	key := blake2b.Sum256(s.writeKeyInput)
	xorSalamanderBlocks(out[salamanderSaltLen:wireLen], p, &key)
	_, err := s.PacketConn.WriteTo(out[:wireLen], addr)
	s.writeMu.Unlock()

	if err != nil {
		return 0, err
	}
	return len(p), nil
}

type hy2HandshakeStreamConn struct {
	net.Conn
	owner         *Hysteria2
	qc            *quic.Conn
	threshold     time.Duration
	firstReadDone atomic.Bool
}

func newHY2HandshakeStreamConn(c net.Conn, owner *Hysteria2, qc *quic.Conn, threshold time.Duration) net.Conn {
	if qc == nil || threshold <= 0 {
		return c
	}
	return &hy2HandshakeStreamConn{
		Conn:      c,
		owner:     owner,
		qc:        qc,
		threshold: threshold,
	}
}

func (s *hy2HandshakeStreamConn) Upstream() any {
	return s.Conn
}

func (s *hy2HandshakeStreamConn) NeedHandshake() bool {
	return N.NeedHandshake(s.Conn)
}

func (s *hy2HandshakeStreamConn) Read(p []byte) (int, error) {
	if s.firstReadDone.Load() {
		return s.Conn.Read(p)
	}

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stopWatch := func() { stopOnce.Do(func() { close(stopCh) }) }
	defer stopWatch()

	go func() {
		wait := s.threshold
		if unanswered := s.qc.UnansweredAckElicitingDuration(); unanswered > 0 {
			if unanswered >= s.threshold {
				s.owner.evictQUICConn(s.qc)
				return
			}
			wait = s.threshold - unanswered
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-s.qc.Context().Done():
				return
			case <-timer.C:
				unanswered := s.qc.UnansweredAckElicitingDuration()
				if unanswered >= s.threshold {
					s.owner.evictQUICConn(s.qc)
					return
				}
				next := s.threshold - unanswered
				if next < 10*time.Millisecond {
					next = 10 * time.Millisecond
				}
				timer.Reset(next)
			}
		}
	}()

	n, err := s.Conn.Read(p)
	s.firstReadDone.Store(true)
	if err != nil && s.qc.UnansweredAckElicitingDuration() >= s.threshold {
		s.owner.evictQUICConn(s.qc)
	}
	return n, err
}
