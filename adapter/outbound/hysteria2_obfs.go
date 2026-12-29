package outbound

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	randv2 "math/rand/v2"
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

	salamanderSaltLen = 8
	salamanderBufSize = 2048

	geckoFragmentFlag         = 0x80
	geckoHeaderLen            = 5
	geckoMinChunks            = 2
	geckoMaxChunks            = 8
	geckoMaxOnWireSize        = salamanderBufSize
	geckoDefaultMinPacketSize = 512
	geckoDefaultMaxPacketSize = 1200
	geckoReassemblyTTL        = 8 * time.Second
	geckoMaxReassembly        = 64
	geckoMaxPerSource         = 8
)

// hy2DeadPathTimeout bounds how long an active QUIC session may keep sending
// ack-eliciting packets (stream requests or keep-alive PINGs + PTO retries)
// with zero authenticated packets received from the server before new streams
// evict the dead session and dial a fresh 0-RTT connection.
var hy2DeadPathTimeout = 15 * time.Second

// hy2ReactiveHopThreshold and hy2ReactiveHopCooldown govern zero-drop reactive
// UDP local source-port rebinding (and optional remote port-hopping) across all
// Hysteria2 sessions (strictly < hy2DeadPathTimeout).
const (
	hy2ReactiveHopThreshold          = 2500 * time.Millisecond
	hy2ReactiveHopSRTTMultiplier     = 6
	hy2ReactiveHopCooldown           = 5000 * time.Millisecond
	hy2RebindSocketTimeout           = 1500 * time.Millisecond
	hy2UnconfirmedDeadPathMinTimeout = 5 * time.Second
)

func hy2UnconfirmedDeadPathBudget(deadTimeout, hopThreshold time.Duration) time.Duration {
	if deadTimeout <= 0 {
		return 0
	}
	budget := max(hy2UnconfirmedDeadPathMinTimeout, 2*hopThreshold)
	if budget > deadTimeout {
		return deadTimeout
	}
	return budget
}

var errHY2DeadPath = errors.New("hysteria2: dead path evicted")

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

func normalizeGeckoPacketSizes(minPacketSize, maxPacketSize int) (int, int, error) {
	if minPacketSize == 0 {
		minPacketSize = geckoDefaultMinPacketSize
	}
	if maxPacketSize == 0 {
		maxPacketSize = geckoDefaultMaxPacketSize
	}
	if minPacketSize <= 0 || minPacketSize > maxPacketSize || maxPacketSize > geckoMaxOnWireSize {
		return 0, 0, errors.New("gecko: invalid packet size range")
	}
	return minPacketSize, maxPacketSize, nil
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
		case *geckoPacketConn:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		case *geckoPacketConnUDP:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		case *hy2NotifyPacketConn:
			if v.PacketConn != nil && v.PacketConn != pc {
				pc = v.PacketConn
				continue
			}
		case *hy2NotifyOOBPacketConn:
			if v.hy2OOBUDPConn != nil && v.hy2OOBUDPConn != pc {
				pc = v.hy2OOBUDPConn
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

type hy2NotifyPacketConn struct {
	net.PacketConn
	owner *Hysteria2
}

func (c *hy2NotifyPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *hy2NotifyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil && c.owner != nil {
		c.owner.notifyOutboundPacketSent()
	}
	return n, err
}

type hy2OOBUDPConn interface {
	quic.OOBCapablePacketConn
	net.Conn
}

type hy2NotifyOOBPacketConn struct {
	hy2OOBUDPConn
	owner *Hysteria2
	udp   udpSocketControlConn
}

var _ net.Conn = (*hy2NotifyOOBPacketConn)(nil)
var _ quic.OOBCapablePacketConn = (*hy2NotifyOOBPacketConn)(nil)

func (c *hy2NotifyOOBPacketConn) Upstream() any {
	return c.hy2OOBUDPConn
}

func (c *hy2NotifyOOBPacketConn) SetWriteBuffer(bytes int) error {
	if c.udp != nil {
		return c.udp.SetWriteBuffer(bytes)
	}
	return nil
}

func (c *hy2NotifyOOBPacketConn) Write(p []byte) (int, error) {
	n, err := c.hy2OOBUDPConn.Write(p)
	if err == nil && c.owner != nil {
		c.owner.notifyOutboundPacketSent()
	}
	return n, err
}

func (c *hy2NotifyOOBPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.hy2OOBUDPConn.WriteTo(p, addr)
	if err == nil && c.owner != nil {
		c.owner.notifyOutboundPacketSent()
	}
	return n, err
}

func (c *hy2NotifyOOBPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	n, oobn, err := c.hy2OOBUDPConn.WriteMsgUDP(b, oob, addr)
	if err == nil && c.owner != nil {
		c.owner.notifyOutboundPacketSent()
	}
	return n, oobn, err
}

func wrapPlainHY2NotifyPacketConn(pc net.PacketConn, owner *Hysteria2) net.PacketConn {
	if pc == nil || owner == nil {
		return pc
	}
	if oob, ok := pc.(hy2OOBUDPConn); ok {
		udp, _ := unwrapHY2RawPacketConn(pc).(udpSocketControlConn)
		return &hy2NotifyOOBPacketConn{
			hy2OOBUDPConn: oob,
			owner:         owner,
			udp:           udp,
		}
	}
	return &hy2NotifyPacketConn{
		PacketConn: pc,
		owner:      owner,
	}
}

type salamanderPacketConn struct {
	net.PacketConn
	owner  *Hysteria2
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
	return wrapSalamanderPacketConnForOwner(pc, password, nil)
}

func wrapSalamanderPacketConnForOwner(pc net.PacketConn, password []byte, owner *Hysteria2) net.PacketConn {
	readKeyInput := make([]byte, len(password)+salamanderSaltLen)
	copy(readKeyInput, password)
	writeKeyInput := make([]byte, len(password)+salamanderSaltLen)
	copy(writeKeyInput, password)

	base := &salamanderPacketConn{
		PacketConn:    pc,
		owner:         owner,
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
	if s.owner != nil {
		s.owner.notifyOutboundPacketSent()
	}
	return len(p), nil
}

type geckoReassemblyKey struct {
	addr  string
	msgID uint8
}

type geckoReassemblyEntry struct {
	chunks   [][]byte
	received int
	total    uint8
	deadline time.Time
}

type geckoPacketConn struct {
	net.PacketConn
	salamander    salamanderPacketConn
	minPacketSize int
	maxPacketSize int
	msgIDCounter  atomic.Uint32

	frameWriteMu  sync.Mutex
	frameWriteBuf [salamanderBufSize]byte

	reassemblyMu sync.Mutex
	reassembly   map[geckoReassemblyKey]*geckoReassemblyEntry
	perSource    map[string]int
	lastSweep    time.Time
}

// geckoPacketConnUDP exposes SetReadBuffer, SetWriteBuffer and SyscallConn
// (for kernel UDP buffer sizing and DF / PMTUD setup) while deliberately NOT
// implementing quic.OOBCapablePacketConn so GSO stays disabled and every packet
// passes through Gecko + Salamander obfuscation.
type geckoPacketConnUDP struct {
	*geckoPacketConn
	udp udpSocketControlConn
}

func (c *geckoPacketConnUDP) SetReadBuffer(bytes int) error {
	return c.udp.SetReadBuffer(bytes)
}

func (c *geckoPacketConnUDP) SetWriteBuffer(bytes int) error {
	return c.udp.SetWriteBuffer(bytes)
}

func (c *geckoPacketConnUDP) SyscallConn() (syscall.RawConn, error) {
	return c.udp.SyscallConn()
}

func (c *geckoPacketConnUDP) LocalAddr() net.Addr {
	return c.udp.LocalAddr()
}

func wrapGeckoPacketConn(pc net.PacketConn, password []byte, minPacketSize, maxPacketSize int) net.PacketConn {
	return wrapGeckoPacketConnForOwner(pc, password, minPacketSize, maxPacketSize, nil)
}

func wrapGeckoPacketConnForOwner(pc net.PacketConn, password []byte, minPacketSize, maxPacketSize int, owner *Hysteria2) net.PacketConn {
	minPkt, maxPkt, err := normalizeGeckoPacketSizes(minPacketSize, maxPacketSize)
	if err != nil {
		minPkt = geckoDefaultMinPacketSize
		maxPkt = geckoDefaultMaxPacketSize
	}

	readKeyInput := make([]byte, len(password)+salamanderSaltLen)
	copy(readKeyInput, password)
	writeKeyInput := make([]byte, len(password)+salamanderSaltLen)
	copy(writeKeyInput, password)

	base := &geckoPacketConn{
		PacketConn: pc,
		salamander: salamanderPacketConn{
			PacketConn:    pc,
			owner:         owner,
			pskLen:        len(password),
			readKeyInput:  readKeyInput,
			writeKeyInput: writeKeyInput,
		},
		minPacketSize: minPkt,
		maxPacketSize: maxPkt,
		reassembly:    make(map[geckoReassemblyKey]*geckoReassemblyEntry),
		perSource:     make(map[string]int),
		lastSweep:     time.Now(),
	}
	if udp, ok := unwrapHY2RawPacketConn(pc).(udpSocketControlConn); ok {
		return &geckoPacketConnUDP{
			geckoPacketConn: base,
			udp:             udp,
		}
	}
	return base
}

func (g *geckoPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if p[0]&geckoFragmentFlag == 0 {
		return g.salamander.WriteTo(p, addr)
	}
	return g.writeFragmented(p, addr)
}

func (g *geckoPacketConn) writeFragmented(p []byte, addr net.Addr) (int, error) {
	chunks := geckoMinChunks + randv2.IntN(geckoMaxChunks-geckoMinChunks+1)
	chunkSize := len(p) / chunks
	msgID := uint8(g.msgIDCounter.Add(1))

	g.frameWriteMu.Lock()
	defer g.frameWriteMu.Unlock()

	for i := 0; i < chunks; i++ {
		start := i * chunkSize
		end := len(p)
		if i < chunks-1 {
			end = start + chunkSize
		}
		chunk := p[start:end]
		padLen := g.randomPadLen(len(chunk))
		frameLen := geckoHeaderLen + int(padLen) + len(chunk)
		frame := g.frameWriteBuf[:]
		if frameLen > len(frame) {
			frame = make([]byte, frameLen)
		} else {
			frame = frame[:frameLen]
		}
		frame[0] = geckoFragmentFlag
		frame[1] = msgID
		frame[2] = byte(i)<<4 | byte(chunks)&0x0f
		binary.BigEndian.PutUint16(frame[3:5], padLen)
		if padLen > 0 {
			if _, err := rand.Read(frame[geckoHeaderLen : geckoHeaderLen+int(padLen)]); err != nil {
				return 0, err
			}
		}
		copy(frame[geckoHeaderLen+int(padLen):], chunk)
		if _, err := g.salamander.WriteTo(frame, addr); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (g *geckoPacketConn) randomPadLen(chunkLen int) uint16 {
	base := salamanderSaltLen + geckoHeaderLen + chunkLen
	lo := g.minPacketSize
	if base > lo {
		lo = base
	}
	if lo > g.maxPacketSize {
		return 0
	}
	return uint16(lo - base + randv2.IntN(g.maxPacketSize-lo+1))
}

func (g *geckoPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	s := &g.salamander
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
		rawLen := n - salamanderSaltLen
		firstByte := s.readBuf[salamanderSaltLen] ^ key[0]

		// 1-RTT QUIC short-header fast path: XOR directly into caller buffer p
		// with zero intermediate copies and zero heap allocations.
		if firstByte&geckoFragmentFlag == 0 {
			payloadLen := rawLen
			if payloadLen > len(p) {
				payloadLen = len(p)
			}
			xorSalamanderBlocks(p[:payloadLen], s.readBuf[salamanderSaltLen:salamanderSaltLen+payloadLen], &key)
			return payloadLen, addr, err
		}

		// Valid Gecko fragments start with exactly 0x80; drop unfragmented long
		// headers or truncated frames before decrypting the remainder.
		if firstByte != geckoFragmentFlag || rawLen < geckoHeaderLen {
			if err != nil {
				return 0, addr, err
			}
			continue
		}

		frame := s.readBuf[salamanderSaltLen:n]
		xorSalamanderBlocks(frame, frame, &key)

		msgID := frame[1]
		chunkIdx := frame[2] >> 4
		totalChunks := frame[2] & 0x0f
		padLen := binary.BigEndian.Uint16(frame[3:5])
		if totalChunks < geckoMinChunks || totalChunks > geckoMaxChunks || chunkIdx >= totalChunks {
			if err != nil {
				return 0, addr, err
			}
			continue
		}
		payloadStart := geckoHeaderLen + int(padLen)
		if payloadStart > rawLen {
			if err != nil {
				return 0, addr, err
			}
			continue
		}

		out, ready := g.acceptChunk(addr, msgID, chunkIdx, totalChunks, frame[payloadStart:rawLen])
		if !ready {
			if err != nil {
				return 0, addr, err
			}
			continue
		}
		return copy(p, out), addr, err
	}
}

func (g *geckoPacketConn) acceptChunk(addr net.Addr, msgID, chunkIdx, totalChunks uint8, payload []byte) ([]byte, bool) {
	addrString := ""
	if addr != nil {
		addrString = addr.String()
	}
	key := geckoReassemblyKey{addr: addrString, msgID: msgID}

	g.reassemblyMu.Lock()
	defer g.reassemblyMu.Unlock()

	now := time.Now()
	if now.Sub(g.lastSweep) >= geckoReassemblyTTL/2 {
		g.sweepExpiredLocked(now)
	}

	entry, loaded := g.reassembly[key]
	if !loaded {
		if g.perSource[addrString] >= geckoMaxPerSource {
			return nil, false
		}
		if len(g.reassembly) >= geckoMaxReassembly {
			g.evictOldestLocked()
		}
		entry = &geckoReassemblyEntry{
			chunks:   make([][]byte, totalChunks),
			total:    totalChunks,
			deadline: now.Add(geckoReassemblyTTL),
		}
		g.reassembly[key] = entry
		g.perSource[addrString]++
	} else if entry.total != totalChunks {
		return nil, false
	}
	if int(chunkIdx) >= len(entry.chunks) || entry.chunks[chunkIdx] != nil {
		return nil, false
	}
	payloadCopy := make([]byte, len(payload))
	copy(payloadCopy, payload)
	entry.chunks[chunkIdx] = payloadCopy
	entry.received++
	if entry.received < int(entry.total) {
		return nil, false
	}
	totalLen := 0
	for _, chunk := range entry.chunks {
		totalLen += len(chunk)
	}
	out := make([]byte, totalLen)
	off := 0
	for _, chunk := range entry.chunks {
		off += copy(out[off:], chunk)
	}
	g.dropEntryLocked(key)
	return out, true
}

func (g *geckoPacketConn) dropEntryLocked(key geckoReassemblyKey) {
	if _, loaded := g.reassembly[key]; !loaded {
		return
	}
	delete(g.reassembly, key)
	g.perSource[key.addr]--
	if g.perSource[key.addr] <= 0 {
		delete(g.perSource, key.addr)
	}
}

func (g *geckoPacketConn) evictOldestLocked() {
	var oldestKey geckoReassemblyKey
	var oldestDeadline time.Time
	first := true
	for key, entry := range g.reassembly {
		if first || entry.deadline.Before(oldestDeadline) {
			oldestKey = key
			oldestDeadline = entry.deadline
			first = false
		}
	}
	if !first {
		g.dropEntryLocked(oldestKey)
	}
}

func (g *geckoPacketConn) sweepExpiredLocked(now time.Time) {
	for key, entry := range g.reassembly {
		if now.After(entry.deadline) {
			g.dropEntryLocked(key)
		}
	}
	g.lastSweep = now
}

func (g *geckoPacketConn) Close() error {
	g.reassemblyMu.Lock()
	clear(g.reassembly)
	clear(g.perSource)
	g.reassemblyMu.Unlock()
	return g.PacketConn.Close()
}

var _ N.DeferredHandshakeConn = (*hy2HandshakeStreamConn)(nil)

type hy2HandshakeStreamConn struct {
	net.Conn
	owner         *Hysteria2
	qc            *quic.Conn
	threshold     time.Duration
	initPktsRecv  uint64
	firstReadDone atomic.Bool
	evicted       atomic.Bool
	closed        atomic.Bool
}

func newHY2HandshakeStreamConn(c net.Conn, owner *Hysteria2, qc *quic.Conn, threshold time.Duration) net.Conn {
	var initPktsRecv uint64
	if qc != nil {
		initPktsRecv = qc.ConnectionStats().PacketsReceived
	}
	return &hy2HandshakeStreamConn{
		Conn:         c,
		owner:        owner,
		qc:           qc,
		threshold:    threshold,
		initPktsRecv: initPktsRecv,
	}
}

func (s *hy2HandshakeStreamConn) Upstream() any {
	return s.Conn
}

func (s *hy2HandshakeStreamConn) Close() error {
	err := s.Conn.Close()
	if s.closed.CompareAndSwap(false, true) && s.owner != nil {
		s.owner.releaseActivity()
	}
	return err
}

func (s *hy2HandshakeStreamConn) NeedHandshake() bool {
	return N.NeedHandshake(s.Conn)
}

func (s *hy2HandshakeStreamConn) HandshakeOnFirstRead() bool {
	return true
}

func (s *hy2HandshakeStreamConn) hasReceivedServerFrames() bool {
	return s.qc != nil && s.qc.ConnectionStats().PacketsReceived > s.initPktsRecv
}

func (s *hy2HandshakeStreamConn) effectiveThreshold() time.Duration {
	if s.threshold <= 0 || s.qc == nil || s.firstReadDone.Load() || s.hasReceivedServerFrames() {
		return s.threshold
	}
	hopThreshold := hy2ReactiveHopThreshold
	if s.owner != nil {
		hopThreshold = s.owner.hopThresholdForConn(s.qc)
	}
	return hy2UnconfirmedDeadPathBudget(s.threshold, hopThreshold)
}

func (s *hy2HandshakeStreamConn) nextReadCheckDelay(unanswered, threshold time.Duration) time.Duration {
	wait := threshold - unanswered
	if s.owner != nil && s.owner.canReactivePortHop() {
		if hopWait := s.owner.nextReactiveHopDelay(s.qc, unanswered); hopWait > 0 && hopWait < wait {
			wait = hopWait
		}
	}
	if wait < 10*time.Millisecond {
		wait = 10 * time.Millisecond
	}
	return wait
}

func (s *hy2HandshakeStreamConn) Read(p []byte) (int, error) {
	if s.firstReadDone.Load() {
		return s.Conn.Read(p)
	}

	if s.qc != nil && s.threshold > 0 && s.qc.Context().Err() == nil {
		threshold := s.effectiveThreshold()
		unanswered := s.qc.UnansweredAckElicitingDuration()
		if threshold > 0 && unanswered >= threshold {
			s.evicted.Store(true)
			if s.owner != nil {
				s.owner.evictQUICConn(s.qc)
			}
		} else {
			if s.owner != nil {
				s.owner.maybeReactivePortHop(s.qc)
			}
			wait := s.nextReadCheckDelay(unanswered, threshold)
			if s.qc.Context().Err() == nil {
				var timerMu sync.Mutex
				var stopped bool
				var timer *time.Timer
				var onTimeout func()
				onTimeout = func() {
					timerMu.Lock()
					defer timerMu.Unlock()
					if stopped || s.firstReadDone.Load() || s.qc.Context().Err() != nil {
						return
					}
					curThreshold := s.effectiveThreshold()
					curUnanswered := s.qc.UnansweredAckElicitingDuration()
					if curThreshold > 0 && curUnanswered >= curThreshold {
						s.evicted.Store(true)
						if s.owner != nil {
							s.owner.evictQUICConn(s.qc)
						}
						return
					}
					if s.owner != nil {
						s.owner.maybeReactivePortHop(s.qc)
					}
					next := s.nextReadCheckDelay(curUnanswered, curThreshold)
					if timer != nil {
						timer.Reset(next)
					}
				}
				timerMu.Lock()
				timer = time.AfterFunc(wait, onTimeout)
				timerMu.Unlock()
				defer func() {
					timerMu.Lock()
					stopped = true
					if timer != nil {
						timer.Stop()
					}
					timerMu.Unlock()
				}()
			}
		}
	}

	n, err := s.Conn.Read(p)
	postThreshold := s.effectiveThreshold()
	s.firstReadDone.Store(true)
	if n == 0 && err != nil && s.qc != nil && postThreshold > 0 && s.qc.UnansweredAckElicitingDuration() >= postThreshold {
		s.evicted.Store(true)
		if s.owner != nil {
			s.owner.evictQUICConn(s.qc)
		}
	}
	if n == 0 && s.evicted.Load() && (err == nil || errors.Is(err, io.EOF)) {
		err = errHY2DeadPath
	}
	return n, err
}
