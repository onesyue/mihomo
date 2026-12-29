package quic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/internal/monotime"
	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/wire"
)

const (
	minRebindDrainDuration = 500 * time.Millisecond
	maxRebindDrainDuration = 3 * time.Second
)

type rebindRequest struct {
	newTr              *Transport
	preserveCongestion bool
	errCh              chan error
}

type drainingTransport struct {
	deadline monotime.Time
	runner   connRunner
	tr       *Transport
}

func clampRebindDrainDuration(pto time.Duration) time.Duration {
	drain := 3 * pto
	if drain < minRebindDrainDuration {
		return minRebindDrainDuration
	}
	if drain > maxRebindDrainDuration {
		return maxRebindDrainDuration
	}
	return drain
}

func udpAddrsSameIP(a, b net.Addr) bool {
	ua, okA := a.(*net.UDPAddr)
	ub, okB := b.(*net.UDPAddr)
	if !okA || !okB || ua == nil || ub == nil {
		return false
	}
	return ua.IP.Equal(ub.IP)
}

// RebindLocalTransport hot-swaps a client connection's outgoing UDP socket to
// newTr. The previous transport stays registered for clamp(3*PTO, 500ms, 3s)
// so packets still arriving on the old port are acknowledged.
//
// preserveCongestion keeps the active controller and RTT estimate. Hysteria2
// port hopping passes true. A false value resets congestion the same way a
// cross-IP migration does: custom BBR receives OnRetransmissionTimeout, and
// the built-in controller is replaced with Reno.
//
// On success, Conn closes the previous transport after the drain window.
// On error, the caller still owns newTr.
func (c *Conn) RebindLocalTransport(newTr *Transport, preserveCongestion bool) error {
	if c == nil {
		return errors.New("quic: nil connection")
	}
	if c.perspective != protocol.PerspectiveClient {
		return errors.New("quic: server connection cannot rebind local transport")
	}
	if newTr == nil {
		return errors.New("quic: nil transport")
	}
	if newTr.Conn == nil {
		return errors.New("quic: transport PacketConn not set")
	}
	if err := c.Context().Err(); err != nil {
		return context.Cause(c.Context())
	}
	if c.srcConnIDLen > 0 {
		newTr.ConnectionIDLength = c.srcConnIDLen
	}
	if err := newTr.init(c.srcConnIDLen == 0); err != nil {
		return err
	}
	if newTr.connIDLen != c.srcConnIDLen {
		return fmt.Errorf("quic: transport connection ID length (%d) does not match connection (%d)", newTr.connIDLen, c.srcConnIDLen)
	}
	if newTr.closeErr != nil {
		return newTr.closeErr
	}

	req := rebindRequest{
		newTr:              newTr,
		preserveCongestion: preserveCongestion,
		errCh:              make(chan error, 1),
	}
	select {
	case c.rebindChan <- req:
	case <-c.Context().Done():
		return context.Cause(c.Context())
	}
	select {
	case err := <-req.errCh:
		return err
	case <-c.Context().Done():
		return context.Cause(c.Context())
	}
}

func (c *Conn) drainPendingRebindRequests() error {
	for {
		select {
		case req := <-c.rebindChan:
			if err := c.handleRebindRequest(req, monotime.Now()); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

func (c *Conn) handleRebindRequest(req rebindRequest, now monotime.Time) error {
	if req.newTr.closeErr != nil {
		req.errCh <- req.newTr.closeErr
		return nil
	}
	newRunner := (*packetHandlerMap)(req.newTr)
	if req.newTr == c.activeTransport || connRunner(newRunner) == c.activeRunner {
		req.errCh <- errors.New("quic: transport is already active on connection")
		return nil
	}
	for _, dt := range c.drainingTransports {
		if dt.tr == req.newTr || dt.runner == connRunner(newRunner) {
			req.errCh <- errors.New("quic: transport is currently draining on connection")
			return nil
		}
	}
	if c.primaryPath == nil || c.connIDGenerator == nil {
		req.errCh <- errors.New("quic: connection is not ready to rebind")
		return nil
	}
	if !c.connIDGenerator.AddConnRunner(newRunner, c.primaryPath) {
		req.errCh <- errors.New("quic: transport is already registered on connection")
		return nil
	}
	for _, token := range c.connIDManager.ActiveStatelessResetTokens() {
		newRunner.AddResetToken(token, c.primaryPath)
	}

	oldRunner := c.activeRunner
	oldTr := c.activeTransport
	if oldRunner != nil {
		drain := clampRebindDrainDuration(c.rttStats.PTO(c.handshakeConfirmed))
		c.enqueueDrainingTransport(drainingTransport{
			deadline: now.Add(drain),
			runner:   oldRunner,
			tr:       oldTr,
		})
	}

	remoteAddr := c.conn.RemoteAddr()
	c.conn = newSendConn(req.newTr.conn, remoteAddr, packetInfo{}, c.logger)
	c.sendQueue.Close()
	c.sendQueue = newSendQueue(c.conn)
	go func() {
		if err := c.sendQueue.Run(); err != nil {
			c.destroyImpl(err)
		}
	}()
	c.activeRunner = newRunner
	c.activeTransport = req.newTr
	c.hasRebound = true

	if !req.preserveCongestion {
		initialPacketSize := protocol.ByteCount(c.config.initialPacketSize())
		c.sentPacketHandler.MigratedPath(now, initialPacketSize)
		c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(initialPacketSize)))
		if c.mtuDiscoverer != nil {
			c.mtuDiscoverer.Reset(initialPacketSize, c.maxMTU())
		}
	}

	if !c.handshakeComplete {
		c.framer.QueueControlFrame(&wire.PingFrame{})
	} else if c.retransmissionQueue == nil || !c.retransmissionQueue.HasData(protocol.Encryption1RTT) {
		c.framer.QueueControlFrame(&wire.PingFrame{})
	}
	c.pacingDeadline = deadlineSendImmediately
	c.scheduleSending()

	req.errCh <- nil
	return nil
}

func (c *Conn) enqueueDrainingTransport(dt drainingTransport) {
	idx := slices.IndexFunc(c.drainingTransports, func(existing drainingTransport) bool {
		return existing.deadline.After(dt.deadline)
	})
	if idx == -1 {
		c.drainingTransports = append(c.drainingTransports, dt)
		return
	}
	c.drainingTransports = slices.Insert(c.drainingTransports, idx, dt)
}

func (c *Conn) nextRebindDrainDeadline() monotime.Time {
	if len(c.drainingTransports) == 0 {
		return 0
	}
	return c.drainingTransports[0].deadline
}

func (c *Conn) detachAndCloseDrainingTransport(dt drainingTransport) {
	if dt.runner != nil && dt.runner != c.activeRunner && c.connIDGenerator != nil {
		c.connIDGenerator.RemoveConnRunner(dt.runner)
		if c.connIDManager != nil {
			for _, token := range c.connIDManager.ActiveStatelessResetTokens() {
				dt.runner.RemoveResetToken(token)
			}
		}
	}
	if dt.tr != nil && dt.tr != c.activeTransport {
		tr := dt.tr
		c.rebindCloseWG.Add(1)
		go func() {
			defer c.rebindCloseWG.Done()
			tr.closeAndReleaseConn()
		}()
	}
}

func (c *Conn) retireDrainedTransports(now monotime.Time) {
	for len(c.drainingTransports) > 0 {
		dt := c.drainingTransports[0]
		if dt.deadline.After(now) {
			return
		}
		c.drainingTransports[0] = drainingTransport{}
		c.drainingTransports = c.drainingTransports[1:]
		c.detachAndCloseDrainingTransport(dt)
	}
}

func (c *Conn) retireAllDrainingTransports() {
	for i, dt := range c.drainingTransports {
		c.drainingTransports[i] = drainingTransport{}
		c.detachAndCloseDrainingTransport(dt)
	}
	c.drainingTransports = nil
}

// SetCongestionControl replaces the congestion controller.
// Custom BBR implements CongestionControlEx and is notified in batches.
func (c *Conn) SetCongestionControl(cc congestion.CongestionControl) {
	type setter interface {
		SetCongestionControl(congestion.CongestionControl)
	}
	c.sentPacketHandler.(setter).SetCongestionControl(cc)
}

// SetCongestionControlFactory installs a factory that builds the connection's
// congestion controller now and rebuilds it in initial state after migration.
func (c *Conn) SetCongestionControlFactory(factory func(initialMaxDatagramSize congestion.ByteCount) congestion.CongestionControl) {
	type setter interface {
		SetCongestionControlFactory(func(congestion.ByteCount) congestion.CongestionControl)
	}
	c.sentPacketHandler.(setter).SetCongestionControlFactory(factory)
}

// SetRemoteAddr replaces the peer address used for outgoing packets.
func (c *Conn) SetRemoteAddr(addr net.Addr) {
	if c == nil || c.conn == nil || addr == nil {
		return
	}
	if setter, ok := c.conn.(interface{ SetRemoteAddr(net.Addr) }); ok {
		setter.SetRemoteAddr(addr)
		return
	}
	c.conn.ChangeRemoteAddr(addr, packetInfo{})
}

// Config returns the connection configuration.
func (c *Conn) Config() *Config {
	if c == nil {
		return nil
	}
	return c.config
}

// UnansweredAckElicitingDuration reports how long the connection has been
// waiting for a peer packet since it sent the first ack-eliciting packet
// after idle. It returns 0 when no such packet is outstanding.
func (c *Conn) UnansweredAckElicitingDuration() time.Duration {
	if c == nil {
		return 0
	}
	since := monotime.Time(c.unansweredAckElicitingSince.Load())
	if since.IsZero() {
		return 0
	}
	d := monotime.Since(since)
	if d < 0 {
		return 0
	}
	return d
}
