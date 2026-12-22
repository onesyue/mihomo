package quic

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/exp/slices"

	"github.com/metacubex/quic-go/internal/ackhandler"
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

func (c *Conn) storeSendConn(sc sendConn) {
	c.connPtr.Store(&sendConnHolder{sendConn: sc})
}

func (c *Conn) sendConn() sendConn {
	return c.connPtr.Load().sendConn
}

func (c *Conn) swapSendConn(raw rawConn) {
	c.sendConnMx.Lock()
	remoteAddr := c.sendConn().RemoteAddr()
	newSC := newSendConn(raw, remoteAddr, packetInfo{}, c.logger)
	c.storeSendConn(newSC)
	if sq, ok := c.sendQueue.(*sendQueue); ok {
		sq.SetConn(newSC)
		c.sendConnMx.Unlock()
		return
	}
	c.sendConnMx.Unlock()

	c.sendQueue.Close()
	c.sendQueue = newSendQueue(newSC)
	go func() {
		if err := c.sendQueue.Run(); err != nil {
			c.destroyImpl(err)
		}
	}()
}

// RebindLocalTransport atomically hot-swaps a client connection's outgoing UDP
// socket to newTr while keeping the replaced Transport registered for a bounded
// drain window (clamp(3*PTO, 500ms, 3s)) so in-flight server packets arriving
// on the old ephemeral UDP port are decrypted and acknowledged with zero loss.
//
// When preserveCongestion is true, the active congestion controller (BBR/Cubic)
// window, pacing state, and RTT estimates are preserved across the rebind, and
// an immediate 1-RTT packet is emitted from the new local port so a server with
// DisablePathManager flips its return address in zero extra RTTs.
//
// On success (nil error), Conn takes ownership of closing the previous Transport
// and its underlying net.PacketConn after the drain window elapses (or when Conn
// closes, whichever comes first). On error, ownership of newTr remains with the
// caller.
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
	if err := newTr.initWithConnIDLen(c.srcConnIDLen == 0, c.srcConnIDLen); err != nil {
		return err
	}
	if newTr.connIDLen != c.srcConnIDLen {
		return fmt.Errorf("quic: transport connection ID length (%d) does not match connection (%d)", newTr.connIDLen, c.srcConnIDLen)
	}
	if closeErr := newTr.closeErrValue(); closeErr != nil {
		return closeErr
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
	if closeErr := req.newTr.closeErrValue(); closeErr != nil {
		req.errCh <- closeErr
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

	// 1. Register newTr's packetHandlerMap alongside the existing runner so
	// packets arriving on either UDP port are processed during the drain window.
	c.connIDGenerator.AddConnRunner(
		newRunner,
		connRunnerCallbacks{
			AddConnectionID:    func(connID protocol.ConnectionID) { newRunner.Add(connID, c) },
			RemoveConnectionID: newRunner.Remove,
			ReplaceWithClosed:  newRunner.ReplaceWithClosed,
		},
	)
	for _, token := range c.connIDManager.ActiveStatelessResetTokens() {
		newRunner.AddResetToken(token, c)
	}

	// 2. Keep the previous runner active for clamp(3*PTO, 500ms, 3s), then close it.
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

	// 3. Atomically switch outgoing packet writes to newTr.
	c.swapSendConn(req.newTr.conn)
	c.activeRunner = newRunner
	c.activeTransport = req.newTr
	c.hasRebound = true

	// 4. Preserve or reset congestion control, RTT stats, and PMTUD state.
	if !req.preserveCongestion {
		initialPacketSize := protocol.ByteCount(c.config.InitialPacketSize)
		c.sentPacketHandler.MigratedPath(now, initialPacketSize)
		if resetter, ok := c.sentPacketHandler.(interface {
			ResetCongestionForMigration(protocol.ByteCount)
		}); ok {
			resetter.ResetCongestionForMigration(initialPacketSize)
		}
		c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(initialPacketSize)))
		if c.mtuDiscoverer != nil && c.peerParams != nil {
			maxPacketSize := protocol.ByteCount(protocol.MaxPacketBufferSize)
			if c.peerParams.MaxUDPPayloadSize > 0 && c.peerParams.MaxUDPPayloadSize < maxPacketSize {
				maxPacketSize = c.peerParams.MaxUDPPayloadSize
			}
			c.mtuDiscoverer.Reset(now, initialPacketSize, maxPacketSize)
		}
	}

	// 5. Emit an immediate 1-RTT packet from the new local UDP port so the server
	// updates its peer address without waiting for an idle/PTO timer.
	var sendErr error
	if c.handshakeComplete && !c.sendQueue.WouldBlock() && c.sentPacketHandler.SendMode(now) != ackhandler.SendAny {
		sendErr = c.sendImmediateRebind1RTTPacket(now)
	} else {
		if !c.hasPending1RTTFramesForRebind() {
			c.framer.QueueControlFrame(&wire.PingFrame{})
		}
		c.pacingDeadline = deadlineSendImmediately
		c.scheduleSending()
	}

	req.errCh <- sendErr
	return sendErr
}

func (c *Conn) hasPending1RTTFramesForRebind() bool {
	if c.framer.HasPingQueued() {
		return true
	}
	if c.retransmissionQueue.HasData(protocol.Encryption1RTT) {
		return true
	}
	if c.datagramQueue != nil && c.datagramQueue.HasData() {
		return true
	}
	return false
}

func (c *Conn) sendImmediateRebind1RTTPacket(now monotime.Time) error {
	packet, err := c.packer.PackPTOProbePacket(protocol.Encryption1RTT, c.maxPacketSize(), true, now, c.version)
	if err != nil || packet == nil {
		return err
	}
	if len(packet.longHdrPackets) == 0 && packet.shortHdrPacket == nil {
		packet.buffer.Release()
		return nil
	}
	return c.sendPackedCoalescedPacket(packet, c.sentPacketHandler.ECNMode(packet.IsOnlyShortHeaderPacket()), now)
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
	if dt.runner != nil && dt.runner != c.activeRunner {
		c.connIDGenerator.RemoveConnRunner(dt.runner)
		for _, token := range c.connIDManager.ActiveStatelessResetTokens() {
			dt.runner.RemoveResetToken(token)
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
