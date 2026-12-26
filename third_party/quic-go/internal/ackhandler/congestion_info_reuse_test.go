package ackhandler

import (
	"testing"
	"time"

	pubcc "github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/internal/monotime"
	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/utils"
	"github.com/metacubex/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type recordingCongestionEx struct {
	events [][]pubcc.PacketNumber
}

func (r *recordingCongestionEx) SetRTTStatsProvider(pubcc.RTTStatsProvider) {}
func (r *recordingCongestionEx) TimeUntilSend(pubcc.ByteCount) monotime.Time {
	return 0
}
func (r *recordingCongestionEx) HasPacingBudget(monotime.Time) bool { return true }
func (r *recordingCongestionEx) OnPacketSent(monotime.Time, pubcc.ByteCount, pubcc.PacketNumber, pubcc.ByteCount, bool) {
}
func (r *recordingCongestionEx) CanSend(pubcc.ByteCount) bool { return true }
func (r *recordingCongestionEx) MaybeExitSlowStart()          {}
func (r *recordingCongestionEx) OnPacketAcked(pubcc.PacketNumber, pubcc.ByteCount, pubcc.ByteCount, monotime.Time) {
}

func (r *recordingCongestionEx) OnCongestionEvent(pubcc.PacketNumber, pubcc.ByteCount, pubcc.ByteCount) {
}
func (r *recordingCongestionEx) OnRetransmissionTimeout(bool)       {}
func (r *recordingCongestionEx) SetMaxDatagramSize(pubcc.ByteCount) {}
func (r *recordingCongestionEx) InSlowStart() bool                  { return false }
func (r *recordingCongestionEx) InRecovery() bool                   { return false }
func (r *recordingCongestionEx) GetCongestionWindow() pubcc.ByteCount {
	return 1 << 30
}

func (r *recordingCongestionEx) OnCongestionEventEx(_ pubcc.ByteCount, _ monotime.Time, acked []pubcc.AckedPacketInfo, _ []pubcc.LostPacketInfo) {
	pns := make([]pubcc.PacketNumber, 0, len(acked))
	for _, p := range acked {
		pns = append(pns, p.PacketNumber)
	}
	r.events = append(r.events, pns)
}

func TestCongestionInfoReusedAcrossAcks(t *testing.T) {
	sph := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, false, false, nil,
		protocol.PerspectiveServer, nil, utils.DefaultLogger)
	h := sph.(*sentPacketHandler)
	cc := &recordingCongestionEx{}
	h.SetCongestionControl(cc)
	h.peerCompletedAddressValidation = true

	now := monotime.Now()
	send := func(n int) []protocol.PacketNumber {
		var pns []protocol.PacketNumber
		for range n {
			pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
			sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
			pns = append(pns, pn)
		}
		return pns
	}
	var want [][]pubcc.PacketNumber
	for round := range 3 {
		pns := send(10)
		ext := make([]pubcc.PacketNumber, len(pns))
		for i, pn := range pns {
			ext[i] = pubcc.PacketNumber(pn)
		}
		want = append(want, ext)
		now = now.Add(10 * time.Millisecond)
		_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns...)}, protocol.Encryption1RTT, now)
		require.NoError(t, err)
		require.Equal(t, want, cc.events, "round %d", round)
		require.Positive(t, cap(h.ackedPacketsInfo), "capacity must survive a normal ACK")
		require.Empty(t, h.ackedPacketsInfo)
	}

	pns := send(maxRetainedCongestionInfo + 1)
	now = now.Add(10 * time.Millisecond)
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns...)}, protocol.Encryption1RTT, now)
	require.NoError(t, err)
	require.Len(t, cc.events[len(cc.events)-1], maxRetainedCongestionInfo+1)
	require.Nil(t, h.ackedPacketsInfo, "an oversized array must be released")
}
