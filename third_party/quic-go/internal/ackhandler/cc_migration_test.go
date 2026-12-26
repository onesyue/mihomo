package ackhandler

import (
	"testing"
	"time"

	pubcc "github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/internal/monotime"
	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

type fakeExternalCC struct {
	window       pubcc.ByteCount
	datagramSize pubcc.ByteCount
	rttProvider  pubcc.RTTStatsProvider
}

const fakeExternalCCWindow pubcc.ByteCount = 7777777

func newFakeExternalCC() *fakeExternalCC {
	return &fakeExternalCC{window: fakeExternalCCWindow}
}

func (c *fakeExternalCC) SetRTTStatsProvider(p pubcc.RTTStatsProvider) { c.rttProvider = p }
func (c *fakeExternalCC) TimeUntilSend(pubcc.ByteCount) monotime.Time  { return 0 }
func (c *fakeExternalCC) HasPacingBudget(monotime.Time) bool           { return true }
func (c *fakeExternalCC) OnPacketSent(monotime.Time, pubcc.ByteCount, pubcc.PacketNumber, pubcc.ByteCount, bool) {
}
func (c *fakeExternalCC) CanSend(pubcc.ByteCount) bool { return true }
func (c *fakeExternalCC) MaybeExitSlowStart()          {}
func (c *fakeExternalCC) OnPacketAcked(pubcc.PacketNumber, pubcc.ByteCount, pubcc.ByteCount, monotime.Time) {
}

func (c *fakeExternalCC) OnCongestionEvent(pubcc.PacketNumber, pubcc.ByteCount, pubcc.ByteCount) {
}
func (c *fakeExternalCC) OnRetransmissionTimeout(bool)         {}
func (c *fakeExternalCC) SetMaxDatagramSize(s pubcc.ByteCount) { c.datagramSize = s }
func (c *fakeExternalCC) InSlowStart() bool                    { return false }
func (c *fakeExternalCC) InRecovery() bool                     { return false }
func (c *fakeExternalCC) GetCongestionWindow() pubcc.ByteCount { return c.window }

func newMigrationTestHandler(t *testing.T) (*sentPacketHandler, *utils.RTTStats) {
	t.Helper()
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(100*time.Millisecond, 0)
	sph := NewSentPacketHandler(
		0,
		1200,
		rttStats,
		&utils.ConnectionStats{},
		false,
		false,
		nil,
		protocol.PerspectiveServer,
		nil,
		utils.DefaultLogger,
	)
	h := sph.(*sentPacketHandler)
	h.DropPackets(protocol.EncryptionInitial, monotime.Now())
	h.DropPackets(protocol.EncryptionHandshake, monotime.Now())
	return h, rttStats
}

func TestSentPacketHandlerMigrationKeepsExternalCongestionControl(t *testing.T) {
	h, _ := newMigrationTestHandler(t)
	cc := newFakeExternalCC()
	h.SetCongestionControl(cc)
	require.Equal(t,
		protocol.ByteCount(fakeExternalCCWindow),
		h.getCongestionControl().GetCongestionWindow(),
	)

	h.MigratedPath(monotime.Now(), 1200)

	require.Equal(t,
		protocol.ByteCount(fakeExternalCCWindow),
		h.getCongestionControl().GetCongestionWindow(),
	)
	require.Equal(t, pubcc.ByteCount(1200), cc.datagramSize)
}

func TestSentPacketHandlerMigrationResetsExternalCongestionControlState(t *testing.T) {
	h, _ := newMigrationTestHandler(t)
	var built []*fakeExternalCC
	h.SetCongestionControlFactory(func(initial pubcc.ByteCount) pubcc.CongestionControl {
		cc := newFakeExternalCC()
		cc.datagramSize = initial
		built = append(built, cc)
		return cc
	})
	require.Len(t, built, 1)
	first := built[0]

	h.MigratedPath(monotime.Now(), 1234)

	require.Len(t, built, 2)
	require.NotSame(t, first, built[1])
	require.Equal(t, pubcc.ByteCount(1234), built[1].datagramSize)
	require.NotNil(t, built[1].rttProvider)
}

func TestSetCongestionControlFactoryConcurrentWithMaxDatagramSize(t *testing.T) {
	for range 50 {
		h, _ := newMigrationTestHandler(t)
		const last = protocol.ByteCount(1452)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for s := protocol.ByteCount(1200); s <= last; s += 4 {
				h.SetMaxDatagramSize(s)
			}
		}()
		h.SetCongestionControlFactory(func(initial pubcc.ByteCount) pubcc.CongestionControl {
			cc := newFakeExternalCC()
			cc.SetMaxDatagramSize(initial)
			return cc
		})
		<-done

		h.congestionMutex.RLock()
		cc := h.externalCongestion.(*fakeExternalCC)
		h.congestionMutex.RUnlock()
		require.Equal(t, pubcc.ByteCount(last), cc.datagramSize)
	}
}
