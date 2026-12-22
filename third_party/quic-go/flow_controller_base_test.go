package quic

import (
	"testing"
	"time"

	"github.com/metacubex/quic-go/internal/monotime"
	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestReceiveFlowControllerBurstAutoTuning(t *testing.T) {
	newController := func(
		initial, maxWindow protocol.ByteCount,
		allow func(protocol.ByteCount) bool,
	) (*receiveFlowController, monotime.Time) {
		rttStats := utils.NewRTTStats()
		rttStats.UpdateRTT(time.Second, 0)
		require.Equal(t, time.Second, rttStats.SmoothedRTT())

		now := monotime.Now()
		fc := &receiveFlowController{
			rttStats:             rttStats,
			receiveWindow:        initial,
			receiveWindowSize:    initial,
			maxReceiveWindowSize: maxWindow,
			allowWindowIncrease:  allow,
			logger:               utils.DefaultLogger,
		}
		fc.startNewAutoTuningEpoch(now)
		return fc, now
	}

	t.Run("elapsed below 2*fraction*rtt jumps 4x and caps at maxReceiveWindowSize", func(t *testing.T) {
		fc, now := newController(100, 1000, nil)
		// fraction = 0.8 -> 2*fraction*rtt = 1600ms; elapsed = 1500ms < 1600ms -> 4x
		fc.addBytesRead(80)
		require.Equal(t, protocol.ByteCount(80+400), fc.getWindowUpdate(now.Add(1500*time.Millisecond)))
		require.Equal(t, protocol.ByteCount(400), fc.receiveWindowSize)

		// Next high-velocity epoch: 4 * 400 = 1600, capped at maxReceiveWindowSize = 1000
		fc.addBytesRead(320)
		require.Equal(t, protocol.ByteCount(400+1000), fc.getWindowUpdate(now.Add(2500*time.Millisecond)))
		require.Equal(t, protocol.ByteCount(1000), fc.receiveWindowSize)
	})

	t.Run("falls back to 2x when allowWindowIncrease rejects 4x delta", func(t *testing.T) {
		var deltas []protocol.ByteCount
		fc, now := newController(100, 1000, func(delta protocol.ByteCount) bool {
			deltas = append(deltas, delta)
			return delta <= 150
		})
		// fraction = 0.8 -> 2*fraction*rtt = 1600ms; elapsed = 1000ms < 1600ms
		// Tries 4x (newSize=400, delta=300 -> rejected), falls back to 2x (fallbackSize=200, delta=100 -> approved)
		fc.addBytesRead(80)
		require.Equal(t, protocol.ByteCount(80+200), fc.getWindowUpdate(now.Add(time.Second)))
		require.Equal(t, protocol.ByteCount(200), fc.receiveWindowSize)
		require.Equal(t, []protocol.ByteCount{300, 100}, deltas)
	})

	t.Run("elapsed between 2*fraction*rtt and 4*fraction*rtt steps 2x", func(t *testing.T) {
		fc, now := newController(100, 1000, nil)
		// fraction = 0.8 -> 2*fraction*rtt = 1600ms, 4*fraction*rtt = 3200ms
		// boundary elapsed == 1600ms (>= 2*fraction*rtt and < 4*fraction*rtt) -> 2x
		fc.addBytesRead(80)
		require.Equal(t, protocol.ByteCount(80+200), fc.getWindowUpdate(now.Add(1600*time.Millisecond)))
		require.Equal(t, protocol.ByteCount(200), fc.receiveWindowSize)

		// interior elapsed = 2500ms -> 2x (200 -> 400)
		fc.addBytesRead(160)
		require.Equal(t, protocol.ByteCount(240+400), fc.getWindowUpdate(now.Add(4100*time.Millisecond)))
		require.Equal(t, protocol.ByteCount(400), fc.receiveWindowSize)
	})
}
