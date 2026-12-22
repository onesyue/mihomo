package statistic

import (
	"net"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type stubTrackedConn struct {
	N.ExtendedConn
}

func (stubTrackedConn) Chains() C.Chain               { return C.Chain{"DIRECT"} }
func (stubTrackedConn) ProviderChains() C.Chain       { return nil }
func (stubTrackedConn) AppendToChains(C.ProxyAdapter) {}
func (stubTrackedConn) RemoteDestination() string     { return "127.0.0.1" }

func TestTrackerPreCachesUUIDStringWithZeroPerCallAllocations(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	mgr := &Manager{}
	tr := NewTCPTracker(stubTrackedConn{ExtendedConn: N.NewExtendedConn(left)}, mgr, &C.Metadata{}, nil, 0, 0, false)
	defer tr.Close()

	require.Equal(t, tr.UUID.String(), tr.ID())
	require.Equal(t, tr.ID(), tr.Info().ID())

	allocs := testing.AllocsPerRun(100, func() {
		sink := tr.ID()
		if len(sink) != 36 {
			t.Fatal("invalid uuid length")
		}
	})
	require.Zero(t, allocs, "pre-cached Tracker.ID() must incur zero heap allocations")
}
