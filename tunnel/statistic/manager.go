package statistic

import (
	"os"
	"sync"
	stdatomic "sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/xsync"
	"github.com/metacubex/mihomo/component/memory"
)

var (
	DefaultManager     *Manager
	hy2PortHops        stdatomic.Uint64
	groupFastFailovers stdatomic.Uint64
)

// RecordHy2PortHop increments the lock-free global counter of zero-drop
// Hysteria2 local/remote UDP port hot-rebinds and anti-QoS rotations.
func RecordHy2PortHop() uint64 {
	return hy2PortHops.Add(1)
}

// Hy2PortHops returns the cumulative count of Hysteria2 zero-drop port hops.
func Hy2PortHops() uint64 {
	return hy2PortHops.Load()
}

// RecordGroupFastFailover increments the lock-free global counter of automatic
// group staggered hedged wins and fast TCP/UDP dial failovers.
func RecordGroupFastFailover() uint64 {
	return groupFastFailovers.Add(1)
}

// GroupFastFailovers returns the cumulative count of automatic group fast failovers.
func GroupFastFailovers() uint64 {
	return groupFastFailovers.Load()
}

const (
	defaultStatisticTickInterval = time.Second
	idleParkConsecutiveTicks     = 2
)

func init() {
	DefaultManager = newManager(defaultStatisticTickInterval)

	go DefaultManager.handle()
}

func newManager(tickInterval time.Duration) *Manager {
	if tickInterval <= 0 {
		tickInterval = defaultStatisticTickInterval
	}
	return &Manager{
		uploadTemp:         atomic.NewInt64(0),
		downloadTemp:       atomic.NewInt64(0),
		uploadBlip:         atomic.NewInt64(0),
		downloadBlip:       atomic.NewInt64(0),
		uploadTotal:        atomic.NewInt64(0),
		downloadTotal:      atomic.NewInt64(0),
		proxyUploadTotal:   atomic.NewInt64(0),
		proxyDownloadTotal: atomic.NewInt64(0),
		pid:                int32(os.Getpid()),
		wakeCh:             make(chan struct{}, 1),
		stopCh:             make(chan struct{}),
		tickInterval:       tickInterval,
	}
}

type Manager struct {
	connections        xsync.Map[string, Tracker]
	uploadTemp         atomic.Int64
	downloadTemp       atomic.Int64
	uploadBlip         atomic.Int64
	downloadBlip       atomic.Int64
	uploadTotal        atomic.Int64
	downloadTotal      atomic.Int64
	proxyUploadTotal   atomic.Int64
	proxyDownloadTotal atomic.Int64
	pid                int32
	memory             atomic.Uint64

	wakeCh       chan struct{}
	stopCh       chan struct{}
	stopOnce     sync.Once
	tickInterval time.Duration
	parked       stdatomic.Bool
	ticks        stdatomic.Uint64
}

func (m *Manager) Join(c Tracker) {
	m.connections.Store(c.ID(), c)
}

func (m *Manager) Leave(c Tracker) {
	m.connections.Delete(c.ID())
}

func (m *Manager) Get(id string) (c Tracker) {
	if value, ok := m.connections.Load(id); ok {
		c = value
	}
	return
}

func (m *Manager) Range(f func(c Tracker) bool) {
	m.connections.Range(func(key string, value Tracker) bool {
		return f(value)
	})
}

func (m *Manager) wake() {
	if !m.parked.Load() {
		return
	}
	if m.parked.CompareAndSwap(true, false) {
		if ch := m.wakeCh; ch != nil {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Manager) stop() {
	if m.stopCh == nil {
		return
	}
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
}

func (m *Manager) PushUploaded(size int64) {
	if size <= 0 {
		return
	}
	m.uploadTemp.Add(size)
	m.uploadTotal.Add(size)
	m.wake()
}

func (m *Manager) PushDownloaded(size int64) {
	if size <= 0 {
		return
	}
	m.downloadTemp.Add(size)
	m.downloadTotal.Add(size)
	m.wake()
}

func (m *Manager) PushProxyUploaded(size int64) {
	if size <= 0 {
		return
	}
	m.proxyUploadTotal.Add(size)
}

func (m *Manager) PushProxyDownloaded(size int64) {
	if size <= 0 {
		return
	}
	m.proxyDownloadTotal.Add(size)
}

func (m *Manager) Now() (up int64, down int64) {
	return m.uploadBlip.Load(), m.downloadBlip.Load()
}

func (m *Manager) Total() (up, down int64) {
	return m.uploadTotal.Load(), m.downloadTotal.Load()
}

func (m *Manager) ProxyTotal() (up, down int64) {
	return m.proxyUploadTotal.Load(), m.proxyDownloadTotal.Load()
}

func (m *Manager) Memory() uint64 {
	m.updateMemory()
	return m.memory.Load()
}

func (m *Manager) Snapshot() *Snapshot {
	var connections []*TrackerInfo
	m.Range(func(c Tracker) bool {
		connections = append(connections, c.Info())
		return true
	})
	return &Snapshot{
		UploadTotal:        m.uploadTotal.Load(),
		DownloadTotal:      m.downloadTotal.Load(),
		Connections:        connections,
		Memory:             m.memory.Load(),
		Hy2PortHops:        Hy2PortHops(),
		GroupFastFailovers: GroupFastFailovers(),
	}
}

func (m *Manager) updateMemory() {
	stat, err := memory.GetMemoryInfo(m.pid)
	if err != nil {
		return
	}
	m.memory.Store(stat.RSS)
}

func (m *Manager) ResetStatistic() {
	m.uploadTemp.Store(0)
	m.uploadBlip.Store(0)
	m.uploadTotal.Store(0)
	m.proxyUploadTotal.Store(0)
	m.downloadTemp.Store(0)
	m.downloadBlip.Store(0)
	m.downloadTotal.Store(0)
	m.proxyDownloadTotal.Store(0)
}

func (m *Manager) handle() {
	interval := m.tickInterval
	if interval <= 0 {
		interval = defaultStatisticTickInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	idleTicks := 0
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			wasBlipZero := m.uploadBlip.Load() == 0 && m.downloadBlip.Load() == 0
			up := m.uploadTemp.Swap(0)
			down := m.downloadTemp.Swap(0)
			m.uploadBlip.Store(up)
			m.downloadBlip.Store(down)
			m.ticks.Add(1)

			if up == 0 && down == 0 && wasBlipZero && m.wakeCh != nil {
				idleTicks++
			} else {
				idleTicks = 0
			}
			if idleTicks < idleParkConsecutiveTicks {
				continue
			}

			m.parked.Store(true)
			if m.uploadTemp.Load() != 0 || m.downloadTemp.Load() != 0 {
				if !m.parked.CompareAndSwap(true, false) {
					select {
					case <-m.wakeCh:
					case <-m.stopCh:
						return
					}
				}
				idleTicks = 0
				continue
			}

			ticker.Stop()
			select {
			case <-ticker.C:
			default:
			}

			select {
			case <-m.stopCh:
				return
			case <-m.wakeCh:
				idleTicks = 0
				ticker.Reset(interval)
			}
		}
	}
}

type Snapshot struct {
	DownloadTotal      int64          `json:"downloadTotal"`
	UploadTotal        int64          `json:"uploadTotal"`
	Connections        []*TrackerInfo `json:"connections"`
	Memory             uint64         `json:"memory"`
	Hy2PortHops        uint64         `json:"hy2_port_hops"`
	GroupFastFailovers uint64         `json:"group_fast_failovers"`
}
