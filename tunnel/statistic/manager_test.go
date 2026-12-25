package statistic

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestManagerZeroHzIdleStandbyAndExactSpeedResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newManager(time.Second)
		done := make(chan struct{})
		go func() {
			defer close(done)
			mgr.handle()
		}()
		defer func() {
			mgr.stop()
			<-done
		}()

		// 1) Cold startup: 1st idle tick at 1s stays awake; 2nd consecutive idle tick at 2s parks at 0 Hz.
		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, uint64(1), mgr.ticks.Load())
		require.False(t, mgr.parked.Load())

		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, uint64(2), mgr.ticks.Load())
		require.True(t, mgr.parked.Load(), "manager must park after 2 consecutive idle ticks")

		// 2) 24 hours of complete idle standby (plus 0-byte EOF reads/writes): zero timer wakeups!
		mgr.PushUploaded(0)
		mgr.PushDownloaded(0)
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		require.Equal(t, uint64(2), mgr.ticks.Load(), "0 Hz standby must incur zero ticks across 24 idle hours")
		require.True(t, mgr.parked.Load())

		// 3) New traffic arrives: wakes handle() atomically and measures exact 1s B/s speed.
		mgr.PushUploaded(512 * 1024)
		mgr.PushDownloaded(2 * 1024 * 1024)
		synctest.Wait()
		require.False(t, mgr.parked.Load(), "PushUploaded/PushDownloaded must unpark handle() immediately")

		time.Sleep(400 * time.Millisecond)
		mgr.PushUploaded(512 * 1024)
		mgr.PushDownloaded(2 * 1024 * 1024)

		// Exactly 1.0s after wakeup (600ms remaining), the resumed 1 Hz ticker commits the full window.
		time.Sleep(600 * time.Millisecond)
		synctest.Wait()
		upNow, downNow := mgr.Now()
		require.Equal(t, int64(1024*1024), upNow)
		require.Equal(t, int64(4*1024*1024), downNow)
		upTot, downTot := mgr.Total()
		require.Equal(t, int64(1024*1024), upTot)
		require.Equal(t, int64(4*1024*1024), downTot)
		require.False(t, mgr.parked.Load())

		// 4) Traffic stops:
		//    - Next tick (+1s) decays Now() speed back to (0, 0) (must NOT park before decay completes).
		time.Sleep(time.Second)
		synctest.Wait()
		upNow, downNow = mgr.Now()
		require.Zero(t, upNow)
		require.Zero(t, downNow)
		require.False(t, mgr.parked.Load(), "must not park on the decay tick itself")

		//    - +2s (1st completely idle tick with temp==0 && blip==0): still awake.
		time.Sleep(time.Second)
		synctest.Wait()
		require.False(t, mgr.parked.Load())

		//    - +3s (2nd consecutive completely idle tick with temp==0 && blip==0): re-parks at 0 Hz.
		time.Sleep(time.Second)
		synctest.Wait()
		require.True(t, mgr.parked.Load())
		ticksAtPark := mgr.ticks.Load()

		time.Sleep(2 * time.Hour)
		synctest.Wait()
		require.Equal(t, ticksAtPark, mgr.ticks.Load(), "re-parked manager must stay at 0 Hz")
	})
}

func TestManagerConcurrentParkWakeRaceAndZeroValueSafety(t *testing.T) {
	// Zero-value &Manager{} (used in lightweight tracker unit tests) must never block or panic.
	var zeroMgr Manager
	zeroMgr.PushUploaded(128)
	zeroMgr.PushDownloaded(256)
	up, down := zeroMgr.Total()
	require.Equal(t, int64(128), up)
	require.Equal(t, int64(256), down)

	// High-frequency park/wake boundary race stress with short 4ms tick interval.
	mgr := newManager(4 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.handle()
	}()
	defer func() {
		mgr.stop()
		<-done
	}()

	const workers = 16
	const bursts = 25
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for b := range bursts {
				mgr.PushUploaded(100)
				mgr.PushDownloaded(200)
				_, _ = mgr.Now()
				if (id+b)%5 == 0 {
					// Pause past 2+ tick intervals so writers collide directly with parking transitions.
					time.Sleep(10 * time.Millisecond)
				}
			}
		}(w)
	}
	wg.Wait()

	upTot, downTot := mgr.Total()
	require.Equal(t, int64(workers*bursts*100), upTot)
	require.Equal(t, int64(workers*bursts*200), downTot)

	require.Eventually(t, func() bool {
		upNow, downNow := mgr.Now()
		return mgr.parked.Load() && upNow == 0 && downNow == 0
	}, time.Second, 5*time.Millisecond, "manager must decay speed to 0 and re-park cleanly after concurrent bursts")
}

func TestManagerConcurrentMemoryAndSnapshotRace(t *testing.T) {
	mgr := newManager(10 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.handle()
	}()
	defer func() {
		mgr.stop()
		<-done
	}()

	const workers = 8
	const iterations = 64
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for range iterations {
				_ = mgr.Memory()
				if id%2 == 0 {
					mgr.PushUploaded(64)
				}
			}
		}(w)
		go func(id int) {
			defer wg.Done()
			for range iterations {
				snap := mgr.Snapshot()
				require.NotNil(t, snap)
				if id%2 == 1 {
					mgr.PushDownloaded(128)
				}
			}
		}(w)
	}
	wg.Wait()

	rss := mgr.Memory()
	snap := mgr.Snapshot()
	require.NotNil(t, snap)
	require.Equal(t, rss, mgr.memory.Load())
}
