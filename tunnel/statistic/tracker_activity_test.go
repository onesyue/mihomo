package statistic

import (
	"testing"
	"time"
)

func TestLastActiveFallsBackToStartThenFollowsTraffic(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	info := &TrackerInfo{Start: start}
	if got := info.LastActive(); !got.Equal(start) {
		t.Fatalf("idle tracker LastActive = %v, want Start %v", got, start)
	}
	before := time.Now()
	info.touch()
	if got := info.LastActive(); got.Before(before) {
		t.Fatalf("touched tracker LastActive = %v, want >= %v", got, before)
	}
}

func TestCountFuncsRecordActivity(t *testing.T) {
	tt := &tcpTracker{TrackerInfo: &TrackerInfo{Start: time.Unix(1, 0)}, manager: DefaultManager}
	_, readers := tt.UnwrapReader()
	_, writers := tt.UnwrapWriter()
	readers[0](10)
	if tt.LastActive().Equal(time.Unix(1, 0)) {
		t.Fatal("relay read count did not record activity")
	}
	tt.lastActive.Store(0)
	writers[0](10)
	if tt.LastActive().Equal(time.Unix(1, 0)) {
		t.Fatal("relay write count did not record activity")
	}
}
