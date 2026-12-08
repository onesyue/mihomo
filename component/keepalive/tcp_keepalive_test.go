package keepalive

import (
	"testing"
	"time"
)

func TestShouldDisableKeepAliveAndroidPolicy(t *testing.T) {
	if !shouldDisableKeepAlive("android", false, 0) {
		t.Fatal("default 0s (Go 15s default) on Android must remain disabled")
	}
	if !shouldDisableKeepAlive("android", false, 15*time.Second) {
		t.Fatal("sub-60s keep-alive-idle on Android must remain disabled")
	}
	if !shouldDisableKeepAlive("android", false, 59*time.Second) {
		t.Fatal("59s keep-alive-idle on Android must remain disabled")
	}
	if shouldDisableKeepAlive("android", false, 60*time.Second) {
		t.Fatal("60s keep-alive-idle on Android should be allowed")
	}
	if shouldDisableKeepAlive("android", false, 300*time.Second) {
		t.Fatal("300s mobile carrier NAT keep-alive-idle on Android should be allowed")
	}
	if !shouldDisableKeepAlive("android", true, 300*time.Second) {
		t.Fatal("explicit disable-keep-alive must override idle duration on Android")
	}
}

func TestShouldDisableKeepAliveNonAndroidPreserved(t *testing.T) {
	for _, goos := range []string{"darwin", "ios", "linux", "windows"} {
		if shouldDisableKeepAlive(goos, false, 0) {
			t.Fatalf("%s default keepalive should not be forced disabled", goos)
		}
		if shouldDisableKeepAlive(goos, false, 30*time.Second) {
			t.Fatalf("%s 30s keepalive should be enabled", goos)
		}
		if !shouldDisableKeepAlive(goos, true, 300*time.Second) {
			t.Fatalf("%s explicit disable-keep-alive should disable keepalive", goos)
		}
	}
}

func TestSetKeepAliveOrderIndependence(t *testing.T) {
	prevIdle := KeepAliveIdle()
	prevInterval := KeepAliveInterval()
	prevDisable := disableKeepAlive.Load()
	t.Cleanup(func() {
		SetKeepAliveIdle(prevIdle)
		SetKeepAliveInterval(prevInterval)
		SetDisableKeepAlive(prevDisable)
	})

	SetDisableKeepAlive(false)
	SetKeepAliveIdle(300 * time.Second)
	if shouldDisableKeepAlive("android", disableKeepAlive.Load(), KeepAliveIdle()) {
		t.Fatal("setting idle after SetDisableKeepAlive(false) must still enable >=60s Android keepalive")
	}

	SetKeepAliveIdle(15 * time.Second)
	if !shouldDisableKeepAlive("android", disableKeepAlive.Load(), KeepAliveIdle()) {
		t.Fatal("lowering idle below 60s must disable Android keepalive")
	}
}
