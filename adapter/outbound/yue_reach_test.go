package outbound

import (
	"net/netip"
	"testing"
)

func newReachHy2(t *testing.T, port int, ports string) *Hysteria2 {
	t.Helper()
	h, err := NewHysteria2(Hysteria2Option{
		Name:     "hy2",
		Server:   "entry.example",
		Port:     port,
		Ports:    ports,
		Password: "p",
		SNI:      "entry.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func cloneHy2(t *testing.T, owner *Hysteria2) *Hysteria2 {
	t.Helper()
	c, err := CloneForReachProbe(owner, netip.MustParseAddr("203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*Hysteria2)
}

// With a hop set the real client never dials `port`; the probe must take a
// port from `ports` like the client does, and must not hop.
func TestReachCloneHy2ProbesAHopPort(t *testing.T) {
	old := reachHopPick
	t.Cleanup(func() { reachHopPick = old })

	owner := newReachHy2(t, 443, "20000-20002,30000")
	for idx, want := range []int{20000, 20001, 20002, 30000} {
		reachHopPick = func(n int) int {
			if n != 4 {
				t.Fatalf("hop set size = %d, want 4", n)
			}
			return idx
		}
		c := cloneHy2(t, owner)
		if c.option.Port != want || c.option.Ports != "" {
			t.Fatalf("clone port=%d ports=%q, want %d and no hopping", c.option.Port, c.option.Ports, want)
		}
		if c.option.Server != "203.0.113.7" || c.option.SNI != "entry.example" {
			t.Fatalf("clone must pin the address and keep the SNI: %+v", c.option)
		}
	}
	// The owner keeps its configuration (and owner matching keeps `port`).
	if owner.option.Port != 443 || owner.option.Ports != "20000-20002,30000" {
		t.Fatalf("owner mutated: %+v", owner.option)
	}
	if _, p, proto, ok := ReachProbeServer(owner); !ok || p != 443 || proto != "hy2" {
		t.Fatalf("ReachProbeServer = %d %s %v", p, proto, ok)
	}
}

func TestReachCloneHy2SinglePortUnchanged(t *testing.T) {
	c := cloneHy2(t, newReachHy2(t, 8443, ""))
	if c.option.Port != 8443 || c.option.Ports != "" {
		t.Fatalf("single-port clone changed: port=%d ports=%q", c.option.Port, c.option.Ports)
	}
}

func TestReachHopPortRejectsBadSets(t *testing.T) {
	if _, err := reachHopPort("x-y"); err == nil {
		t.Fatal("malformed hop set must fail")
	}
}
