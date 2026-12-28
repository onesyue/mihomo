package route

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/transport/vmess"
)

// Exercise the existing TCP/TLS/WS/VLESS/HTTP request, never a second probe.
func TestVLESSProbeFailureStages(t *testing.T) {
	for _, phase := range []string{"tcp_connect", "tls_handshake", "ws_upgrade", "vless_first_packet", "target_response", "success"} {
		t.Run(phase, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if phase == "ws_upgrade" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				c, err := vmess.StreamUpgradedWebsocketConn(w, r)
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Read(make([]byte, 4096)); err != nil {
					return
				}
				if phase == "vless_first_packet" {
					_, _ = c.Write([]byte{99, 0})
					return
				}
				if phase == "target_response" {
					_, _ = c.Write([]byte{0, 0})
					return
				}
				time.Sleep(5 * time.Millisecond)
				_, _ = c.Write(append([]byte{0, 0}, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")...))
			})
			s := httptest.NewUnstartedServer(handler)
			if phase == "tls_handshake" {
				s.Start()
			} else {
				s.StartTLS()
			}
			addr := s.Listener.Addr().String()
			if phase == "tcp_connect" {
				s.Close()
			} else {
				defer s.Close()
			}
			host, portText, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(portText)
			p, err := outbound.NewVless(outbound.VlessOption{
				Name: "fixture", Server: host, Port: port,
				UUID: "00000000-0000-4000-8000-000000000001", TLS: true, SkipCertVerify: true, Network: "ws",
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/delay?timeout=1000&url=http%3A%2F%2Ffixture.invalid%2F", nil)
			r = r.WithContext(context.WithValue(r.Context(), CtxKeyProxy, adapter.NewProxy(p)))
			w := httptest.NewRecorder()
			getProxyDelay(w, r)
			want := phase
			if phase == "success" {
				want = ""
				if w.Code != 200 {
					t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
				var payload map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				for _, k := range []string{"delay", "dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms"} {
					if _, ok := payload[k]; !ok {
						t.Fatalf("expected additive key %q in 200 delay response: %v", k, payload)
					}
				}
			}
			if got := w.Header().Get("X-Yue-Probe-Failure-Stage"); got != want {
				t.Fatalf("stage=%q want=%q status=%d body=%s", got, want, w.Code, w.Body.String())
			}
		})
	}
}

func TestVLESSProbeTimeoutStage(t *testing.T) {
	accepted := make(chan struct{})
	release := make(chan struct{})
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(accepted); <-release }))
	defer s.Close()
	defer close(release)
	host, portText, _ := net.SplitHostPort(s.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	p, err := outbound.NewVless(outbound.VlessOption{Name: "fixture", Server: host, Port: port, UUID: "00000000-0000-4000-8000-000000000001", TLS: true, SkipCertVerify: true, Network: "ws"})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/delay?timeout=500&url=http%3A%2F%2Ffixture.invalid%2F", nil)
	r = r.WithContext(context.WithValue(r.Context(), CtxKeyProxy, adapter.NewProxy(p)))
	w := httptest.NewRecorder()
	getProxyDelay(w, r)
	select {
	case <-accepted:
	default:
		t.Fatal("never reached WS request")
	}
	if w.Code != 504 || w.Header().Get("X-Yue-Probe-Failure-Stage") != "ws_upgrade" {
		t.Fatalf("wrong timeout: %d %v", w.Code, w.Header())
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode 504 body: %v (%q)", err, w.Body.String())
	}
	if payload["message"] != "Timeout" || payload["failure_stage"] != "ws_upgrade" {
		t.Fatalf("unexpected 504 metadata: %v", payload)
	}
	for _, k := range []string{"dns_ms", "connect_ms", "tls_ms", "total_ms"} {
		if _, ok := payload[k]; !ok {
			t.Fatalf("expected completed waterfall key %q on 504 timeout: %v", k, payload)
		}
	}
	if _, ok := payload["ttfb_ms"]; ok {
		t.Fatalf("unreached ttfb_ms must not appear on ws_upgrade timeout: %v", payload)
	}
}

func TestRealityAndHY2ProbeFailureStagesAndPartialWaterfallJSON(t *testing.T) {
	t.Run("vless_reality_tcp_refused_503", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		host, portText, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portText)
		_ = ln.Close()

		p, err := outbound.NewVless(outbound.VlessOption{
			Name:              "reality-tcp-dead",
			Server:            host,
			Port:              port,
			UUID:              "00000000-0000-4000-8000-000000000001",
			TLS:               true,
			ServerName:        "www.microsoft.com",
			ClientFingerprint: "chrome",
			RealityOpts: outbound.RealityOptions{
				PublicKey: "05s67377f621r372B1F2b2Z2_25292d2h2l2p2t2x20",
				ShortID:   "0123",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		r := httptest.NewRequest("GET", "/delay?timeout=1000&url=http%3A%2F%2Ffixture.invalid%2F", nil)
		r = r.WithContext(context.WithValue(r.Context(), CtxKeyProxy, adapter.NewProxy(p)))
		w := httptest.NewRecorder()
		getProxyDelay(w, r)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d body=%s", w.Code, w.Body.String())
		}
		if got := w.Header().Get("X-Yue-Probe-Failure-Stage"); got != "tcp_connect" {
			t.Fatalf("header stage=%q, want tcp_connect", got)
		}
		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload["failure_stage"] != "tcp_connect" || payload["message"] == "" {
			t.Fatalf("unexpected 503 payload: %v", payload)
		}
		for _, k := range []string{"dns_ms", "connect_ms", "total_ms"} {
			if _, ok := payload[k]; !ok {
				t.Fatalf("missing partial waterfall key %q on 503 tcp_connect failure: %v", k, payload)
			}
		}
		for _, unreached := range []string{"tls_ms", "ttfb_ms"} {
			if _, ok := payload[unreached]; ok {
				t.Fatalf("unreached key %q must be omitted on tcp_connect failure: %v", unreached, payload)
			}
		}
	})

	t.Run("vless_reality_tls_handshake_503_and_504", func(t *testing.T) {
		for _, stall := range []bool{false, true} {
			mode := "503_bad_record"
			if stall {
				mode = "504_stalled_serverhello"
			}
			t.Run(mode, func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				release := make(chan struct{})
				defer close(release)
				go func() {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					defer c.Close()
					if stall {
						<-release
						return
					}
					_, _ = c.Write([]byte("not-a-tls-server-hello"))
				}()

				host, portText, _ := net.SplitHostPort(ln.Addr().String())
				port, _ := strconv.Atoi(portText)
				p, err := outbound.NewVless(outbound.VlessOption{
					Name:              "reality-tls-fail",
					Server:            host,
					Port:              port,
					UUID:              "00000000-0000-4000-8000-000000000001",
					TLS:               true,
					ServerName:        "www.microsoft.com",
					ClientFingerprint: "chrome",
					RealityOpts: outbound.RealityOptions{
						PublicKey: "05s67377f621r372B1F2b2Z2_25292d2h2l2p2t2x20",
						ShortID:   "0123",
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()

				r := httptest.NewRequest("GET", "/delay?timeout=180&url=http%3A%2F%2Ffixture.invalid%2F", nil)
				r = r.WithContext(context.WithValue(r.Context(), CtxKeyProxy, adapter.NewProxy(p)))
				w := httptest.NewRecorder()
				getProxyDelay(w, r)

				wantCode := http.StatusServiceUnavailable
				if stall {
					wantCode = http.StatusGatewayTimeout
				}
				if w.Code != wantCode {
					t.Fatalf("status=%d want=%d body=%s", w.Code, wantCode, w.Body.String())
				}
				if got := w.Header().Get("X-Yue-Probe-Failure-Stage"); got != "tls_handshake" {
					t.Fatalf("header stage=%q, want tls_handshake", got)
				}
				var payload map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				if payload["failure_stage"] != "tls_handshake" {
					t.Fatalf("body failure_stage=%v, want tls_handshake", payload["failure_stage"])
				}
				for _, k := range []string{"dns_ms", "connect_ms", "total_ms"} {
					if _, ok := payload[k]; !ok {
						t.Fatalf("missing partial waterfall key %q on REALITY tls_handshake failure: %v", k, payload)
					}
				}
				if _, ok := payload["ttfb_ms"]; ok {
					t.Fatalf("unreached ttfb_ms must be omitted: %v", payload)
				}
			})
		}
	})

	t.Run("cold_hysteria2_udp_blackhole_504_reports_tcp_connect_and_partial_waterfall", func(t *testing.T) {
		udpBlackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udpBlackhole.Close()
		port := udpBlackhole.LocalAddr().(*net.UDPAddr).Port

		hy2, err := outbound.NewHysteria2(outbound.Hysteria2Option{
			Name:           "hy2-blackhole",
			Server:         "127.0.0.1",
			Port:           port,
			Password:       "test-password",
			SkipCertVerify: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer hy2.Close()

		r := httptest.NewRequest("GET", "/delay?timeout=180&url=https%3A%2F%2Ffixture.invalid%2Fgenerate_204", nil)
		r = r.WithContext(context.WithValue(r.Context(), CtxKeyProxy, adapter.NewProxy(hy2)))
		w := httptest.NewRecorder()
		getProxyDelay(w, r)

		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("status=%d want=504 body=%s", w.Code, w.Body.String())
		}
		if got := w.Header().Get("X-Yue-Probe-Failure-Stage"); got != "tcp_connect" {
			t.Fatalf("cold HY2 blackhole stage=%q, want tcp_connect (not unknown!)", got)
		}
		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload["message"] != "Timeout" || payload["failure_stage"] != "tcp_connect" {
			t.Fatalf("unexpected 504 HY2 payload: %v", payload)
		}
		for _, k := range []string{"dns_ms", "total_ms"} {
			if _, ok := payload[k]; !ok {
				t.Fatalf("missing partial waterfall key %q on cold HY2 504: %v", k, payload)
			}
		}
		for _, unreached := range []string{"tls_ms", "ttfb_ms"} {
			if _, ok := payload[unreached]; ok {
				t.Fatalf("unreached key %q must be omitted on cold HY2 504: %v", unreached, payload)
			}
		}
	})
}
