package route

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/probestage"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"

	"github.com/metacubex/quic-go"
)

func TestClassifyProbeFailureDNSDoesNotCopyTheName(t *testing.T) {
	const secret = "k-secret.example.invalid"
	wrapped := fmt.Errorf("%s connect error: %w", secret, resolver.ErrIPNotFound)
	dnsErr := fmt.Errorf("dial %s: %w", secret, &net.DNSError{Err: "no such host", Name: secret, IsNotFound: true})

	cases := []struct {
		stage string
		err   error
		want  string
	}{
		{stage: "", err: nil, want: "unknown"},
		{stage: "unknown", err: errors.New("timeout"), want: "unknown"},
		{stage: "unknown", err: wrapped, want: "dns"},
		{stage: "tcp_connect", err: dnsErr, want: "dns"},
		{stage: "tcp_connect", err: errors.New("connection refused"), want: "tcp_connect"},
		{stage: "tcp_connect", err: fmt.Errorf("%s: %w", secret, resolver.ErrIPv6Disabled), want: "tcp_connect"},
		{stage: "unknown", err: fmt.Errorf("%s: %w", secret, resolver.ErrIPVersion), want: "unknown"},
		{stage: "tcp_connect", err: fmt.Errorf("%s: %w", secret, context.DeadlineExceeded), want: "tcp_connect"},
		{stage: "tls_handshake", err: dnsErr, want: "tls_handshake"},
		{stage: "vless_first_packet", err: wrapped, want: "vless_first_packet"},
		// Resolver outage (every nameserver failed): ticket 8004 class.
		{stage: "unknown", err: fmt.Errorf("%s: %w, first error: %w", secret, dns.ErrAllRequestsFailed, errors.New("i/o timeout")), want: "dns"},
		{stage: "tcp_connect", err: fmt.Errorf("dial %s: %w", secret, dns.ErrAllRequestsFailed), want: "dns"},
		{stage: "unknown", err: fmt.Errorf("%s connect error: %v", secret, dns.ErrAllRequestsFailed), want: "dns"},
		{stage: "tls_handshake", err: dns.ErrAllRequestsFailed, want: "tls_handshake"},
	}
	for _, tc := range cases {
		got := classifyProbeFailure(tc.stage, tc.err)
		if got != tc.want {
			t.Fatalf("stage %q err %v: got %q want %q", tc.stage, tc.err, got, tc.want)
		}
		if strings.Contains(got, secret) || strings.Contains(got, "no such host") {
			t.Fatalf("stage copied the error: %q", got)
		}
	}
}

func TestClassifyProbeTraceFailureWaterfallAndProtocolHeuristics(t *testing.T) {
	const secret = "secret-entry.example.invalid"

	makeTrace := func(fn func(context.Context)) *probestage.Trace {
		ctx, tr := probestage.New(context.Background())
		if fn != nil {
			fn(ctx)
		}
		return tr
	}

	cases := []struct {
		name         string
		trace        *probestage.Trace
		err          error
		statusFailed bool
		want         string
	}{
		{
			name:  "waterfall_dns_phase",
			trace: makeTrace(func(ctx context.Context) { probestage.BeginDNS(ctx) }),
			err:   context.DeadlineExceeded,
			want:  "dns",
		},
		{
			name: "waterfall_connect_phase_timeout",
			trace: makeTrace(func(ctx context.Context) {
				probestage.EndDNS(ctx, 4*time.Millisecond)
				probestage.BeginConnect(ctx)
			}),
			err:  context.DeadlineExceeded,
			want: "tcp_connect",
		},
		{
			name: "waterfall_connect_phase_quic_crypto_error_maps_to_tls_handshake",
			trace: makeTrace(func(ctx context.Context) {
				probestage.EndDNS(ctx, 2*time.Millisecond)
				probestage.BeginConnect(ctx)
			}),
			err:  &quic.TransportError{ErrorCode: quic.TransportErrorCode(0x12a)},
			want: "tls_handshake",
		},
		{
			name: "waterfall_tls_phase_timeout",
			trace: makeTrace(func(ctx context.Context) {
				probestage.EndDNS(ctx, 2*time.Millisecond)
				probestage.EndConnect(ctx, 18*time.Millisecond)
				probestage.BeginTLS(ctx)
			}),
			err:  context.DeadlineExceeded,
			want: "tls_handshake",
		},
		{
			name: "waterfall_ttfb_phase_timeout",
			trace: makeTrace(func(ctx context.Context) {
				probestage.EndDNS(ctx, 2*time.Millisecond)
				probestage.EndConnect(ctx, 18*time.Millisecond)
				probestage.EndTLS(ctx, 22*time.Millisecond)
				probestage.BeginTTFB(ctx)
			}),
			err:  context.DeadlineExceeded,
			want: "target_response",
		},
		{
			name:         "unexpected_http_status_without_err",
			trace:        nil,
			err:          nil,
			statusFailed: true,
			want:         "target_response",
		},
		{
			name:  "x509_hostname_error_never_leaks_host",
			trace: nil,
			err:   x509.HostnameError{Certificate: &x509.Certificate{}, Host: secret},
			want:  "tls_handshake",
		},
		{
			name:  "syscall_econnrefused_maps_to_tcp_connect",
			trace: nil,
			err:   fmt.Errorf("dial %s: %w", secret, syscall.ECONNREFUSED),
			want:  "tcp_connect",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyProbeTraceFailure(tc.trace, tc.err, tc.statusFailed)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if strings.Contains(got, secret) {
				t.Fatalf("leaked host in failure_stage: %q", got)
			}
		})
	}
}
