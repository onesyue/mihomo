package route

import (
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"syscall"

	"github.com/metacubex/mihomo/common/probestage"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

// classifyProbeFailure keeps the closed stage from an in-flight URL test and
// reports dns when the entry name never resolved.
//
// probestage.Begin marks tcp_connect before dial on the VLESS WebSocket path,
// so a DNS failure of that entry would otherwise look like a TCP failure.
// A stage past tcp_connect means the dial already passed name resolution.
// The returned value is only the closed enum; the error text, which can
// contain the dial address, is never copied.
func classifyProbeFailure(stage string, err error) string {
	if stage == "" {
		stage = "unknown"
	}
	if (stage == "unknown" || stage == "tcp_connect") && entryDNSFailure(err) {
		return "dns"
	}
	return stage
}

// classifyProbeTraceFailure classifies probe failures across both WS-traced
// transports and non-WS transports (such as VLESS+REALITY and Hysteria2) by
// falling back to probestage.Waterfall().LastPhase and closed error heuristics.
func classifyProbeTraceFailure(stages *probestage.Trace, err error, statusFailed bool) string {
	stage := "unknown"
	if stages != nil {
		stage = stages.FailureStage()
	}
	stage = classifyProbeFailure(stage, err)
	if stage != "unknown" {
		return stage
	}
	if stages != nil && stages.HasWaterfall() {
		wf := stages.Waterfall()
		switch wf.LastPhase {
		case probestage.WaterfallTTFB:
			return "target_response"
		case probestage.WaterfallTLS:
			return "tls_handshake"
		case probestage.WaterfallConnect:
			if isProbeTLSFailure(err) {
				return "tls_handshake"
			}
			return "tcp_connect"
		case probestage.WaterfallDNS:
			return "dns"
		}
	}
	if isProbeTLSFailure(err) {
		return "tls_handshake"
	}
	if statusFailed && err == nil {
		return "target_response"
	}
	if isProbeConnectFailure(err) {
		return "tcp_connect"
	}
	return "unknown"
}

func entryDNSFailure(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	if errors.Is(err, resolver.ErrIPNotFound) || errors.Is(err, dns.ErrAllRequestsFailed) {
		return true
	}
	// Some dial paths flatten the chain with %v; the resolver outage text is
	// fixed and carries no name, so matching it cannot copy the entry host.
	return strings.Contains(err.Error(), dns.ErrAllRequestsFailed.Error())
}

func isProbeTLSFailure(err error) bool {
	if err == nil {
		return false
	}
	var (
		certVerifyErr      *tls.CertificateVerificationError
		stdCertVerifyErr   *stdtls.CertificateVerificationError
		recordHeaderErr    tls.RecordHeaderError
		stdRecordHeaderErr stdtls.RecordHeaderError
		alertErr           tls.AlertError
		stdAlertErr        stdtls.AlertError
		x509Invalid        x509.CertificateInvalidError
		x509Unknown        x509.UnknownAuthorityError
		x509Host           x509.HostnameError
		x509Sys            x509.SystemRootsError
		quicTransportErr   *quic.TransportError
	)
	if errors.As(err, &certVerifyErr) ||
		errors.As(err, &stdCertVerifyErr) ||
		errors.As(err, &recordHeaderErr) ||
		errors.As(err, &stdRecordHeaderErr) ||
		errors.As(err, &alertErr) ||
		errors.As(err, &stdAlertErr) ||
		errors.As(err, &x509Invalid) ||
		errors.As(err, &x509Unknown) ||
		errors.As(err, &x509Host) ||
		errors.As(err, &x509Sys) {
		return true
	}
	if errors.As(err, &quicTransportErr) && quicTransportErr.ErrorCode.IsCryptoError() {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "tls:") ||
		strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "CRYPTO_ERROR") ||
		strings.Contains(msg, "REALITY")
}

func isProbeConnectFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}
