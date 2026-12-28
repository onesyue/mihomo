package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

var errRecoveryInterrupted = errors.New("optional recovery interrupted")

func recoveryInterrupted(err error) error { return fmt.Errorf("%w: %w", errRecoveryInterrupted, err) }

func (s *automaticSelection) hasActiveRetryLease() bool {
	if !s.retryEnabled {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active(time.Now()) && s.lease != nil && s.lease.Retry
}

func (s *automaticSelection) shouldAbortCanceledRetryDial(ctx context.Context, metadata *C.Metadata, primary C.Proxy) bool {
	if ctx == nil || ctx.Err() == nil || metadata == nil || metadata.NetWork != C.TCP {
		return false
	}
	if !s.hasActiveRetryLease() {
		return false
	}
	return supportsSafeDialRetry(primary)
}

func (s *automaticSelection) pickAdvisedSecondary(
	proxies []C.Proxy,
	testURL string,
	breaker *passiveCircuitBreaker,
	now time.Time,
	ignoreQuarantine bool,
	primary C.Proxy,
	requireUDP bool,
) C.Proxy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.advisedCandidateLocked(proxies, testURL, breaker, now, ignoreQuarantine, primary, requireUDP, !requireUDP)
}
