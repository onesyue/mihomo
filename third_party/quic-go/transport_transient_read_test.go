//go:build !windows && !plan9

package quic

import (
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

type scriptedReadConn struct {
	rawConn
	mu      sync.Mutex
	results []error
	calls   int
}

func (c *scriptedReadConn) ReadPacket() (receivedPacket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if len(c.results) == 0 {
		return receivedPacket{}, net.ErrClosed
	}
	err := c.results[0]
	c.results = c.results[1:]
	return receivedPacket{}, err
}

func transientReadErr(errno syscall.Errno) error {
	return &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvmsg", errno)}
}

func TestTransientReadErrorsBackOffExponentiallyAndReset(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOMEM, syscall.ENOBUFS, syscall.EAGAIN, syscall.EINTR} {
		t.Run(errno.Error(), func(t *testing.T) {
			var results []error
			for range 9 {
				results = append(results, transientReadErr(errno))
			}
			results = append(results, nil)
			results = append(results, transientReadErr(errno), transientReadErr(errno))

			conn := &scriptedReadConn{results: results}
			var slept []time.Duration
			tr := &Transport{sleep: func(d time.Duration) { slept = append(slept, d) }, logger: utils.DefaultLogger}
			tr.listen(conn)

			ms := time.Millisecond
			require.Equal(t, []time.Duration{
				1 * ms, 2 * ms, 4 * ms, 8 * ms, 16 * ms, 32 * ms, 64 * ms, 64 * ms, 64 * ms,
				1 * ms, 2 * ms,
			}, slept)
			require.Equal(t, len(results)+1, conn.calls)
			require.Error(t, tr.closeErr)
			require.True(t, errors.Is(tr.closeErr, net.ErrClosed))
		})
	}
}

func TestPersistentTransientReadErrorDoesNotSpin(t *testing.T) {
	conn := &deadlineTransientConn{until: time.Now().Add(200 * time.Millisecond)}
	tr := &Transport{logger: utils.DefaultLogger}
	start := time.Now()
	tr.listen(conn)
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 200*time.Millisecond)
	require.LessOrEqual(t, conn.calls, 20, "transient read error retried %d times in %v", conn.calls, elapsed)
}

type deadlineTransientConn struct {
	rawConn
	until time.Time
	calls int
}

func (c *deadlineTransientConn) ReadPacket() (receivedPacket, error) {
	c.calls++
	if time.Now().Before(c.until) {
		return receivedPacket{}, transientReadErr(syscall.ENOMEM)
	}
	return receivedPacket{}, net.ErrClosed
}
