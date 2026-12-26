//go:build !windows && !plan9

package quic

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

type failingSendConn struct {
	sendConn
	err   error
	calls int
}

func (c *failingSendConn) Write(_ []byte, _ uint16, _ protocol.ECN) error {
	c.calls++
	return c.err
}

func wrapErrno(errno syscall.Errno) error {
	return &net.OpError{
		Op:  "write",
		Net: "udp",
		Err: os.NewSyscallError("sendmsg", errno),
	}
}

func TestSendQueueSurvivesTransientWriteErrors(t *testing.T) {
	for _, errno := range []syscall.Errno{
		syscall.ENOBUFS, syscall.EAGAIN, syscall.EINTR, syscall.ENOMEM,
	} {
		t.Run(errno.Error(), func(t *testing.T) {
			conn := &failingSendConn{err: wrapErrno(errno)}
			queue := newSendQueue(conn)
			done := make(chan error, 1)
			go func() { done <- queue.Run() }()

			for range 3 {
				require.False(t, queue.WouldBlock())
				buffer := getPacketBuffer()
				buffer.Data = append(buffer.Data, "packet"...)
				queue.Send(buffer, 0, protocol.ECNUnsupported)
			}
			select {
			case err := <-done:
				t.Fatalf("run loop exited on transient %v: %v", errno, err)
			case <-time.After(150 * time.Millisecond):
			}

			queue.Close()
			require.NoError(t, <-done)
			require.Equal(t, 3, conn.calls)
		})
	}
}

func TestSendQueueStillFailsOnPermanentWriteErrors(t *testing.T) {
	conn := &failingSendConn{err: wrapErrno(syscall.EACCES)}
	queue := newSendQueue(conn)
	done := make(chan error, 1)
	go func() { done <- queue.Run() }()

	buffer := getPacketBuffer()
	buffer.Data = append(buffer.Data, "packet"...)
	queue.Send(buffer, 0, protocol.ECNUnsupported)
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("run loop did not exit on a permanent error")
	}
}

func TestTransientWriteErrorClassification(t *testing.T) {
	for _, errno := range []syscall.Errno{
		syscall.ENOBUFS, syscall.EAGAIN, syscall.EINTR, syscall.ENOMEM,
	} {
		require.True(t, isTransientWriteError(wrapErrno(errno)), "wrapped %v", errno)
		require.True(t, isTransientWriteError(os.NewSyscallError("sendmsg", errno)), "bare %v", errno)
		require.True(t, isTransientWriteError(errno), "raw %v", errno)
	}
	require.False(t, isTransientWriteError(nil))
	require.False(t, isTransientWriteError(wrapErrno(syscall.EACCES)))
	require.False(t, isTransientWriteError(errors.New("boom")))
	require.False(t, isTransientWriteError(wrapErrno(syscall.EIO)))
	require.False(t, isTransientWriteError(wrapErrno(syscall.EINVAL)))
}

func TestTransientWriteDropsCounter(t *testing.T) {
	before := TransientWriteDrops()
	conn := &failingSendConn{err: wrapErrno(syscall.ENOBUFS)}
	queue := newSendQueue(conn)
	done := make(chan error, 1)
	go func() { done <- queue.Run() }()

	buffer := getPacketBuffer()
	buffer.Data = append(buffer.Data, 'x')
	queue.Send(buffer, 0, protocol.ECNUnsupported)
	require.Eventually(t, func() bool { return TransientWriteDrops() > before }, time.Second, 10*time.Millisecond)

	queue.Close()
	require.NoError(t, <-done)
}
