package net

import (
	"bufio"
	"io"
	"net"

	"github.com/metacubex/mihomo/common/buf"
)

var _ ExtendedConn = (*BufferedConn)(nil)

type BufferedConn struct {
	r *bufio.Reader
	ExtendedConn
	peeked bool
}

func NewBufferedConn(c net.Conn) *BufferedConn {
	if bc, ok := c.(*BufferedConn); ok {
		return bc
	}
	return &BufferedConn{bufio.NewReader(c), NewExtendedConn(c), false}
}

func WarpConnWithBioReader(c net.Conn, br *bufio.Reader) net.Conn {
	if br != nil && br.Buffered() > 0 {
		if bc, ok := c.(*BufferedConn); ok && bc.r == br {
			return bc
		}
		return &BufferedConn{br, NewExtendedConn(c), true}
	}
	return c
}

func (c *BufferedConn) ensureReader() *bufio.Reader {
	if c.r == nil {
		c.r = bufio.NewReader(c.ExtendedConn)
	}
	return c.r
}

// Reader returns the internal bufio.Reader, re-creating it lazily if already released.
func (c *BufferedConn) Reader() *bufio.Reader {
	return c.ensureReader()
}

func (c *BufferedConn) ResetPeeked() {
	c.peeked = false
}

func (c *BufferedConn) Peeked() bool {
	return c.peeked
}

// Peek returns the next n bytes without advancing the reader.
func (c *BufferedConn) Peek(n int) ([]byte, error) {
	c.peeked = true
	return c.ensureReader().Peek(n)
}

func (c *BufferedConn) Discard(n int) (discarded int, err error) {
	if c.r == nil {
		if n <= 0 {
			return 0, nil
		}
		written, copyErr := io.CopyN(io.Discard, c.ExtendedConn, int64(n))
		return int(written), copyErr
	}
	discarded, err = c.r.Discard(n)
	if c.r != nil && c.r.Buffered() == 0 {
		c.r = nil
	}
	return discarded, err
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() == 0 {
			c.r = nil
			return c.ExtendedConn.Read(p)
		}
		n, err := c.r.Read(p)
		if c.r != nil && c.r.Buffered() == 0 {
			c.r = nil
		}
		return n, err
	}
	return c.ExtendedConn.Read(p)
}

func (c *BufferedConn) ReadByte() (byte, error) {
	return c.ensureReader().ReadByte()
}

func (c *BufferedConn) UnreadByte() error {
	return c.ensureReader().UnreadByte()
}

func (c *BufferedConn) Buffered() int {
	if c.r == nil {
		return 0
	}
	return c.r.Buffered()
}

func (c *BufferedConn) ReadBuffer(buffer *buf.Buffer) (err error) {
	if c.r != nil {
		if c.r.Buffered() == 0 {
			c.r = nil
		} else {
			_, err = buffer.ReadOnceFrom(c.r)
			if c.r != nil && c.r.Buffered() == 0 {
				c.r = nil
			}
			return err
		}
	}
	return c.ExtendedConn.ReadBuffer(buffer)
}

func (c *BufferedConn) ReadCached() *buf.Buffer { // call in sing/common/bufio.Copy
	if c.r != nil {
		if length := c.r.Buffered(); length > 0 {
			// Copy remaining sniffed bytes into a right-sized pooled Buffer so
			// c.r and its 4 KiB internal backing slice are released immediately.
			buffer := buf.NewSize(length)
			_, _ = buffer.ReadFullFrom(c.r, length)
			c.r = nil
			return buffer
		}
		c.r = nil
	}
	return nil
}

func (c *BufferedConn) Upstream() any {
	return c.ExtendedConn
}

func (c *BufferedConn) ReaderReplaceable() bool {
	return c.r == nil || c.r.Buffered() == 0
}

func (c *BufferedConn) WriterReplaceable() bool {
	return true
}
