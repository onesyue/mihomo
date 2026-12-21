package callback

import (
	"sync/atomic"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

type firstWriteCallBackConn struct {
	C.Conn
	callback func(error)
	written  bool
}

func (c *firstWriteCallBackConn) Write(b []byte) (n int, err error) {
	defer func() {
		if !c.written {
			c.written = true
			c.callback(err)
		}
	}()
	return c.Conn.Write(b)
}

func (c *firstWriteCallBackConn) WriteBuffer(buffer *buf.Buffer) (err error) {
	defer func() {
		if !c.written {
			c.written = true
			c.callback(err)
		}
	}()
	return c.Conn.WriteBuffer(buffer)
}

func (c *firstWriteCallBackConn) Upstream() any {
	return c.Conn
}

func (c *firstWriteCallBackConn) WriterReplaceable() bool {
	return c.written
}

func (c *firstWriteCallBackConn) ReaderReplaceable() bool {
	return true
}

var _ N.ExtendedConn = (*firstWriteCallBackConn)(nil)

func NewFirstWriteCallBackConn(c C.Conn, callback func(error)) C.Conn {
	return &firstWriteCallBackConn{
		Conn:     c,
		callback: callback,
		written:  false,
	}
}

type firstReadCallBackConn struct {
	C.Conn
	callback func(error)
	done     atomic.Bool
	written  atomic.Bool
}

func (c *firstReadCallBackConn) fire(err error) {
	if c.done.CompareAndSwap(false, true) {
		c.callback(err)
	}
}

func (c *firstReadCallBackConn) Write(b []byte) (n int, err error) {
	n, err = c.Conn.Write(b)
	if err != nil {
		c.fire(err)
	} else {
		c.written.Store(true)
	}
	return n, err
}

func (c *firstReadCallBackConn) WriteBuffer(buffer *buf.Buffer) (err error) {
	err = c.Conn.WriteBuffer(buffer)
	if err != nil {
		c.fire(err)
	} else {
		c.written.Store(true)
	}
	return err
}

func (c *firstReadCallBackConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 {
		c.fire(nil)
	} else {
		c.fire(err)
	}
	return n, err
}

func (c *firstReadCallBackConn) ReadBuffer(buffer *buf.Buffer) (err error) {
	beforeLen := 0
	if buffer != nil {
		beforeLen = buffer.Len()
	}
	err = c.Conn.ReadBuffer(buffer)
	afterLen := 0
	if buffer != nil {
		afterLen = buffer.Len()
	}
	if afterLen > beforeLen {
		c.fire(nil)
	} else {
		c.fire(err)
	}
	return err
}

func (c *firstReadCallBackConn) Upstream() any {
	return c.Conn
}

func (c *firstReadCallBackConn) WriterReplaceable() bool {
	return c.done.Load() || c.written.Load()
}

func (c *firstReadCallBackConn) ReaderReplaceable() bool {
	return c.done.Load()
}

var _ N.ExtendedConn = (*firstReadCallBackConn)(nil)

func NewFirstReadCallBackConn(c C.Conn, callback func(error)) C.Conn {
	return &firstReadCallBackConn{
		Conn:     c,
		callback: callback,
	}
}

func NewHandshakeCallBackConn(c C.Conn, callback func(error)) C.Conn {
	if N.NeedFirstReadHandshake(c) {
		return NewFirstReadCallBackConn(c, callback)
	}
	return NewFirstWriteCallBackConn(c, callback)
}
