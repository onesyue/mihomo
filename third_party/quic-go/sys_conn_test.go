package quic

import (
	"bytes"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestBasicConn(t *testing.T) {
	mockCtrl := gomock.NewController(t)

	c := NewMockPacketConn(mockCtrl)
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1234}
	c.EXPECT().ReadFrom(gomock.Any()).DoAndReturn(func(b []byte) (int, net.Addr, error) {
		data := []byte("foobar")
		require.Equal(t, basicConnReadBufferSize, len(b))
		require.GreaterOrEqual(t, len(b), protocol.MaxPacketBufferSize+16)
		return copy(b, data), addr, nil
	})

	conn, err := wrapConn(c)
	require.NoError(t, err)
	require.False(t, conn.capabilities().DF, "wrapped PacketConn without SyscallConn must not report DF support")
	p, err := conn.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte("foobar"), p.data)
	require.WithinDuration(t, time.Now(), p.rcvTime.ToTime(), scaleDuration(100*time.Millisecond))
	require.Equal(t, addr, p.remoteAddr)
	p.buffer.Release()
}

type nonUDPSyscallPacketConn struct {
	net.PacketConn
	raw syscall.RawConn
}

func (c *nonUDPSyscallPacketConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }
func (c *nonUDPSyscallPacketConn) LocalAddr() net.Addr                   { return &net.UnixAddr{Name: "quic-test", Net: "unixgram"} }

func TestWrapConnNonUDPSocketDisablesDF(t *testing.T) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer udpConn.Close()

	raw, err := udpConn.SyscallConn()
	require.NoError(t, err)

	wrapped, err := wrapConn(&nonUDPSyscallPacketConn{PacketConn: udpConn, raw: raw})
	require.NoError(t, err)
	require.False(t, wrapped.capabilities().DF)
}

type fakeSalamanderPacketConn struct {
	net.PacketConn
	salt [8]byte
}

func (s *fakeSalamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := s.PacketConn.ReadFrom(p)
	if err != nil || n <= len(s.salt) {
		return 0, addr, err
	}
	for i := len(s.salt); i < n; i++ {
		p[i-len(s.salt)] = p[i] ^ s.salt[i%len(s.salt)]
	}
	return n - len(s.salt), addr, nil
}

func TestBasicConnSalamanderFullMTUNotTruncated(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer clientUDP.Close()

	salt := [8]byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}
	obfsConn := &fakeSalamanderPacketConn{PacketConn: clientUDP, salt: salt}

	conn, err := wrapConn(obfsConn)
	require.NoError(t, err)
	require.False(t, conn.capabilities().DF)

	// Send a full 1452B QUIC payload + 8B Salamander salt = 1460B UDP datagram.
	wantPayload := bytes.Repeat([]byte{0x5a}, protocol.MaxPacketBufferSize)
	wire := make([]byte, len(salt)+len(wantPayload))
	copy(wire, salt[:])
	for i, b := range wantPayload {
		wire[len(salt)+i] = b ^ salt[(len(salt)+i)%len(salt)]
	}
	_, err = serverUDP.WriteToUDP(wire, clientUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)

	pkt, err := conn.ReadPacket()
	require.NoError(t, err)
	require.Len(t, pkt.data, protocol.MaxPacketBufferSize)
	require.Equal(t, wantPayload, pkt.data)
	pkt.buffer.Release()
}
