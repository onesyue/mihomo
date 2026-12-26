package quic

import (
	"context"
	"sync"
	"testing"

	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/qerr"
	"github.com/metacubex/quic-go/internal/wire"
	"github.com/metacubex/quic-go/monotime"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestIncomingStreamsMapStreamLimitErrorNoDataRace(t *testing.T) {
	m := newIncomingStreamsMap(
		protocol.StreamTypeUni,
		func(id protocol.StreamID) *mockStream { return &mockStream{id: id} },
		10,
		false,
		func(f wire.Frame) {},
		protocol.PerspectiveServer,
	)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 100 {
			id := protocol.FirstIncomingUniStreamServer + 4*protocol.StreamID(i)
			_, err := m.GetOrOpenStream(id)
			require.NoError(t, err)
			_, err = m.AcceptStream(context.Background())
			require.NoError(t, err)
			require.NoError(t, m.DeleteStream(id))
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			_, err := m.GetOrOpenStream(protocol.FirstIncomingUniStreamServer + 4*10000)
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.StreamLimitError, transportErr.ErrorCode)
		}
	}()
	wg.Wait()
}

func TestSendStreamStopSendingDuringBufferedWriteCompletesStream(t *testing.T) {
	const streamID protocol.StreamID = 4
	mockCtrl := gomock.NewController(t)
	mockFC := newTestStreamFlowControllerWithSendWindow(streamID, 1024)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newSendStream(context.Background(), streamID, mockSender, mockFC, false)

	// Simulate STOP_SENDING arriving in the unlocked window right after write()
	// copies a small payload into nextFrame (bytesWritten == len(p)).
	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	mockSender.EXPECT().onHasStreamData(streamID, str).Do(func(protocol.StreamID, *SendStream) {
		str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 77})
	})

	_, err := str.Write([]byte("hello"))
	require.Error(t, err)
	var streamErr *StreamError
	require.ErrorAs(t, err, &streamErr)
	require.Equal(t, StreamErrorCode(77), streamErr.ErrorCode)

	cf, ok, _ := str.getControlFrame(monotime.Now())
	require.True(t, ok)
	mockSender.EXPECT().onStreamCompleted(streamID)
	cf.Handler.OnAcked(cf.Frame)
}
