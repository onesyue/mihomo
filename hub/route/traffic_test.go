package route

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"github.com/stretchr/testify/require"
)

func TestTrafficEndpointEmitsBackwardCompatibleProxyTotals(t *testing.T) {
	statistic.DefaultManager.ResetStatistic()
	t.Cleanup(func() {
		statistic.DefaultManager.ResetStatistic()
	})

	// Simulate 10 KiB DIRECT download + 4 KiB DIRECT upload and 3 KiB proxied download + 1 KiB proxied upload.
	statistic.DefaultManager.PushUploaded(4096 + 1024)
	statistic.DefaultManager.PushDownloaded(10240 + 3072)
	statistic.DefaultManager.PushProxyUploaded(1024)
	statistic.DefaultManager.PushProxyDownloaded(3072)

	snap := buildTrafficSnapshot(statistic.DefaultManager)
	rawBytes, err := json.Marshal(snap)
	require.NoError(t, err)

	var rawMap map[string]int64
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	for _, key := range []string{"up", "down", "upTotal", "downTotal", "proxyUpTotal", "proxyDownTotal"} {
		_, exists := rawMap[key]
		require.True(t, exists, "missing expected /traffic JSON key %q", key)
	}
	require.Equal(t, int64(5120), rawMap["upTotal"])
	require.Equal(t, int64(13312), rawMap["downTotal"])
	require.Equal(t, int64(1024), rawMap["proxyUpTotal"])
	require.Equal(t, int64(3072), rawMap["proxyDownTotal"])

	// End-to-end HTTP stream verification through the authenticated router.
	mux := router(false, "traffic-secret", "", Cors{})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, mhttp.MethodGet, srv.URL+"/traffic", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer traffic-secret")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	line, err := bufio.NewReader(resp.Body).ReadBytes('\n')
	require.NoError(t, err)

	var streamed map[string]int64
	require.NoError(t, json.Unmarshal(line, &streamed))
	require.Equal(t, int64(5120), streamed["upTotal"])
	require.Equal(t, int64(13312), streamed["downTotal"])
	require.Equal(t, int64(1024), streamed["proxyUpTotal"])
	require.Equal(t, int64(3072), streamed["proxyDownTotal"])

	// Also verify /yuelink/diagnostics exposes matching proxyUploadTotal / proxyDownloadTotal.
	diagReq := httptest.NewRequest(mhttp.MethodGet, "/yuelink/diagnostics", nil)
	diagReq.Header.Set("Authorization", "Bearer traffic-secret")
	diagRec := httptest.NewRecorder()
	mux.ServeHTTP(diagRec, diagReq)
	require.Equal(t, mhttp.StatusOK, diagRec.Code)

	var diag map[string]uint64
	require.NoError(t, json.Unmarshal(diagRec.Body.Bytes(), &diag))
	require.Equal(t, uint64(5120), diag["uploadTotal"])
	require.Equal(t, uint64(13312), diag["downloadTotal"])
	require.Equal(t, uint64(1024), diag["proxyUploadTotal"])
	require.Equal(t, uint64(3072), diag["proxyDownloadTotal"])
}

func TestTrafficWebSocketFrameIncludesProxyTotals(t *testing.T) {
	statistic.DefaultManager.ResetStatistic()
	t.Cleanup(func() {
		statistic.DefaultManager.ResetStatistic()
	})

	statistic.DefaultManager.PushUploaded(8192)
	statistic.DefaultManager.PushDownloaded(32768)
	statistic.DefaultManager.PushProxyUploaded(2048)
	statistic.DefaultManager.PushProxyDownloaded(16384)

	mux := router(false, "ws-traffic-secret", "", Cors{})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rawConn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

	handshake := "GET /traffic?token=ws-traffic-secret HTTP/1.1\r\n" +
		"Host: " + srv.Listener.Addr().String() + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	_, err = rawConn.Write([]byte(handshake))
	require.NoError(t, err)

	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, statusLine, "101")
	for {
		hdr, hErr := br.ReadString('\n')
		require.NoError(t, hErr)
		if hdr == "\r\n" {
			break
		}
	}

	// Read first RFC 6455 text frame emitted by /traffic.
	opByte, err := br.ReadByte()
	require.NoError(t, err)
	require.Equal(t, byte(0x81), opByte)
	lenByte, err := br.ReadByte()
	require.NoError(t, err)
	payloadLen := int(lenByte & 0x7f)
	require.Less(t, payloadLen, 126)

	frame := make([]byte, payloadLen)
	for read := 0; read < payloadLen; {
		n, rErr := br.Read(frame[read:])
		require.NoError(t, rErr)
		read += n
	}

	var decoded Traffic
	require.NoError(t, json.Unmarshal(frame, &decoded))
	require.Equal(t, int64(8192), decoded.UpTotal)
	require.Equal(t, int64(32768), decoded.DownTotal)
	require.Equal(t, int64(2048), decoded.ProxyUpTotal)
	require.Equal(t, int64(16384), decoded.ProxyDownTotal)
}
