package route

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/stretchr/testify/require"
)

func TestYueLinkRuntimeSuspendRoute(t *testing.T) {
	provider.SetHealthChecksSuspended(false)
	t.Cleanup(func() { provider.SetHealthChecksSuspended(false) })

	mux := router(false, "suspend-secret", "", Cors{})

	// 1) Unauthorized rejected
	unauthReq := httptest.NewRequest(http.MethodPost, "/yuelink/runtime/suspend", bytes.NewBufferString(`{"suspended":true}`))
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, unauthReq)
	require.Equal(t, http.StatusUnauthorized, unauthRec.Code)
	require.False(t, provider.HealthChecksSuspended())

	// 2) Missing field or malformed JSON rejected with 400
	for _, badBody := range []string{`{}`, `{"suspend":true}`, `not-json`} {
		req := httptest.NewRequest(http.MethodPost, "/yuelink/runtime/suspend", bytes.NewBufferString(badBody))
		req.Header.Set("Authorization", "Bearer suspend-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code, "body %s should return 400", badBody)
	}
	require.False(t, provider.HealthChecksSuspended())

	// 3) Suspend = true
	reqTrue := httptest.NewRequest(http.MethodPost, "/yuelink/runtime/suspend", bytes.NewBufferString(`{"suspended":true}`))
	reqTrue.Header.Set("Authorization", "Bearer suspend-secret")
	recTrue := httptest.NewRecorder()
	mux.ServeHTTP(recTrue, reqTrue)
	require.Equal(t, http.StatusOK, recTrue.Code)
	var respTrue yueLinkRuntimeSuspendResponse
	require.NoError(t, json.Unmarshal(recTrue.Body.Bytes(), &respTrue))
	require.True(t, respTrue.Suspended)
	require.True(t, provider.HealthChecksSuspended())

	// 4) Suspend = false
	reqFalse := httptest.NewRequest(http.MethodPost, "/yuelink/runtime/suspend", bytes.NewBufferString(`{"suspended":false}`))
	reqFalse.Header.Set("Authorization", "Bearer suspend-secret")
	recFalse := httptest.NewRecorder()
	mux.ServeHTTP(recFalse, reqFalse)
	require.Equal(t, http.StatusOK, recFalse.Code)
	var respFalse yueLinkRuntimeSuspendResponse
	require.NoError(t, json.Unmarshal(recFalse.Body.Bytes(), &respFalse))
	require.False(t, respFalse.Suspended)
	require.False(t, provider.HealthChecksSuspended())
}
