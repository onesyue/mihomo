package route

import (
	"bytes"
	"encoding/json"
	"net"
	"time"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type Traffic struct {
	Up             int64 `json:"up"`
	Down           int64 `json:"down"`
	UpTotal        int64 `json:"upTotal"`
	DownTotal      int64 `json:"downTotal"`
	ProxyUpTotal   int64 `json:"proxyUpTotal"`
	ProxyDownTotal int64 `json:"proxyDownTotal"`
}

func buildTrafficSnapshot(m *statistic.Manager) Traffic {
	up, down := m.Now()
	upTotal, downTotal := m.Total()
	proxyUpTotal, proxyDownTotal := m.ProxyTotal()
	return Traffic{
		Up:             up,
		Down:           down,
		UpTotal:        upTotal,
		DownTotal:      downTotal,
		ProxyUpTotal:   proxyUpTotal,
		ProxyDownTotal: proxyDownTotal,
	}
}

func traffic(w http.ResponseWriter, r *http.Request) {
	var wsConn net.Conn
	if r.Header.Get("Upgrade") == "websocket" {
		var err error
		wsConn, _, err = wsUpgrade(r, w)
		if err != nil {
			return
		}
	}

	if wsConn == nil {
		w.Header().Set("Content-Type", "application/json")
		render.Status(r, http.StatusOK)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	t := statistic.DefaultManager
	buf := &bytes.Buffer{}
	var err error
	for range tick.C {
		buf.Reset()
		if err := json.NewEncoder(buf).Encode(buildTrafficSnapshot(t)); err != nil {
			break
		}

		if wsConn == nil {
			_, err = w.Write(buf.Bytes())
			w.(http.Flusher).Flush()
		} else {
			err = wsWriteServerText(wsConn, buf.Bytes())
		}

		if err != nil {
			break
		}
	}
}
