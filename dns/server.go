package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

var (
	serverMu sync.Mutex
	serverWG sync.WaitGroup
	address  string
	server   = &Server{}

	dnsDefaultTTL uint32 = 600
)

type serviceHolder struct {
	service resolver.Service
}

type Server struct {
	service    atomic.Pointer[serviceHolder]
	tcpServer  *D.Server
	udpServer  *D.Server
	listener   net.Listener
	packetConn net.PacketConn
}

type serverHandler struct {
	*Server
	isUDP bool
}

// ServeDNS implement D.Handler ServeDNS
func (s serverHandler) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	holder := s.service.Load()
	var svc resolver.Service
	if holder != nil {
		svc = holder.service
	}
	if svc == nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		w.WriteMsg(m)
		return
	}
	msg, err := svc.ServeMsg(context.Background(), r)
	if err != nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		// does not matter if this write fails
		w.WriteMsg(m)
		return
	}
	if s.isUDP {
		// RFC 6891: fit the reply into the client's advertised buffer size,
		// setting the TC bit if records must be dropped; 512 when no OPT present
		msg.Truncate(resolver.RequestUDPSize(r))
	}
	msg.Compress = true
	w.WriteMsg(msg)
}

func (s *Server) UDPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: true}
}

func (s *Server) TCPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: false}
}

func (s *Server) SetService(service resolver.Service) {
	if service == nil {
		s.service.Store(nil)
		return
	}
	s.service.Store(&serviceHolder{service: service})
}

func stopServerLocked() {
	if server.tcpServer != nil {
		_ = server.tcpServer.Shutdown()
		server.tcpServer = nil
	}
	if server.listener != nil {
		_ = server.listener.Close()
		server.listener = nil
	}
	if server.udpServer != nil {
		_ = server.udpServer.Shutdown()
		server.udpServer = nil
	}
	if server.packetConn != nil {
		_ = server.packetConn.Close()
		server.packetConn = nil
	}
	server.SetService(nil)
	address = ""
	serverWG.Wait()
}

func ReCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service) {
	serverMu.Lock()
	defer serverMu.Unlock()

	if addr != "" && addr == address && service != nil {
		server.SetService(service)
		return
	}

	stopServerLocked()

	if addr == "" || lc == nil || service == nil {
		return
	}

	var err error
	defer func() {
		if err != nil {
			log.Errorln("Start DNS server error: %s", err.Error())
		}
	}()

	_, port, err := net.SplitHostPort(addr)
	if port == "0" || port == "" || err != nil {
		return
	}

	next := &Server{}
	next.SetService(service)

	if p, listenErr := lc.ListenPacket(context.Background(), "udp", addr); listenErr != nil {
		log.Errorln("Start DNS server(UDP) error: %s", listenErr.Error())
	} else {
		if reuseErr := sockopt.UDPReuseaddr(p); reuseErr != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", reuseErr)
		}
		log.Infoln("DNS server(UDP) listening at: %s", p.LocalAddr().String())
		started := make(chan struct{})
		var startOnce sync.Once
		markStarted := func() { startOnce.Do(func() { close(started) }) }
		udpSrv := &D.Server{
			Addr:              addr,
			PacketConn:        p,
			Handler:           next.UDPHandler(),
			NotifyStartedFunc: markStarted,
		}
		next.packetConn = p
		next.udpServer = udpSrv
		serverWG.Add(1)
		go func(srv *D.Server) {
			defer serverWG.Done()
			defer markStarted()
			_ = srv.ActivateAndServe()
		}(udpSrv)
		<-started
	}

	if l, listenErr := lc.Listen(context.Background(), "tcp", addr); listenErr != nil {
		log.Errorln("Start DNS server(TCP) error: %s", listenErr.Error())
	} else {
		log.Infoln("DNS server(TCP) listening at: %s", l.Addr().String())
		started := make(chan struct{})
		var startOnce sync.Once
		markStarted := func() { startOnce.Do(func() { close(started) }) }
		tcpSrv := &D.Server{
			Addr:              addr,
			Listener:          l,
			Handler:           next.TCPHandler(),
			NotifyStartedFunc: markStarted,
		}
		next.listener = l
		next.tcpServer = tcpSrv
		serverWG.Add(1)
		go func(srv *D.Server) {
			defer serverWG.Done()
			defer markStarted()
			_ = srv.ActivateAndServe()
		}(tcpSrv)
		<-started
	}

	if next.udpServer == nil && next.tcpServer == nil {
		return
	}
	server = next
	address = addr
}
