package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"
	"github.com/metacubex/tls"

	"github.com/stretchr/testify/require"
)

func generateRebindTestTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	const alpn = "hy2-rebind-test"
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
		NextProtos: []string{alpn},
	}
	clientTLS := &tls.Config{
		ServerName: "localhost",
		RootCAs:    pool,
		NextProtos: []string{alpn},
	}
	return serverTLS, clientTLS
}

func newLoopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	return c
}

func isUDPConnClosed(c *net.UDPConn) bool {
	_, err := c.WriteToUDP([]byte{0}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	return errors.Is(err, net.ErrClosed)
}

func makeDeterministicPayload(seed uint64, size int) []byte {
	buf := make([]byte, size)
	x := seed ^ 0x9e3779b97f4a7c15
	for i := 0; i+8 <= size; i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		binary.LittleEndian.PutUint64(buf[i:], x)
	}
	for i := (size / 8) * 8; i < size; i++ {
		buf[i] = byte(x >> uint((i%8)*8))
	}
	return buf
}

func TestClampRebindDrainDuration(t *testing.T) {
	require.Equal(t, 500*time.Millisecond, clampRebindDrainDuration(10*time.Millisecond))
	require.Equal(t, 500*time.Millisecond, clampRebindDrainDuration(166*time.Millisecond))
	require.Equal(t, 900*time.Millisecond, clampRebindDrainDuration(300*time.Millisecond))
	require.Equal(t, 3*time.Second, clampRebindDrainDuration(1200*time.Millisecond))
	require.Equal(t, 3*time.Second, clampRebindDrainDuration(5*time.Second))
}

func TestRebindLocalTransportValidation(t *testing.T) {
	var nilConn *Conn
	require.ErrorContains(t, nilConn.RebindLocalTransport(&Transport{}, true), "nil connection")

	serverTLS, clientTLS := generateRebindTestTLSConfigs(t)
	quicConf := &Config{
		InitialPacketSize:       1350,
		DisablePathMTUDiscovery: true,
		DisablePathManager:      true,
	}

	serverUDP := newLoopbackUDP(t)
	defer serverUDP.Close()
	serverTr := &Transport{Conn: serverUDP, ConnectionIDLength: 4}
	defer serverTr.Close()
	ln, err := serverTr.Listen(serverTLS, quicConf)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientUDP0 := newLoopbackUDP(t)
	defer clientUDP0.Close()
	clientTr0 := &Transport{Conn: clientUDP0, ConnectionIDLength: 4}
	defer clientTr0.Close()

	acceptCh := make(chan *Conn, 1)
	go func() {
		sc, acceptErr := ln.Accept(ctx)
		if acceptErr == nil {
			acceptCh <- sc
		}
	}()

	var rebinder LocalTransportRebinder
	clientConn, err := clientTr0.Dial(ctx, serverUDP.LocalAddr(), clientTLS, quicConf)
	require.NoError(t, err)
	rebinder = clientConn
	require.NotNil(t, rebinder)

	serverConn := <-acceptCh
	defer serverConn.CloseWithError(0, "done")

	// Server side rejects RebindLocalTransport.
	badServerUDP := newLoopbackUDP(t)
	defer badServerUDP.Close()
	require.ErrorContains(t, serverConn.RebindLocalTransport(&Transport{Conn: badServerUDP}, true), "server connection cannot rebind")

	// Nil transport and nil PacketConn rejected.
	require.ErrorContains(t, clientConn.RebindLocalTransport(nil, true), "nil transport")
	require.ErrorContains(t, clientConn.RebindLocalTransport(&Transport{}, true), "PacketConn not set")

	// Already-active transport rejected without killing the connection.
	require.ErrorContains(t, clientConn.RebindLocalTransport(clientTr0, true), "already active")

	// Closed transport rejected without killing the connection.
	closedUDP := newLoopbackUDP(t)
	closedTr := &Transport{Conn: closedUDP}
	require.NoError(t, closedTr.Close())
	_ = closedUDP.Close()
	require.Error(t, clientConn.RebindLocalTransport(closedTr, true))

	// Pre-initialized transport with mismatched ConnectionIDLength rejected.
	mismatchUDP := newLoopbackUDP(t)
	defer mismatchUDP.Close()
	mismatchTr := &Transport{Conn: mismatchUDP, ConnectionIDLength: 8}
	require.NoError(t, mismatchTr.init(false))
	defer mismatchTr.Close()
	require.ErrorContains(t, clientConn.RebindLocalTransport(mismatchTr, true), "connection ID length")

	// Valid rebind works after all rejected attempts, and rebinding back to the
	// currently-draining transport during drain is rejected cleanly.
	validUDP := newLoopbackUDP(t)
	defer validUDP.Close()
	validTr := &Transport{Conn: validUDP}
	defer validTr.Close()
	require.NoError(t, rebinder.RebindLocalTransport(validTr, true))
	require.Equal(t, validUDP.LocalAddr(), clientConn.LocalAddr())
	require.ErrorContains(t, clientConn.RebindLocalTransport(clientTr0, true), "currently draining")

	// Closing the connection makes subsequent RebindLocalTransport fail promptly.
	require.NoError(t, clientConn.CloseWithError(0, "closing"))
	afterCloseUDP := newLoopbackUDP(t)
	defer afterCloseUDP.Close()
	require.Error(t, clientConn.RebindLocalTransport(&Transport{Conn: afterCloseUDP}, true))
}

func TestRebindLocalTransportE2EMultiStreamAndDatagrams(t *testing.T) {
	for _, tc := range []struct {
		name               string
		singleUseZeroLenID bool
	}{
		{name: "TransportDial_4ByteConnID", singleUseZeroLenID: false},
		{name: "SingleUseDial_0ByteConnID", singleUseZeroLenID: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverTLS, clientTLS := generateRebindTestTLSConfigs(t)
			serverConf := &Config{
				InitialPacketSize:              1350,
				DisablePathMTUDiscovery:        true,
				DisablePathManager:             true,
				EnableDatagrams:                true,
				InitialStreamReceiveWindow:     4 << 20,
				MaxStreamReceiveWindow:         16 << 20,
				InitialConnectionReceiveWindow: 8 << 20,
				MaxConnectionReceiveWindow:     32 << 20,
				MaxIncomingStreams:             64,
			}
			clientConf := serverConf.Clone()
			clientConf.DisablePathManager = false

			serverUDP := newLoopbackUDP(t)
			defer serverUDP.Close()
			serverTr := &Transport{Conn: serverUDP, ConnectionIDLength: 8}
			defer serverTr.Close()
			ln, err := serverTr.Listen(serverTLS, serverConf)
			require.NoError(t, err)
			defer ln.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			acceptCh := make(chan *Conn, 1)
			acceptErrCh := make(chan error, 1)
			go func() {
				sc, acceptErr := ln.Accept(ctx)
				if acceptErr != nil {
					acceptErrCh <- acceptErr
					return
				}
				acceptCh <- sc
			}()

			initialUDP := newLoopbackUDP(t)
			var clientConn *Conn
			if tc.singleUseZeroLenID {
				clientConn, err = Dial(ctx, initialUDP, serverUDP.LocalAddr(), clientTLS, clientConf)
				require.NoError(t, err)
			} else {
				tr0 := &Transport{Conn: initialUDP, ConnectionIDLength: 4}
				clientConn, err = tr0.Dial(ctx, serverUDP.LocalAddr(), clientTLS, clientConf)
				require.NoError(t, err)
			}
			defer clientConn.CloseWithError(0, "test complete")

			var serverConn *Conn
			select {
			case serverConn = <-acceptCh:
			case acceptErr := <-acceptErrCh:
				require.NoError(t, acceptErr)
			case <-ctx.Done():
				t.Fatal("timed out waiting for server accept")
			}
			defer serverConn.CloseWithError(0, "test complete")

			const (
				numStreams      = 4
				payloadPerDir   = 640 * 1024 // 640 KiB up + 640 KiB down per stream = 5 MiB total
				numRebinds      = 5
				chunkSize       = 8 * 1024
				chunkWritePause = 600 * time.Microsecond
			)

			// Server datagram echo worker.
			dgramDone := make(chan struct{})
			go func() {
				defer close(dgramDone)
				for {
					dg, dgErr := serverConn.ReceiveDatagram(ctx)
					if dgErr != nil {
						return
					}
					_ = serverConn.SendDatagram(dg)
				}
			}()

			// Server bidirectional stream worker: verifies client->server hash and streams back server->client payload.
			type serverStreamResult struct {
				id  int
				err error
			}
			serverResults := make(chan serverStreamResult, numStreams)
			for i := 0; i < numStreams; i++ {
				go func() {
					str, acceptErr := serverConn.AcceptStream(ctx)
					if acceptErr != nil {
						serverResults <- serverStreamResult{id: -1, err: fmt.Errorf("AcceptStream: %w", acceptErr)}
						return
					}
					var hdr [8]byte
					if _, readErr := io.ReadFull(str, hdr[:]); readErr != nil {
						serverResults <- serverStreamResult{id: -1, err: fmt.Errorf("read header: %w", readErr)}
						return
					}
					streamIdx := int(binary.BigEndian.Uint64(hdr[:]))
					expectedUp := makeDeterministicPayload(uint64(100+streamIdx), payloadPerDir)
					downPayload := makeDeterministicPayload(uint64(200+streamIdx), payloadPerDir)

					var writeErr error
					var writeWG sync.WaitGroup
					writeWG.Add(1)
					go func() {
						defer writeWG.Done()
						for off := 0; off < len(downPayload); off += chunkSize {
							end := off + chunkSize
							if end > len(downPayload) {
								end = len(downPayload)
							}
							if _, wErr := str.Write(downPayload[off:end]); wErr != nil {
								writeErr = wErr
								return
							}
							time.Sleep(chunkWritePause)
						}
						writeErr = str.Close()
					}()

					gotUp, readErr := io.ReadAll(str)
					writeWG.Wait()
					if readErr != nil {
						serverResults <- serverStreamResult{id: streamIdx, err: fmt.Errorf("server ReadAll: %w", readErr)}
						return
					}
					if writeErr != nil {
						serverResults <- serverStreamResult{id: streamIdx, err: fmt.Errorf("server Write/Close: %w", writeErr)}
						return
					}
					if sha256.Sum256(gotUp) != sha256.Sum256(expectedUp) || !bytes.Equal(gotUp, expectedUp) {
						serverResults <- serverStreamResult{
							id:  streamIdx,
							err: fmt.Errorf("uplink payload mismatch on stream %d: got %d bytes, want %d bytes", streamIdx, len(gotUp), len(expectedUp)),
						}
						return
					}
					serverResults <- serverStreamResult{id: streamIdx, err: nil}
				}()
			}

			// Concurrent race-detector exerciser polling LocalAddr / RemoteAddr / ConnectionState / datagrams.
			stopPoll := make(chan struct{})
			var pollWG sync.WaitGroup
			var echoedDatagrams atomic.Int64
			pollWG.Add(3)
			go func() {
				defer pollWG.Done()
				for {
					select {
					case <-stopPoll:
						return
					default:
						_ = clientConn.LocalAddr()
						_ = clientConn.RemoteAddr()
						_ = clientConn.ConnectionState()
						_ = serverConn.RemoteAddr()
						time.Sleep(time.Millisecond)
					}
				}
			}()
			go func() {
				defer pollWG.Done()
				var seq uint64
				for {
					select {
					case <-stopPoll:
						return
					default:
						var msg [16]byte
						binary.LittleEndian.PutUint64(msg[:8], seq)
						binary.LittleEndian.PutUint64(msg[8:], ^seq)
						seq++
						_ = clientConn.SendDatagram(msg[:])
						time.Sleep(3 * time.Millisecond)
					}
				}
			}()
			go func() {
				defer pollWG.Done()
				pollCtx, pollCancel := context.WithCancel(ctx)
				go func() {
					select {
					case <-stopPoll:
						pollCancel()
					case <-ctx.Done():
						pollCancel()
					}
				}()
				for {
					dg, dgErr := clientConn.ReceiveDatagram(pollCtx)
					if dgErr != nil {
						return
					}
					if len(dg) == 16 {
						a := binary.LittleEndian.Uint64(dg[:8])
						b := binary.LittleEndian.Uint64(dg[8:])
						if a == ^b {
							echoedDatagrams.Add(1)
						}
					}
				}
			}()

			// Launch 4 concurrent bidirectional client streams.
			clientErrs := make(chan error, numStreams)
			streamsStarted := make(chan struct{}, numStreams)
			for i := 0; i < numStreams; i++ {
				streamIdx := i
				go func() {
					str, openErr := clientConn.OpenStreamSync(ctx)
					if openErr != nil {
						clientErrs <- fmt.Errorf("OpenStreamSync(%d): %w", streamIdx, openErr)
						return
					}
					var hdr [8]byte
					binary.BigEndian.PutUint64(hdr[:], uint64(streamIdx))
					if _, wErr := str.Write(hdr[:]); wErr != nil {
						clientErrs <- fmt.Errorf("write header(%d): %w", streamIdx, wErr)
						return
					}
					streamsStarted <- struct{}{}

					upPayload := makeDeterministicPayload(uint64(100+streamIdx), payloadPerDir)
					expectedDown := makeDeterministicPayload(uint64(200+streamIdx), payloadPerDir)

					var writeErr error
					var writeWG sync.WaitGroup
					writeWG.Add(1)
					go func() {
						defer writeWG.Done()
						for off := 0; off < len(upPayload); off += chunkSize {
							end := off + chunkSize
							if end > len(upPayload) {
								end = len(upPayload)
							}
							if _, wErr := str.Write(upPayload[off:end]); wErr != nil {
								writeErr = wErr
								return
							}
							time.Sleep(chunkWritePause)
						}
						writeErr = str.Close()
					}()

					gotDown, readErr := io.ReadAll(str)
					writeWG.Wait()
					if readErr != nil {
						clientErrs <- fmt.Errorf("client ReadAll(%d): %w", streamIdx, readErr)
						return
					}
					if writeErr != nil {
						clientErrs <- fmt.Errorf("client Write/Close(%d): %w", streamIdx, writeErr)
						return
					}
					if sha256.Sum256(gotDown) != sha256.Sum256(expectedDown) || !bytes.Equal(gotDown, expectedDown) {
						clientErrs <- fmt.Errorf("downlink payload mismatch on stream %d: got %d bytes, want %d bytes", streamIdx, len(gotDown), len(expectedDown))
						return
					}
					clientErrs <- nil
				}()
			}

			for i := 0; i < numStreams; i++ {
				<-streamsStarted
			}

			// Rebind 5 times across fresh ephemeral UDP sockets while streams + datagrams are actively transferring!
			retiredUDPs := make([]*net.UDPConn, 0, numRebinds)
			currentUDP := initialUDP
			var finalTr *Transport
			for hop := 0; hop < numRebinds; hop++ {
				time.Sleep(8 * time.Millisecond)
				nextUDP := newLoopbackUDP(t)
				nextPort := nextUDP.LocalAddr().(*net.UDPAddr).Port
				require.NotEqual(t, currentUDP.LocalAddr().(*net.UDPAddr).Port, nextPort)

				nextTr := &Transport{Conn: nextUDP}
				if tc.singleUseZeroLenID {
					nextTr.SetCreatedConn(true)
					nextTr.SetSingleUse(true)
				}
				require.NoError(t, clientConn.RebindLocalTransport(nextTr, true))
				require.Equal(t, nextPort, clientConn.LocalAddr().(*net.UDPAddr).Port)

				require.Eventually(t, func() bool {
					ra, ok := serverConn.RemoteAddr().(*net.UDPAddr)
					return ok && ra.Port == nextPort
				}, 2*time.Second, 2*time.Millisecond, "server remote port did not update on rebind %d", hop)

				retiredUDPs = append(retiredUDPs, currentUDP)
				currentUDP = nextUDP
				finalTr = nextTr
			}
			if !tc.singleUseZeroLenID && finalTr != nil {
				defer func() {
					_ = finalTr.Close()
					_ = currentUDP.Close()
				}()
			}

			// Wait for all 4 concurrent bidirectional streams to finish with 0 bytes corrupted/lost.
			for i := 0; i < numStreams; i++ {
				select {
				case cErr := <-clientErrs:
					require.NoError(t, cErr)
				case <-ctx.Done():
					t.Fatal("timed out waiting for client streams")
				}
			}
			for i := 0; i < numStreams; i++ {
				select {
				case sRes := <-serverResults:
					require.NoError(t, sRes.err)
				case <-ctx.Done():
					t.Fatal("timed out waiting for server streams")
				}
			}

			close(stopPoll)
			pollWG.Wait()
			require.Positive(t, echoedDatagrams.Load(), "expected datagrams to flow across rebinds")

			// Verify all 5 replaced UDP sockets are closed automatically after the drain window!
			require.Eventually(t, func() bool {
				for _, oldUDP := range retiredUDPs {
					if !isUDPConnClosed(oldUDP) {
						return false
					}
				}
				return true
			}, 4*time.Second, 20*time.Millisecond, "replaced UDP sockets were not closed after drain")

			// Active socket must still be alive and able to open a post-drain stream cleanly.
			require.False(t, isUDPConnClosed(currentUDP))
			postStr, err := clientConn.OpenUniStreamSync(ctx)
			require.NoError(t, err)
			_, err = postStr.Write([]byte("post-drain-ok"))
			require.NoError(t, err)
			require.NoError(t, postStr.Close())

			sUni, err := serverConn.AcceptUniStream(ctx)
			require.NoError(t, err)
			postGot, err := io.ReadAll(sUni)
			require.NoError(t, err)
			require.Equal(t, []byte("post-drain-ok"), postGot)

			_ = serverConn.CloseWithError(0, "done")
			<-dgramDone
		})
	}
}

// delayingUDPProxy sits between client sockets and server socket and can delay
// server->client packets destined for a specific old client UDP port so they
// arrive during RebindLocalTransport's drain window after the client has
// already switched outgoing traffic to a new UDP port.
type delayingUDPProxy struct {
	proxyConn  *net.UDPConn
	serverAddr *net.UDPAddr

	mu                sync.Mutex
	baseDelay         time.Duration
	delayedClientPort int
	delayDuration     time.Duration
	rebound           atomic.Bool
	oldPortAfterReb   atomic.Int64

	closed chan struct{}
	wg     sync.WaitGroup
}

func startDelayingUDPProxy(t *testing.T, serverAddr *net.UDPAddr, baseDelay time.Duration) *delayingUDPProxy {
	t.Helper()
	p := &delayingUDPProxy{
		proxyConn:  newLoopbackUDP(t),
		serverAddr: serverAddr,
		baseDelay:  baseDelay,
		closed:     make(chan struct{}),
	}
	p.wg.Add(1)
	go p.loop()
	return p
}

func (p *delayingUDPProxy) LocalAddr() *net.UDPAddr {
	return p.proxyConn.LocalAddr().(*net.UDPAddr)
}

func (p *delayingUDPProxy) SetDelayForClientPort(port int, d time.Duration) {
	p.mu.Lock()
	p.delayedClientPort = port
	p.delayDuration = d
	p.mu.Unlock()
}

func (p *delayingUDPProxy) MarkRebound() {
	p.rebound.Store(true)
}

func (p *delayingUDPProxy) Close() {
	close(p.closed)
	_ = p.proxyConn.Close()
	p.wg.Wait()
}

func (p *delayingUDPProxy) forwardWithDelay(data []byte, dst net.UDPAddr, wait time.Duration, trackOldPort bool) {
	if wait <= 0 {
		if _, wErr := p.proxyConn.WriteToUDP(data, &dst); wErr == nil && trackOldPort && p.rebound.Load() {
			p.oldPortAfterReb.Add(1)
		}
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-p.closed:
			return
		case <-timer.C:
			if _, wErr := p.proxyConn.WriteToUDP(data, &dst); wErr == nil && trackOldPort && p.rebound.Load() {
				p.oldPortAfterReb.Add(1)
			}
		}
	}()
}

func (p *delayingUDPProxy) loop() {
	defer p.wg.Done()
	var lastClientAddr atomic.Pointer[net.UDPAddr]
	buf := make([]byte, 2048)
	for {
		n, from, err := p.proxyConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		if from.Port == p.serverAddr.Port && from.IP.Equal(p.serverAddr.IP) {
			dst := lastClientAddr.Load()
			if dst == nil {
				continue
			}
			target := *dst
			p.mu.Lock()
			delay := p.baseDelay
			isOldPort := p.delayedClientPort != 0 && p.delayedClientPort == target.Port
			if isOldPort && p.delayDuration > 0 {
				delay = p.delayDuration
			}
			p.mu.Unlock()
			p.forwardWithDelay(pkt, target, delay, isOldPort)
		} else {
			addrCopy := *from
			lastClientAddr.Store(&addrCopy)
			p.mu.Lock()
			delay := p.baseDelay
			p.mu.Unlock()
			p.forwardWithDelay(pkt, *p.serverAddr, delay, false)
		}
	}
}

func TestRebindLocalTransportInFlightDrainZeroLoss(t *testing.T) {
	serverTLS, clientTLS := generateRebindTestTLSConfigs(t)
	conf := &Config{
		InitialPacketSize:       1350,
		DisablePathMTUDiscovery: true,
		DisablePathManager:      true,
	}

	serverUDP := newLoopbackUDP(t)
	defer serverUDP.Close()
	serverTr := &Transport{Conn: serverUDP, ConnectionIDLength: 4}
	defer serverTr.Close()
	ln, err := serverTr.Listen(serverTLS, conf)
	require.NoError(t, err)
	defer ln.Close()

	// Seed a realistic 40ms WAN RTT (20ms each way) so server PTO (>150ms) does
	// not prematurely retransmit packets that are still in flight (60ms) toward
	// the old client UDP port across the rebind.
	proxy := startDelayingUDPProxy(t, serverUDP.LocalAddr().(*net.UDPAddr), 20*time.Millisecond)
	defer proxy.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	acceptCh := make(chan *Conn, 1)
	go func() {
		if sc, acceptErr := ln.Accept(ctx); acceptErr == nil {
			acceptCh <- sc
		}
	}()

	udp0 := newLoopbackUDP(t)
	port0 := udp0.LocalAddr().(*net.UDPAddr).Port
	tr0 := &Transport{Conn: udp0, ConnectionIDLength: 4}
	clientConn, err := tr0.Dial(ctx, proxy.LocalAddr(), clientTLS, conf)
	require.NoError(t, err)
	defer clientConn.CloseWithError(0, "done")

	serverConn := <-acceptCh
	defer serverConn.CloseWithError(0, "done")

	// Delay server->client packets destined for old port0 by 60ms (< server PTO),
	// then start a 10 KiB server->client burst immediately BEFORE calling
	// RebindLocalTransport so those packets arrive on udp0 *after* the client has
	// switched outgoing writes to udp1.
	proxy.SetDelayForClientPort(port0, 60*time.Millisecond)
	bytesSentBefore := serverConn.ConnectionStats().BytesSent

	want := makeDeterministicPayload(777, 10*1024)
	serverWriteDone := make(chan error, 1)
	go func() {
		sStr, openErr := serverConn.OpenUniStreamSync(ctx)
		if openErr != nil {
			serverWriteDone <- openErr
			return
		}
		if _, wErr := sStr.Write(want); wErr != nil {
			serverWriteDone <- wErr
			return
		}
		serverWriteDone <- sStr.Close()
	}()

	// Let server enqueue the 10 KiB burst into the 60ms flight pipe toward port0,
	// then rebind client to udp1 while those packets are mid-flight.
	time.Sleep(15 * time.Millisecond)

	udp1 := newLoopbackUDP(t)
	defer udp1.Close()
	tr1 := &Transport{Conn: udp1, ConnectionIDLength: 4}
	defer tr1.Close()
	require.NoError(t, clientConn.RebindLocalTransport(tr1, true))
	proxy.MarkRebound()

	cStr, err := clientConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	got, err := io.ReadAll(cStr)
	require.NoError(t, err)
	require.NoError(t, <-serverWriteDone)
	require.Equal(t, want, got)
	require.Positive(t, proxy.oldPortAfterReb.Load(), "expected in-flight packets to arrive on old port after rebind")

	// Server sent the 10 KiB stream once (no full retransmission needed because
	// packets arriving on udp0 during drain were decrypted and ACKed over udp1).
	bytesSentDelta := serverConn.ConnectionStats().BytesSent - bytesSentBefore
	require.Less(t, bytesSentDelta, uint64(18*1024))
	require.Zero(t, serverConn.ConnectionStats().PacketsLost)

	// After drain elapses, udp0 is closed automatically.
	require.Eventually(t, func() bool {
		return isUDPConnClosed(udp0)
	}, 4*time.Second, 20*time.Millisecond)
}

type trackingCongestionControl struct {
	mu       sync.Mutex
	cwnd     congestion.ByteCount
	rtoCount int
}

func (c *trackingCongestionControl) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (c *trackingCongestionControl) TimeUntilSend(congestion.ByteCount) monotime.Time {
	return 0
}
func (c *trackingCongestionControl) HasPacingBudget(monotime.Time) bool { return true }
func (c *trackingCongestionControl) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}

func (c *trackingCongestionControl) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight < c.GetCongestionWindow()
}
func (c *trackingCongestionControl) MaybeExitSlowStart() {}
func (c *trackingCongestionControl) OnPacketAcked(_ congestion.PacketNumber, acked congestion.ByteCount, _ congestion.ByteCount, _ monotime.Time) {
	c.mu.Lock()
	c.cwnd += acked
	c.mu.Unlock()
}

func (c *trackingCongestionControl) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}

func (c *trackingCongestionControl) OnRetransmissionTimeout(bool) {
	c.mu.Lock()
	c.rtoCount++
	c.cwnd = 32 * 1350
	c.mu.Unlock()
}
func (c *trackingCongestionControl) SetMaxDatagramSize(congestion.ByteCount) {}
func (c *trackingCongestionControl) InSlowStart() bool                       { return true }
func (c *trackingCongestionControl) InRecovery() bool                        { return false }
func (c *trackingCongestionControl) GetCongestionWindow() congestion.ByteCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cwnd
}

func TestRebindLocalTransportPreserveVsResetCongestion(t *testing.T) {
	serverTLS, clientTLS := generateRebindTestTLSConfigs(t)
	conf := &Config{
		InitialPacketSize:       1350,
		DisablePathMTUDiscovery: true,
		DisablePathManager:      true,
	}

	serverUDP := newLoopbackUDP(t)
	defer serverUDP.Close()
	serverTr := &Transport{Conn: serverUDP, ConnectionIDLength: 4}
	defer serverTr.Close()
	ln, err := serverTr.Listen(serverTLS, conf)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	acceptCh := make(chan *Conn, 1)
	go func() {
		if sc, acceptErr := ln.Accept(ctx); acceptErr == nil {
			acceptCh <- sc
		}
	}()

	udp0 := newLoopbackUDP(t)
	tr0 := &Transport{Conn: udp0, ConnectionIDLength: 4}
	clientConn, err := tr0.Dial(ctx, serverUDP.LocalAddr(), clientTLS, conf)
	require.NoError(t, err)
	defer clientConn.CloseWithError(0, "done")

	serverConn := <-acceptCh
	defer serverConn.CloseWithError(0, "done")

	cc := &trackingCongestionControl{cwnd: 64 * 1350}
	clientConn.SetCongestionControl(cc)

	// Exchange data to grow CWND and record measured RTT.
	str, err := clientConn.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	_, err = str.Write(bytes.Repeat([]byte("a"), 32*1024))
	require.NoError(t, err)
	require.NoError(t, str.Close())

	sStr, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	_, err = io.ReadAll(sStr)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return cc.GetCongestionWindow() > 64*1350 && clientConn.ConnectionStats().SmoothedRTT > 0
	}, time.Second, 5*time.Millisecond)

	grownCWND := cc.GetCongestionWindow()

	// 1) preserveCongestion == true: CWND and RTO counter are untouched.
	udp1 := newLoopbackUDP(t)
	tr1 := &Transport{Conn: udp1, ConnectionIDLength: 4}
	require.NoError(t, clientConn.RebindLocalTransport(tr1, true))

	cc.mu.Lock()
	rtoAfterPreserve := cc.rtoCount
	cwndAfterPreserve := cc.cwnd
	cc.mu.Unlock()
	require.Zero(t, rtoAfterPreserve)
	require.GreaterOrEqual(t, cwndAfterPreserve, grownCWND)
	require.Positive(t, clientConn.ConnectionStats().SmoothedRTT)

	// 2) preserveCongestion == false: congestion controller is reset.
	udp2 := newLoopbackUDP(t)
	defer udp2.Close()
	tr2 := &Transport{Conn: udp2, ConnectionIDLength: 4}
	defer tr2.Close()
	require.NoError(t, clientConn.RebindLocalTransport(tr2, false))

	cc.mu.Lock()
	rtoAfterReset := cc.rtoCount
	cwndAfterReset := cc.cwnd
	cc.mu.Unlock()
	require.Equal(t, 1, rtoAfterReset)
	require.Equal(t, congestion.ByteCount(32*1350), cwndAfterReset)
}

func TestRebindLocalTransport20ConsecutiveRebindsAndEarlyCloseNoFDLeak(t *testing.T) {
	serverTLS, clientTLS := generateRebindTestTLSConfigs(t)
	conf := &Config{
		InitialPacketSize:       1350,
		DisablePathMTUDiscovery: true,
		DisablePathManager:      true,
	}

	serverUDP := newLoopbackUDP(t)
	defer serverUDP.Close()
	serverTr := &Transport{Conn: serverUDP}
	defer serverTr.Close()
	ln, err := serverTr.Listen(serverTLS, conf)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	acceptCh := make(chan *Conn, 1)
	go func() {
		if sc, acceptErr := ln.Accept(ctx); acceptErr == nil {
			acceptCh <- sc
		}
	}()

	const totalRebinds = 20
	allClientUDPs := make([]*net.UDPConn, 0, totalRebinds+1)

	udp0 := newLoopbackUDP(t)
	allClientUDPs = append(allClientUDPs, udp0)
	tr0 := &Transport{Conn: udp0}
	tr0.SetCreatedConn(true)
	tr0.SetSingleUse(true)

	clientConn, err := tr0.Dial(ctx, serverUDP.LocalAddr(), clientTLS, conf)
	require.NoError(t, err)

	serverConn := <-acceptCh
	defer serverConn.CloseWithError(0, "done")

	for i := 0; i < totalRebinds; i++ {
		nextUDP := newLoopbackUDP(t)
		nextPort := nextUDP.LocalAddr().(*net.UDPAddr).Port
		allClientUDPs = append(allClientUDPs, nextUDP)

		nextTr := &Transport{Conn: nextUDP}
		nextTr.SetCreatedConn(true)
		nextTr.SetSingleUse(true)

		require.NoError(t, clientConn.RebindLocalTransport(nextTr, true))
		require.Equal(t, nextPort, clientConn.LocalAddr().(*net.UDPAddr).Port)
	}

	// Verify final rebound transport still carries application traffic cleanly.
	lastPort := allClientUDPs[len(allClientUDPs)-1].LocalAddr().(*net.UDPAddr).Port
	str, err := clientConn.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	_, err = str.Write([]byte("after-20-rebinds"))
	require.NoError(t, err)
	require.NoError(t, str.Close())

	sStr, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	got, err := io.ReadAll(sStr)
	require.NoError(t, err)
	require.Equal(t, []byte("after-20-rebinds"), got)
	require.Equal(t, lastPort, serverConn.RemoteAddr().(*net.UDPAddr).Port)

	// Close Conn BEFORE the 500ms drain window expires: every single one of the
	// 20 draining UDP sockets PLUS the 21st single-use active socket must be
	// closed immediately without waiting for drain expiry or leaking FDs!
	closeStart := time.Now()
	require.NoError(t, clientConn.CloseWithError(0, "immediate cleanup"))
	require.Less(t, time.Since(closeStart), 400*time.Millisecond)

	for idx, u := range allClientUDPs {
		require.True(t, isUDPConnClosed(u), "UDP socket %d leaked open after CloseWithError", idx)
	}
}
