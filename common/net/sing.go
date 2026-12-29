package net

import (
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"

	"github.com/metacubex/mihomo/common/net/deadline"
	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/bufio"
	E "github.com/metacubex/sing/common/exceptions"
	"github.com/metacubex/sing/common/network"
)

var NewExtendedConn = bufio.NewExtendedConn
var NewExtendedWriter = bufio.NewExtendedWriter
var NewExtendedReader = bufio.NewExtendedReader

type ExtendedConn = network.ExtendedConn
type ExtendedWriter = network.ExtendedWriter
type ExtendedReader = network.ExtendedReader

var WriteBuffer = bufio.WriteBuffer

type ReadWaitOptions = network.ReadWaitOptions

var NewReadWaitOptions = network.NewReadWaitOptions
var CalculateFrontHeadroom = network.CalculateFrontHeadroom
var CalculateRearHeadroom = network.CalculateRearHeadroom

type ReaderWithUpstream = network.ReaderWithUpstream
type WithUpstreamReader = network.WithUpstreamReader
type WriterWithUpstream = network.WriterWithUpstream
type WithUpstreamWriter = network.WithUpstreamWriter
type WithUpstream = common.WithUpstream

var UnwrapReader = network.UnwrapReader
var UnwrapWriter = network.UnwrapWriter

func NewDeadlineConn(conn net.Conn) ExtendedConn {
	if deadline.IsPipe(conn) || deadline.IsPipe(UnwrapReader(conn)) {
		return NewExtendedConn(conn) // pipe always have correctly deadline implement
	}
	if deadline.IsConn(conn) || deadline.IsConn(UnwrapReader(conn)) {
		return NewExtendedConn(conn) // was a *deadline.Conn
	}
	return deadline.NewConn(conn)
}

// DeferredHandshakeConn is implemented by multiplexed stream wrappers (such as
// Hysteria2 over QUIC) whose initial Write only buffers request framing locally
// and whose remote handshake outcome is only established upon the first Read
// response (or an earlier Write failure).
type DeferredHandshakeConn interface {
	HandshakeOnFirstRead() bool
}

func NeedHandshake(conn any) bool {
	if earlyConn, isEarlyConn := common.Cast[network.EarlyConn](conn); isEarlyConn && earlyConn.NeedHandshake() {
		return true
	}
	return NeedFirstReadHandshake(conn)
}

func NeedFirstReadHandshake(conn any) bool {
	_, ok := FindUpstream(conn, func(d DeferredHandshakeConn) bool {
		return d.HandshakeOnFirstRead()
	})
	return ok
}

type CountFunc = network.CountFunc

var Pipe = deadline.Pipe

func closeWrite(writer io.Closer) error {
	if c, ok := common.Cast[network.WriteCloser](writer); ok {
		return c.CloseWrite()
	}
	return writer.Close()
}

const (
	relaySmallSizeIOS   = 2 * 1024
	relayBurstSizeIOS   = 16 * 1024
	relayBurstBudgetIOS = 2 * 1024 * 1024 // 128 concurrent 16 KiB burst legs

	relaySmallSizeDefault   = 4 * 1024
	relayBurstSizeDefault   = 32 * 1024
	relayBurstBudgetDefault = 8 * 1024 * 1024 // 256 concurrent 32 KiB burst legs
)

var relayBurstsHeld atomic.Int64

func relayBurstProfileForOS(goos string, lowMemory bool) (smallSize, burstSize int, maxBursts int64) {
	if goos == "ios" || lowMemory {
		return relaySmallSizeIOS, relayBurstSizeIOS, relayBurstBudgetIOS / relayBurstSizeIOS
	}
	return relaySmallSizeDefault, relayBurstSizeDefault, relayBurstBudgetDefault / relayBurstSizeDefault
}

func relayBurstProfile() (smallSize, burstSize int, maxBursts int64) {
	return relayBurstProfileForOS(runtime.GOOS, features.WithLowMemory)
}

func acquireRelayBurst(maxBursts int64) bool {
	if maxBursts <= 0 {
		return false
	}
	for {
		held := relayBurstsHeld.Load()
		if held >= maxBursts {
			return false
		}
		if relayBurstsHeld.CompareAndSwap(held, held+1) {
			return true
		}
	}
}

func releaseRelayBurst() {
	relayBurstsHeld.Add(-1)
}

func releaseEmptyBufferedConn(reader any) {
	for depth := 0; depth < 8 && reader != nil; depth++ {
		if buffered, ok := reader.(*BufferedConn); ok && buffered.r != nil && buffered.r.Buffered() == 0 {
			buffered.r = nil
		}
		if counter, ok := reader.(network.ReadCounter); ok {
			reader, _ = counter.UnwrapReader()
			continue
		}
		if up, ok := reader.(network.ReaderWithUpstream); !ok || !up.ReaderReplaceable() {
			return
		}
		if split, ok := reader.(network.WithUpstreamReader); ok {
			reader = split.UpstreamReader()
			continue
		}
		if up, ok := reader.(common.WithUpstream); ok {
			reader = up.Upstream()
			continue
		}
		return
	}
}

func countRelayBytes(counters []network.CountFunc, size int64) {
	for _, counter := range counters {
		counter(size)
	}
}

// RelayCopy copies from source to destination while preserving all sing
// CachedReader, ReaderPossiblyReplaceable/WriterPossiblyReplaceable,
// syscall.Conn splice(2), and N.ReadWaiter zero-copy fast paths, falling back
// to an adaptive 2-tier pooled buffer loop (2->16 KiB on iOS, 4->32 KiB
// elsewhere) for plain stream legs so idle IM/WebSocket/keep-alive streams
// never pin permanent 32 KiB buffers.
func RelayCopy(destination io.Writer, source io.Reader) (n int64, err error) {
	smallSize, burstSize, maxBursts := relayBurstProfile()
	return RelayCopyWithProfile(destination, source, smallSize, burstSize, maxBursts)
}

func RelayCopyWithProfile(destination io.Writer, source io.Reader, smallSize, burstSize int, maxBursts int64) (n int64, err error) {
	if source == nil {
		return 0, E.New("nil reader")
	}
	if destination == nil {
		return 0, E.New("nil writer")
	}

	originSource := source
	var readCounters, writeCounters []network.CountFunc
	possibly := bufio.MaxCopyExtendedOnceTimes
	for {
		releaseEmptyBufferedConn(source)
		source, readCounters = network.UnwrapCountReader(source, readCounters)
		destination, writeCounters = network.UnwrapCountWriter(destination, writeCounters)

		if cachedSrc, isCached := source.(network.CachedReader); isCached {
			cachedBuffer := cachedSrc.ReadCached()
			if cachedBuffer != nil {
				dataLen := cachedBuffer.Len()
				_, err = destination.Write(cachedBuffer.Bytes())
				cachedBuffer.Release()
				if err != nil {
					return
				}
				n += int64(dataLen)
				countRelayBytes(readCounters, int64(dataLen))
				countRelayBytes(writeCounters, int64(dataLen))
				continue
			}
		}

		replaceableReader, isReaderPossiblyReplaceable := source.(network.ReaderPossiblyReplaceable)
		replaceableWriter, isWriterPossiblyReplaceable := destination.(network.WriterPossiblyReplaceable)
		if possibly != 0 &&
			((isReaderPossiblyReplaceable && replaceableReader.ReaderPossiblyReplaceable()) ||
				(isWriterPossiblyReplaceable && replaceableWriter.WriterPossiblyReplaceable())) {
			possibly--
			var copied int64
			copied, err = bufio.CopyExtendedOnce(destination, source, readCounters, writeCounters)
			n += copied
			if err != nil {
				if n == copied {
					err = network.ReportHandshakeFailure(originSource, err)
				}
				if errors.Is(err, io.EOF) {
					err = nil
				}
				return
			}
			continue
		}

		// Preserve Linux splice(2) / syscall.Conn direct fast path.
		if _, srcIsSyscall := source.(syscall.Conn); srcIsSyscall {
			if _, dstIsSyscall := destination.(syscall.Conn); dstIsSyscall {
				var copied int64
				copied, err = bufio.CopyWithCounters(destination, source, originSource, readCounters, writeCounters)
				n += copied
				return
			}
		}
		break
	}

	extWriter := bufio.NewExtendedWriter(destination)
	extReader := bufio.NewExtendedReader(source)
	// Preserve all N.ReadWaiter / ReadWaitCreator / syscallReadWaiter / ReadWithBuffer fast paths.
	if _, hasWaiter := bufio.CreateReadWaiter(extReader); hasWaiter {
		var copied int64
		copied, err = bufio.CopyExtended(originSource, extWriter, extReader, readCounters, writeCounters)
		n += copied
		return
	}

	base := network.NewReadWaitOptions(extReader, extWriter)
	headroom := base.FrontHeadroom + base.RearHeadroom
	smallMTU := smallSize - headroom
	burstMTU := burstSize - headroom
	if base.MTU > 0 && base.MTU < burstMTU {
		burstMTU = base.MTU
	}
	if smallMTU <= 0 || burstMTU <= smallMTU {
		var copied int64
		copied, err = bufio.CopyExtendedWithPool(originSource, extWriter, extReader, readCounters, writeCounters)
		n += copied
		return
	}

	smallOpts := base
	smallOpts.MTU = smallMTU
	burstOpts := base
	burstOpts.MTU = burstMTU

	nativeExtReader, isNativeExtReader := source.(network.ExtendedReader)
	var copied int64
	copied, err = adaptiveRelayCopy(originSource, extWriter, source, nativeExtReader, isNativeExtReader, readCounters, writeCounters, smallOpts, burstOpts, maxBursts)
	n += copied
	return
}

func adaptiveRelayCopy(
	originSource io.Reader,
	destination network.ExtendedWriter,
	source io.Reader,
	nativeExtReader network.ExtendedReader,
	isNativeExtReader bool,
	readCounters []network.CountFunc,
	writeCounters []network.CountFunc,
	smallOpts network.ReadWaitOptions,
	burstOpts network.ReadWaitOptions,
	maxBursts int64,
) (n int64, err error) {
	opts := smallOpts
	bursting := false
	defer func() {
		if bursting {
			releaseRelayBurst()
		}
	}()

	var notFirstTime bool
	for {
		buffer := opts.NewBuffer()
		var (
			readN   int
			readErr error
		)
		if isNativeExtReader {
			readErr = nativeExtReader.ReadBuffer(buffer)
			readN = buffer.Len()
			if readErr != nil {
				buffer.Release()
				if errors.Is(readErr, io.EOF) {
					return n, nil
				}
				return n, readErr
			}
		} else {
			readN, readErr = buffer.ReadOnceFrom(source)
		}

		if readN > 0 {
			opts.PostReturn(buffer)
			err = destination.WriteBuffer(buffer)
			if err != nil {
				buffer.Leak()
				if !notFirstTime {
					err = network.ReportHandshakeFailure(originSource, err)
				}
				return
			}
			n += int64(readN)
			countRelayBytes(readCounters, int64(readN))
			countRelayBytes(writeCounters, int64(readN))
			notFirstTime = true
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					err = readErr
				}
				return
			}
			if !bursting {
				if readN >= smallOpts.MTU && acquireRelayBurst(maxBursts) {
					bursting = true
					opts = burstOpts
				}
			} else if readN < smallOpts.MTU {
				// Immediate demotion: burst buffer was already returned to
				// sing's sync.Pool by WriteBuffer; release burst budget slot
				// so the next idle wait holds only a small 2-4 KiB buffer.
				releaseRelayBurst()
				bursting = false
				opts = smallOpts
			}
			continue
		}

		buffer.Release()
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				err = readErr
			}
			return
		}
	}
}

// Relay copies between left and right bidirectionally.
// like [bufio.CopyConn] but remove unneeded [context.Context] handle and the cost of [task.Group]
func Relay(leftConn, rightConn net.Conn) {
	defer func() {
		_ = leftConn.Close()
		_ = rightConn.Close()
	}()

	ch := make(chan struct{})
	go func() {
		_, err := RelayCopy(leftConn, rightConn)
		if err == nil {
			_ = closeWrite(leftConn)
		} else {
			_ = leftConn.Close()
		}
		close(ch)
	}()

	_, err := RelayCopy(rightConn, leftConn)
	if err == nil {
		_ = closeWrite(rightConn)
	} else {
		_ = rightConn.Close()
	}
	<-ch
}
