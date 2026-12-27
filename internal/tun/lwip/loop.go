//go:build with_lwip && cgo

package lwip

/*
#cgo CFLAGS: -I${SRCDIR}/c -I${SRCDIR}/c/arch -I${SRCDIR}/../../../third_party/lwip/src/include -DLWIP_NOASSERT -D_POSIX_C_SOURCE=200809L -Wno-tautological-constant-out-of-range-compare
#include <stdint.h>
#include "c/lwip_adapter.h"
*/
import "C"
import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

type recvedCmd struct {
	connID uint64
	len    uint32
}

var recvedCmdPool = sync.Pool{
	New: func() any { return new(recvedCmd) },
}

type closeCmd struct {
	connID uint64
}

type abortCmd struct {
	connID uint64
}

type closeUDPCmd struct {
	connID uint64
}

type cancelWriteCmd struct {
	req  *writeReq
	done chan struct{}
}

func (e *Engine) loop() {
	defer e.wg.Done()
	// loopDone 必须等 cleanup defer 把 pendingWrites 都通知完、sp_lwip_destroy 跑完再关,
	// Conn.Write 的取消路径靠它确认引擎不会再碰 req/buffer。
	defer close(e.loopDone)
	defer func() {
		unregisterEngine(e.id)
		for _, conn := range e.conns {
			for _, req := range conn.pendingWrites {
				req.doneChan <- errConnectionClosed
			}
			conn.pendingWrites = nil
			conn.onErr(errConnectionClosed)
			C.sp_lwip_tcp_abort(e.lw, C.uint64_t(conn.id))
		}
		e.conns = nil

		for _, uconn := range e.udpConns {
			uconn.closed.Store(true)
			uconn.closeOnce.Do(func() { close(uconn.closeChan) })
			C.sp_lwip_udp_close(e.lw, C.uint64_t(uconn.id))
		}
		e.udpConns = nil

		for {
			select {
			case pkt := <-e.inputChan:
				if pkt.buf != nil {
					inPacketPool.Put(pkt.buf)
				}
			default:
				goto drainedInput
			}
		}
	drainedInput:

		for {
			select {
			case req := <-e.udpCmdChan:
				req.doneChan <- errConnectionClosed
			default:
				goto drainedUDPCmd
			}
		}
	drainedUDPCmd:

		C.sp_lwip_destroy(e.lw)
	}()

	// 动态自适应定时器驱动 lwIP 内部定时器:
	// 1. 当 lwIP 内部无待处理定时器 (0xFFFFFFFF) 时进入完全空闲态, 定时器退避至 10s 安全保底 (待机 0 唤醒)。
	// 2. 一旦有数据包流入 (inputChan) 或控制指令 (cmdChan/udpCmdChan), 若此前处于空闲态, 立即唤醒定时器进入活跃态 (<= 100ms)。
	// 3. 在活跃数据传输期间, 数据包批量流入时无需重置定时器 (零锁竞争开销); 定时器到期时执行 sys_check_timeouts() 并按 lwIP 下次到期时间 (sys_timeouts_sleeptime) 精准续期。
	const (
		idleTimerInterval   = 10 * time.Second
		activeTimerInterval = 100 * time.Millisecond
		maxActiveInterval   = 250 * time.Millisecond
		minActiveInterval   = 10 * time.Millisecond
	)

	timer := time.NewTimer(idleTimerInterval)
	defer timer.Stop()
	isIdle := true

	wakeTimerIfIdle := func() {
		if isIdle {
			isIdle = false
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(activeTimerInterval)
		}
	}

	for {
		select {
		case <-e.doneChan:
			return

		case req := <-e.udpCmdChan:
			wakeTimerIfIdle()
			e.handleUDPSend(req)
			// Drain ready UDP packets immediately for ultra-low latency gaming & DNS responses
			drainMoreUDP := true
			for i := 0; i < 32 && drainMoreUDP; i++ {
				select {
				case u := <-e.udpCmdChan:
					e.handleUDPSend(u)
				default:
					drainMoreUDP = false
				}
			}

		case pkt := <-e.inputChan:
			wakeTimerIfIdle()
			e.handleInput(pkt)
			// Drain ready packets
			drainMorePkts := true
			for i := 0; i < 32 && drainMorePkts; i++ {
				select {
				case p := <-e.inputChan:
					e.handleInput(p)
				default:
					drainMorePkts = false
				}
			}

		case cmd := <-e.cmdChan:
			wakeTimerIfIdle()
			e.handleCmd(cmd)
			// Drain ready commands
			drainMoreCmds := true
			for i := 0; i < 32 && drainMoreCmds; i++ {
				select {
				case c := <-e.cmdChan:
					e.handleCmd(c)
				default:
					drainMoreCmds = false
				}
			}

		case <-timer.C:
			C.sp_lwip_timers()
			ms := C.sp_lwip_sleeptime()
			if ms == 0xFFFFFFFF {
				isIdle = true
				timer.Reset(idleTimerInterval)
			} else {
				isIdle = false
				d := time.Duration(ms) * time.Millisecond
				if d < minActiveInterval {
					d = minActiveInterval
				} else if d > maxActiveInterval {
					d = maxActiveInterval
				}
				timer.Reset(d)
			}
		}
	}
}

func (e *Engine) handleInput(pkt inPacket) {
	if len(pkt.data) > 0 {
		C.sp_lwip_input(e.lw, unsafe.Pointer(&pkt.data[0]), C.uint32_t(len(pkt.data)))
	}
	if pkt.buf != nil {
		inPacketPool.Put(pkt.buf)
	}
}

func (e *Engine) handleCmd(cmd any) {
	switch v := cmd.(type) {
	case *writeReq:
		e.handleWriteReq(v)
	case *recvedCmd:
		C.sp_lwip_tcp_recved(e.lw, C.uint64_t(v.connID), C.uint32_t(v.len))
		recvedCmdPool.Put(v)
	case *closeCmd:
		e.handleClose(v.connID)
	case *abortCmd:
		e.handleAbort(v.connID)
	case *udpSendReq:
		e.handleUDPSend(v)
	case *closeUDPCmd:
		e.handleUDPClose(v.connID)
	case *cancelWriteCmd:
		e.handleCancelWrite(v)
	}
}

// handleCancelWrite 把已超时/已关闭的写请求从该连接的 pendingWrites 队列摘掉。
// 如果请求已经在处理完成前投递了 doneChan,这里找不到它,直接 ack 即可。
func (e *Engine) handleCancelWrite(cmd *cancelWriteCmd) {
	if conn := e.conns[cmd.req.connID]; conn != nil {
		for i, req := range conn.pendingWrites {
			if req == cmd.req {
				copy(conn.pendingWrites[i:], conn.pendingWrites[i+1:])
				conn.pendingWrites[len(conn.pendingWrites)-1] = nil
				conn.pendingWrites = conn.pendingWrites[:len(conn.pendingWrites)-1]
				break
			}
		}
	}
	close(cmd.done)
}

func (e *Engine) handleWriteReq(req *writeReq) {
	conn := e.conns[req.connID]
	if conn == nil {
		req.doneChan <- errConnectionClosed
		return
	}

	if len(conn.pendingWrites) > 0 {
		conn.pendingWrites = append(conn.pendingWrites, req)
		return
	}

	e.drainWriteReq(conn, req)
}

func (e *Engine) drainWriteReq(conn *Conn, req *writeReq) {
	for len(req.data) > 0 {
		n := C.sp_lwip_tcp_write(
			e.lw,
			C.uint64_t(req.connID),
			unsafe.Pointer(&req.data[0]),
			C.uint32_t(len(req.data)),
		)
		if n > 0 {
			req.written += int(n)
			req.data = req.data[n:]
		} else if n == 0 {
			// Backpressure: tcp_sndbuf is full, wait for onTCPSent
			conn.pendingWrites = append(conn.pendingWrites, req)
			return
		} else {
			req.doneChan <- fmt.Errorf("lwip tcp_write error: %d", int(n))
			return
		}
	}
	req.doneChan <- nil
}

func (e *Engine) handleClose(connID uint64) {
	conn := e.conns[connID]
	if conn != nil {
		delete(e.conns, connID)
		for _, req := range conn.pendingWrites {
			req.doneChan <- errConnectionClosed
		}
		conn.pendingWrites = nil
	}
	C.sp_lwip_tcp_close(e.lw, C.uint64_t(connID))
}

func (e *Engine) handleAbort(connID uint64) {
	conn := e.conns[connID]
	if conn != nil {
		delete(e.conns, connID)
		for _, req := range conn.pendingWrites {
			req.doneChan <- errConnectionClosed
		}
		conn.pendingWrites = nil
	}
	C.sp_lwip_tcp_abort(e.lw, C.uint64_t(connID))
}

func (e *Engine) onPacketOutput(pkt []byte) {
	if e.cfg.OutputFn != nil {
		e.cfg.OutputFn(pkt)
	}
}

func (e *Engine) onTCPAccept(connID uint64, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) {
	remoteAddr := &net.TCPAddr{IP: srcIP.AsSlice(), Port: int(srcPort)}
	localAddr := &net.TCPAddr{IP: dstIP.AsSlice(), Port: int(dstPort)}
	conn := newConn(e, connID, remoteAddr, localAddr)
	e.conns[connID] = conn

	if e.cfg.TCPHandler != nil {
		go e.cfg.TCPHandler(conn)
	}
}

func (e *Engine) onTCPRecv(connID uint64, data []byte) {
	conn := e.conns[connID]
	if conn == nil {
		return
	}
	if data == nil {
		conn.onEOF()
		return
	}
	conn.onData(data)
}

func (e *Engine) onTCPSent(connID uint64, length uint16) {
	conn := e.conns[connID]
	if conn == nil || len(conn.pendingWrites) == 0 {
		return
	}

	for len(conn.pendingWrites) > 0 {
		req := conn.pendingWrites[0]
		for len(req.data) > 0 {
			n := C.sp_lwip_tcp_write(
				e.lw,
				C.uint64_t(req.connID),
				unsafe.Pointer(&req.data[0]),
				C.uint32_t(len(req.data)),
			)
			if n > 0 {
				req.written += int(n)
				req.data = req.data[n:]
			} else if n == 0 {
				// Buffer full again
				return
			} else {
				req.doneChan <- fmt.Errorf("lwip tcp_write error: %d", int(n))
				conn.pendingWrites = conn.pendingWrites[1:]
				return
			}
		}
		req.doneChan <- nil
		conn.pendingWrites = conn.pendingWrites[1:]
	}
}

func (e *Engine) onTCPErr(connID uint64, errCode int) {
	conn := e.conns[connID]
	if conn == nil {
		return
	}
	delete(e.conns, connID)

	err := fmt.Errorf("lwip tcp error: %d", errCode)
	for _, req := range conn.pendingWrites {
		req.doneChan <- err
	}
	conn.pendingWrites = nil
	conn.onErr(err)
}

func (e *Engine) handleUDPSend(req *udpSendReq) {
	if len(req.data) == 0 {
		req.doneChan <- nil
		return
	}
	isIPv6 := 0
	var srcIPBytes [16]byte
	if req.isIPv6 {
		isIPv6 = 1
		if !req.srcIP.Is6() {
			req.doneChan <- errors.New("invalid IPv6 address in UDP send")
			return
		}
		srcIP16 := req.srcIP.As16()
		copy(srcIPBytes[:], srcIP16[:])
	} else {
		// Preserve net.IP.To4 semantics for IPv4-mapped IPv6 addresses.
		if !req.srcIP.Is4() && !req.srcIP.Is4In6() {
			req.doneChan <- errors.New("invalid IPv4 address in UDP send")
			return
		}
		srcIP4 := req.srcIP.Unmap().As4()
		copy(srcIPBytes[:4], srcIP4[:])
	}

	ret := C.sp_lwip_udp_send(
		e.lw,
		C.uint64_t(req.connID),
		C.int(isIPv6),
		unsafe.Pointer(&srcIPBytes[0]),
		C.uint16_t(req.srcPort),
		unsafe.Pointer(&req.data[0]),
		C.uint32_t(len(req.data)),
	)
	runtime.KeepAlive(req.data)
	if ret < 0 {
		req.doneChan <- fmt.Errorf("lwip udp_send error: %d", int(ret))
		return
	}
	req.doneChan <- nil
}

func (e *Engine) handleUDPClose(connID uint64) {
	delete(e.udpConns, connID)
	C.sp_lwip_udp_close(e.lw, C.uint64_t(connID))
}

func (e *Engine) onUDPRecv(connID uint64, isIPv6 bool, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, data []byte, dataBuf *[]byte) {
	conn := e.udpConns[connID]
	if conn == nil {
		conn = newPacketConn(e, connID, isIPv6, srcIP, srcPort, dstIP, dstPort)
		e.udpConns[connID] = conn
		if e.cfg.UDPHandler != nil {
			go e.cfg.UDPHandler(conn)
		}
	}
	conn.onData(dstIP, dstPort, data, dataBuf)
}
