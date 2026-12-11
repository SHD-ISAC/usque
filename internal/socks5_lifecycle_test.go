package internal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/txthinking/socks5"
)

// This peer never replies. Control association closure must release the relay
// even with UDPTimeout=0; shortened idle deadlines are not the fix under test.
type silentUDPConn struct {
	closed      chan struct{}
	once        sync.Once
	writes      atomic.Int64
	readExit    <-chan struct{}
	readEntered chan struct{}
	readOnce    sync.Once
}

func newSilentUDPConn() *silentUDPConn {
	return &silentUDPConn{closed: make(chan struct{}), readEntered: make(chan struct{})}
}
func (c *silentUDPConn) Read([]byte) (int, error) {
	c.readOnce.Do(func() { close(c.readEntered) })
	<-c.closed
	if c.readExit != nil {
		<-c.readExit
	}
	return 0, net.ErrClosed
}
func (c *silentUDPConn) Write(p []byte) (int, error) { c.writes.Add(1); return len(p), nil }
func (c *silentUDPConn) Close() error                { c.once.Do(func() { close(c.closed) }); return nil }
func (c *silentUDPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}
func (c *silentUDPConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 443}
}
func (c *silentUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *silentUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *silentUDPConn) SetWriteDeadline(time.Time) error { return nil }

func lifecycleServer(t *testing.T) *SOCKS5Server {
	t.Helper()
	originalTCP, originalUDP := socks5.DialTCP, socks5.DialUDP
	t.Cleanup(func() { socks5.DialTCP, socks5.DialUDP = originalTCP, originalUDP })
	s, err := NewSOCKS5Server(SOCKS5Config{Addr: "127.0.0.1:0", UDPTimeout: 0,
		Logger:  log.New(io.Discard, "", 0),
		DialTCP: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func waitLifecycle(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(time.Millisecond)
	}
}

func lifecycleDatagram(port int) *socks5.Datagram {
	return socks5.NewDatagram(socks5.ATYPIPv4, []byte{203, 0, 113, 1}, []byte{byte(port >> 8), byte(port)}, []byte("client-initial"))
}

func controlAssociation(t *testing.T, s *SOCKS5Server) (net.Conn, *net.UDPAddr, <-chan error) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := l.AcceptTCP()
	if err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer func() { _ = server.Close() }()
		remote := server.RemoteAddr().(*net.TCPAddr)
		dstAddr := remote.IP.To4()
		atyp := socks5.ATYPIPv4
		if dstAddr == nil {
			dstAddr = remote.IP.To16()
			atyp = socks5.ATYPIPv6
		}
		done <- s.TCPHandle(s.server, server, &socks5.Request{
			Ver:     5,
			Cmd:     socks5.CmdUDP,
			Atyp:    atyp,
			DstAddr: dstAddr,
			DstPort: []byte{byte(remote.Port >> 8), byte(remote.Port)},
		})
	}()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	header := make([]byte, 10)
	if _, err := io.ReadFull(c, header); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	if header[0] != 5 || header[1] != 0 {
		_ = c.Close()
		t.Fatalf("bad reply: %x", header)
	}
	a := c.LocalAddr().(*net.TCPAddr)
	src := &net.UDPAddr{IP: a.IP, Port: a.Port}
	waitLifecycle(t, "association not registered", func() bool { _, ok := s.server.AssociatedUDP.Get(src.String()); return ok })
	return c, src, done
}

func TestSOCKSUDPAssociationCloseReclaimsSilentRelays(t *testing.T) {
	s := lifecycleServer(t)
	var dials atomic.Int64
	socks5.DialUDP = func(string, string, string) (net.Conn, error) { dials.Add(1); return newSilentUDPConn(), nil }
	for cycle := 0; cycle < 5; cycle++ {
		c, src, done := controlAssociation(t, s)
		for n := 0; n < 64; n++ {
			if err := s.UDPHandle(s.server, src, lifecycleDatagram(10000+n)); err != nil {
				_ = c.Close()
				t.Fatal(err)
			}
		}
		if len(udpRelaySem) != 64 {
			_ = c.Close()
			t.Fatalf("slots=%d", len(udpRelaySem))
		}
		_ = c.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("control closure blocked")
		}
		waitLifecycle(t, "silent relay slots were not released", func() bool { return len(udpRelaySem) == 0 })
		if s.server.UDPExchanges.ItemCount() != 0 {
			t.Fatal("closed association retained exchanges")
		}
		if err := s.UDPHandle(s.server, src, lifecycleDatagram(443)); err == nil {
			t.Fatal("closed source accepted")
		}
	}
	if dials.Load() != 320 {
		t.Fatalf("dials=%d", dials.Load())
	}
}

func TestSOCKSUDPBurstCreatesOneRelayPerDestination(t *testing.T) {
	s := lifecycleServer(t)
	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40100}
	ch := make(chan byte)
	s.server.AssociatedUDP.Set(src.String(), ch, -1)
	gate, entered := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var dials atomic.Int64
	conn := newSilentUDPConn()
	socks5.DialUDP = func(string, string, string) (net.Conn, error) {
		dials.Add(1)
		once.Do(func() { close(entered) })
		<-gate
		return conn, nil
	}
	results := make(chan error, 64)
	for i := 0; i < 64; i++ {
		go func() { results <- s.UDPHandle(s.server, src, lifecycleDatagram(443)) }()
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("dial not entered")
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	for i := 0; i < 64; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("burst blocked")
		}
	}
	if dials.Load() != 1 || conn.writes.Load() != 64 || len(udpRelaySem) != 1 {
		t.Fatalf("dials=%d writes=%d slots=%d", dials.Load(), conn.writes.Load(), len(udpRelaySem))
	}
	s.closeUDPAssociation(s.server, src.String(), ch)
	waitLifecycle(t, "burst slot not freed", func() bool { return len(udpRelaySem) == 0 })
}

func TestSOCKSUDPOldReaderCannotDeleteReplacement(t *testing.T) {
	s := lifecycleServer(t)
	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40200}
	old, newer := newSilentUDPConn(), newSilentUDPConn()
	gate := make(chan struct{})
	old.readExit = gate
	var dials atomic.Int64
	socks5.DialUDP = func(string, string, string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return old, nil
		}
		return newer, nil
	}
	ch := make(chan byte)
	s.server.AssociatedUDP.Set(src.String(), ch, -1)
	if err := s.UDPHandle(s.server, src, lifecycleDatagram(443)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-old.readEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("old reader never entered Read")
	}
	s.closeUDPAssociation(s.server, src.String(), ch)
	ch2 := make(chan byte)
	s.server.AssociatedUDP.Set(src.String(), ch2, -1)
	if err := s.UDPHandle(s.server, src, lifecycleDatagram(443)); err != nil {
		t.Fatal(err)
	}
	close(gate)
	waitLifecycle(t, "old reader failed to exit", func() bool { return len(udpRelaySem) == 1 })
	value, ok := s.server.UDPExchanges.Get(src.String() + lifecycleDatagram(443).Address())
	if !ok || value.(*socks5.UDPExchange).RemoteConn != newer {
		t.Fatal("old reader removed new exchange")
	}
	s.closeUDPAssociation(s.server, src.String(), ch2)
	waitLifecycle(t, "replacement slot not freed", func() bool { return len(udpRelaySem) == 0 })
}

type echoUDPConn struct {
	incoming chan []byte
	closed   chan struct{}
	once     sync.Once
	writes   atomic.Int64
}

func newEchoUDPConn() *echoUDPConn {
	return &echoUDPConn{
		incoming: make(chan []byte, 16),
		closed:   make(chan struct{}),
	}
}

func (c *echoUDPConn) Read(b []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, errors.New("closed")
	case pkt := <-c.incoming:
		return copy(b, pkt), nil
	}
}

func (c *echoUDPConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	pkt := append([]byte(nil), b...)
	select {
	case <-c.closed:
		return 0, io.ErrClosedPipe
	case c.incoming <- pkt:
		return len(b), nil
	}
}

func (c *echoUDPConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *echoUDPConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *echoUDPConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *echoUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *echoUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *echoUDPConn) SetWriteDeadline(time.Time) error { return nil }

func startLoopbackSOCKS5Server(t *testing.T) (*SOCKS5Server, string, <-chan error) {
	t.Helper()
	prevTCP, prevUDP := socks5.DialTCP, socks5.DialUDP
	t.Cleanup(func() { socks5.DialTCP, socks5.DialUDP = prevTCP, prevUDP })

	for attempt := 0; attempt < 10; attempt++ {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()

		// Reserve matching UDP port briefly so we avoid picking a port already bound on UDP.
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			continue
		}
		_ = pc.Close()

		s, err := NewSOCKS5Server(SOCKS5Config{
			Addr:    addr,
			DialTCP: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") },
			Logger:  log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		go func() {
			errCh <- s.Start()
		}()

		// Wait until TCP listener is accepting before returning.
		deadline := time.Now().Add(2 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			conn, dialErr := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
			if dialErr == nil {
				_ = conn.Close()
				ready = true
				break
			}
			if errors.Is(dialErr, syscall.EPERM) || errors.Is(dialErr, syscall.EACCES) {
				_ = s.Shutdown()
				t.Fatalf("loopback TCP dial blocked by sandbox/OS policy: %v", dialErr)
			}
			select {
			case startErr := <-errCh:
				// Port race between reservation and Start(); retry on next port.
				_ = s.Shutdown()
				ready = false
				deadline = time.Time{}
				t.Logf("loopback start retry on %s: %v", addr, startErr)
			default:
				time.Sleep(5 * time.Millisecond)
			}
		}
		if ready {
			t.Cleanup(func() {
				_ = s.Shutdown()
			})
			return s, addr, errCh
		}
	}
	t.Fatal("failed to start loopback SOCKS5 server after retries")
	return nil, "", nil
}

func dialSOCKS5UDPAssociate(t *testing.T, serverAddr string, atyp byte, dstAddr []byte, dstPort uint16) (net.Conn, *net.UDPAddr) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", serverAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// Method negotiation: VER=5, NMETHODS=1, METHOD=NO AUTH (0)
	if _, err := conn.Write([]byte{socks5.Ver, 1, socks5.MethodNone}); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	methodResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodResp); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if methodResp[0] != socks5.Ver || methodResp[1] != socks5.MethodNone {
		_ = conn.Close()
		t.Fatalf("unexpected auth reply: %x", methodResp)
	}

	req := make([]byte, 0, 6+len(dstAddr))
	req = append(req, socks5.Ver, socks5.CmdUDP, 0x00, atyp)
	req = append(req, dstAddr...)
	req = binary.BigEndian.AppendUint16(req, dstPort)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if hdr[0] != socks5.Ver || hdr[1] != socks5.RepSuccess {
		_ = conn.Close()
		t.Fatalf("UDP ASSOCIATE failed: %x", hdr)
	}
	var addrLen int
	switch hdr[3] {
	case socks5.ATYPIPv4:
		addrLen = 4
	case socks5.ATYPIPv6:
		addrLen = 16
	case socks5.ATYPDomain:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		addrLen = int(lb[0])
	default:
		_ = conn.Close()
		t.Fatalf("unexpected ATYP: %d", hdr[3])
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})

	port := int(binary.BigEndian.Uint16(rest[addrLen:]))
	ip := net.IP(rest[:addrLen])
	if ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	return conn, &net.UDPAddr{IP: ip, Port: port}
}

func TestSOCKSUDPZeroSourceEndToEndIPv4AndIPv6(t *testing.T) {
	s, addr, _ := startLoopbackSOCKS5Server(t)

	cases := []struct {
		name    string
		atyp    byte
		dstAddr []byte
		payload []byte
	}{
		{
			name:    "IPv4_0.0.0.0:0",
			atyp:    socks5.ATYPIPv4,
			dstAddr: []byte{0, 0, 0, 0},
			payload: []byte("xray-dns-query-v4"),
		},
		{
			name:    "IPv6_[::]:0",
			atyp:    socks5.ATYPIPv6,
			dstAddr: make([]byte, 16),
			payload: []byte("xray-quic-initial-v6"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			echoConn := newEchoUDPConn()
			socks5.DialUDP = func(string, string, string) (net.Conn, error) { return echoConn, nil }

			ctrl, relayAddr := dialSOCKS5UDPAssociate(t, addr, tc.atyp, tc.dstAddr, 0)
			defer func() { _ = ctrl.Close() }()

			// Ephemeral UDP socket has a distinct source port from the TCP control socket.
			udpConn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, relayAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = udpConn.Close() }()
			if udpConn.LocalAddr().(*net.UDPAddr).Port == ctrl.LocalAddr().(*net.TCPAddr).Port {
				t.Fatal("expected ephemeral UDP port different from TCP control port")
			}

			dg := socks5.NewDatagram(socks5.ATYPIPv4, []byte{1, 1, 1, 1}, []byte{0, 53}, tc.payload)
			if _, err := udpConn.Write(dg.Bytes()); err != nil {
				t.Fatal(err)
			}

			buf := make([]byte, 2048)
			_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := udpConn.Read(buf)
			if err != nil {
				t.Fatalf("failed waiting for SOCKS5 UDP echo: %v", err)
			}
			reply, err := socks5.NewDatagramFromBytes(buf[:n])
			if err != nil {
				t.Fatalf("invalid SOCKS5 UDP reply: %v", err)
			}
			if !bytes.Equal(reply.Data, tc.payload) {
				t.Fatalf("reply payload = %q, want %q", reply.Data, tc.payload)
			}

			_ = ctrl.Close()
			waitLifecycle(t, "zero-source silent relay not reclaimed", func() bool {
				return len(udpRelaySem) == 0 && s.server.UDPExchanges.ItemCount() == 0
			})
		})
	}
}

func TestSOCKSUDPZeroSourceConcurrentClientsAndIPMismatch(t *testing.T) {
	s, addr, _ := startLoopbackSOCKS5Server(t)

	var dials atomic.Int64
	conns := []*echoUDPConn{newEchoUDPConn(), newEchoUDPConn()}
	socks5.DialUDP = func(string, string, string) (net.Conn, error) {
		idx := dials.Add(1) - 1
		if int(idx) >= len(conns) {
			return newSilentUDPConn(), nil
		}
		return conns[idx], nil
	}

	ctrlA, relayAddr := dialSOCKS5UDPAssociate(t, addr, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, 0)
	defer func() { _ = ctrlA.Close() }()
	ctrlB, _ := dialSOCKS5UDPAssociate(t, addr, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, 0)
	defer func() { _ = ctrlB.Close() }()

	// Mismatched client IP must be rejected without consuming pending associations.
	wrongIP := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 41111}
	if err := s.UDPHandle(s.server, wrongIP, lifecycleDatagram(53)); err == nil {
		t.Fatal("expected mismatched client IP to be rejected")
	}
	s.pendingMu.Lock()
	pendingCount := len(s.pendingUDP["127.0.0.1"])
	s.pendingMu.Unlock()
	if pendingCount != 2 {
		t.Fatalf("pendingCount = %d, want 2 after rejected mismatch", pendingCount)
	}

	udpA, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpA.Close() }()
	udpB, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpB.Close() }()

	dg := socks5.NewDatagram(socks5.ATYPIPv4, []byte{8, 8, 8, 8}, []byte{0, 53}, []byte("pkt-a"))
	// Multiple initial packets from udpA must claim only ctrlA and reuse 1 relay.
	for i := 0; i < 4; i++ {
		if _, err := udpA.Write(dg.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 2048)
	_ = udpA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := udpA.Read(buf); err != nil {
		t.Fatalf("udpA read failed: %v", err)
	}
	waitLifecycle(t, "expected 1 relay after udpA burst", func() bool { return len(udpRelaySem) == 1 })
	s.pendingMu.Lock()
	pendingCount = len(s.pendingUDP["127.0.0.1"])
	s.pendingMu.Unlock()
	if pendingCount != 1 {
		t.Fatalf("pendingCount = %d, want 1 remaining for ctrlB", pendingCount)
	}

	// Now udpB claims ctrlB.
	dgB := socks5.NewDatagram(socks5.ATYPIPv4, []byte{8, 8, 4, 4}, []byte{0, 53}, []byte("pkt-b"))
	if _, err := udpB.Write(dgB.Bytes()); err != nil {
		t.Fatal(err)
	}
	_ = udpB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := udpB.Read(buf); err != nil {
		t.Fatalf("udpB read failed: %v", err)
	}
	if dials.Load() != 2 || len(udpRelaySem) != 2 {
		t.Fatalf("dials=%d slots=%d, want 2/2", dials.Load(), len(udpRelaySem))
	}

	// Closing ctrlA must reclaim only A while B keeps working.
	_ = ctrlA.Close()
	waitLifecycle(t, "ctrlA closure should leave ctrlB relay active", func() bool { return len(udpRelaySem) == 1 })

	dgB2 := socks5.NewDatagram(socks5.ATYPIPv4, []byte{8, 8, 4, 4}, []byte{0, 53}, []byte("pkt-b-2"))
	if _, err := udpB.Write(dgB2.Bytes()); err != nil {
		t.Fatal(err)
	}
	_ = udpB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := udpB.Read(buf)
	if err != nil {
		t.Fatalf("udpB follow-up read failed: %v", err)
	}
	reply, err := socks5.NewDatagramFromBytes(buf[:n])
	if err != nil || string(reply.Data) != "pkt-b-2" {
		t.Fatalf("unexpected udpB follow-up reply: err=%v data=%q", err, reply.Data)
	}

	_ = ctrlB.Close()
	waitLifecycle(t, "ctrlB closure did not release relay", func() bool { return len(udpRelaySem) == 0 })
}

func TestSOCKSUDPZeroSourceClosedBeforeUDP(t *testing.T) {
	s, addr, _ := startLoopbackSOCKS5Server(t)

	ctrl, _ := dialSOCKS5UDPAssociate(t, addr, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, 0)
	_ = ctrl.Close()

	waitLifecycle(t, "unclaimed pending zero-source association not cleaned up", func() bool {
		s.pendingMu.Lock()
		defer s.pendingMu.Unlock()
		return len(s.pendingUDP["127.0.0.1"]) == 0
	})

	if err := s.UDPHandle(s.server, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52001}, lifecycleDatagram(53)); err == nil {
		t.Fatal("expected UDPHandle to reject after unclaimed zero-source TCP control closed")
	}
}

func TestSOCKS5ServerShutdownReclaimsActiveZeroSourceRelays(t *testing.T) {
	s, addr, startErrCh := startLoopbackSOCKS5Server(t)
	socks5.DialUDP = func(string, string, string) (net.Conn, error) { return newSilentUDPConn(), nil }

	ctrl, relayAddr := dialSOCKS5UDPAssociate(t, addr, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, 0)
	defer func() { _ = ctrl.Close() }()

	udpConn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpConn.Close() }()

	dg := socks5.NewDatagram(socks5.ATYPIPv4, []byte{203, 0, 113, 1}, []byte{byte(443 >> 8), byte(443 & 0xff)}, []byte("silent-quic"))
	if _, err := udpConn.Write(dg.Bytes()); err != nil {
		t.Fatal(err)
	}
	waitLifecycle(t, "silent zero-source relay did not open", func() bool { return len(udpRelaySem) == 1 })

	if err := s.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case <-startErrCh:
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5Server.Start did not return after Shutdown")
	}
	waitLifecycle(t, "Shutdown did not reclaim silent relay", func() bool { return len(udpRelaySem) == 0 })
}
