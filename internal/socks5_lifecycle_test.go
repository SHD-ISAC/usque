package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/txthinking/socks5"
)

// silentPacketConn simulates a remote UDP peer that never replies. Control
// association closure and Shutdown must still close it even when UDPTimeout=0.
type silentPacketConn struct {
	closed      chan struct{}
	once        sync.Once
	writes      atomic.Int64
	readEntered chan struct{}
	readOnce    sync.Once
}

func newSilentPacketConn() *silentPacketConn {
	return &silentPacketConn{closed: make(chan struct{}), readEntered: make(chan struct{})}
}

func (c *silentPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.readOnce.Do(func() { close(c.readEntered) })
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *silentPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writes.Add(1)
	return len(p), nil
}

func (c *silentPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *silentPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

func (c *silentPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *silentPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *silentPacketConn) SetWriteDeadline(time.Time) error { return nil }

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

func registeredCount(s *SOCKS5Server) int {
	s.udp.mu.Lock()
	defer s.udp.mu.Unlock()
	total := 0
	for _, list := range s.udp.byIP {
		total += len(list)
	}
	return total
}

func startLifecycleLoopbackServer(t *testing.T, listenUDP func(context.Context, string) (net.PacketConn, error)) (*SOCKS5Server, string, <-chan error) {
	t.Helper()
	origTCP := socks5.DialTCP
	t.Cleanup(func() { socks5.DialTCP = origTCP })

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	s, err := NewSOCKS5Server(SOCKS5Config{
		Addr:       addr,
		UDPTimeout: 0,
		Logger:     log.New(io.Discard, "", 0),
		DialTCP:    func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") },
		ListenUDP:  listenUDP,
	})
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- s.Start() }()

	waitLifecycle(t, "server did not bind UDP listener", func() bool {
		s.lnMu.Lock()
		defer s.lnMu.Unlock()
		return s.tcp != nil && s.udpConn != nil
	})
	t.Cleanup(func() { _ = s.Shutdown() })
	return s, addr, errCh
}

func dialLoopbackZeroSourceAssociate(t *testing.T, serverAddr string, network string, dstIP net.IP) (net.Conn, *net.UDPAddr) {
	t.Helper()
	tcpConn, err := net.Dial(network, serverAddr)
	if err != nil {
		t.Fatalf("dial %s %s: %v", network, serverAddr, err)
	}
	_ = tcpConn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := tcpConn.Write([]byte{socks5.Ver, 1, socks5.MethodNone}); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(tcpConn, methodReply); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	if methodReply[1] != socks5.MethodNone {
		_ = tcpConn.Close()
		t.Fatalf("unexpected SOCKS5 method %d", methodReply[1])
	}

	atyp := byte(socks5.ATYPIPv4)
	if len(dstIP) == net.IPv6len {
		atyp = socks5.ATYPIPv6
	}
	req := socks5.NewRequest(socks5.CmdUDP, atyp, dstIP, []byte{0, 0})
	if _, err := req.WriteTo(tcpConn); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(tcpConn, hdr); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	if hdr[1] != socks5.RepSuccess {
		_ = tcpConn.Close()
		t.Fatalf("UDP ASSOCIATE rejected with rep=%d", hdr[1])
	}
	addrLen := net.IPv4len
	if hdr[3] == socks5.ATYPIPv6 {
		addrLen = net.IPv6len
	}
	addrBuf := make([]byte, addrLen+2)
	if _, err := io.ReadFull(tcpConn, addrBuf); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	_ = tcpConn.SetDeadline(time.Time{})

	port := int(binary.BigEndian.Uint16(addrBuf[addrLen:]))
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", portItoa(port)))
	if err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	return tcpConn, udpAddr
}

func portItoa(port int) string {
	var buf [8]byte
	i := len(buf)
	for port > 0 || i == len(buf) {
		i--
		buf[i] = byte('0' + port%10)
		port /= 10
	}
	return string(buf[i:])
}

func TestSOCKSUDPAssociationCloseReclaimsSilentRelays(t *testing.T) {
	silent := newSilentPacketConn()
	var opens atomic.Int64
	s, addr, _ := startLifecycleLoopbackServer(t, func(context.Context, string) (net.PacketConn, error) {
		opens.Add(1)
		return silent, nil
	})

	ctrl, relayAddr := dialLoopbackZeroSourceAssociate(t, addr, "tcp4", net.IPv4zero.To4())
	udpCli, err := net.DialUDP("udp4", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpCli.Close() }()

	frame := socks5.NewDatagram(socks5.ATYPIPv4, []byte{203, 0, 113, 1}, []byte{0x01, 0xbb}, []byte("client-initial"))
	if _, err := udpCli.Write(frame.Bytes()); err != nil {
		t.Fatal(err)
	}
	waitLifecycle(t, "silent upstream relay was never started", func() bool {
		return silent.writes.Load() == 1
	})
	<-silent.readEntered

	if opens.Load() != 1 || registeredCount(s) != 1 {
		t.Fatalf("unexpected open/registry state: opens=%d registered=%d", opens.Load(), registeredCount(s))
	}

	_ = ctrl.Close()

	select {
	case <-silent.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("silent upstream relay stayed open after control connection close")
	}
	waitLifecycle(t, "association was not removed from registry after close", func() bool {
		return registeredCount(s) == 0
	})
}

func TestSOCKS5ServerShutdownReclaimsActiveZeroSourceRelays(t *testing.T) {
	var created []*silentPacketConn
	var mu sync.Mutex
	s, addr, errCh := startLifecycleLoopbackServer(t, func(context.Context, string) (net.PacketConn, error) {
		c := newSilentPacketConn()
		mu.Lock()
		created = append(created, c)
		mu.Unlock()
		return c, nil
	})

	ctrl4, relay4 := dialLoopbackZeroSourceAssociate(t, addr, "tcp4", net.IPv4zero.To4())
	defer func() { _ = ctrl4.Close() }()
	ctrl6, relay6 := dialLoopbackZeroSourceAssociate(t, addr, "tcp4", net.IPv6zero)
	defer func() { _ = ctrl6.Close() }()

	u4, err := net.DialUDP("udp4", nil, relay4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u4.Close() }()
	u6, err := net.DialUDP("udp4", nil, relay6)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u6.Close() }()

	f4 := socks5.NewDatagram(socks5.ATYPIPv4, []byte{203, 0, 113, 10}, []byte{0x01, 0xbb}, []byte("v4"))
	f6 := socks5.NewDatagram(socks5.ATYPIPv6, net.ParseIP("2001:db8::10").To16(), []byte{0x01, 0xbb}, []byte("v6"))
	if _, err := u4.Write(f4.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := u6.Write(f6.Bytes()); err != nil {
		t.Fatal(err)
	}

	waitLifecycle(t, "both silent upstream relays were not started", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(created) == 2 && created[0].writes.Load() == 1 && created[1].writes.Load() == 1
	})
	for _, c := range created {
		<-c.readEntered
	}
	if got := registeredCount(s); got != 2 {
		t.Fatalf("expected 2 registered associations before Shutdown, got %d", got)
	}

	if err := s.Shutdown(); err != nil {
		t.Fatalf("Shutdown returned error: %v", err)
	}

	for i, c := range created {
		select {
		case <-c.closed:
		case <-time.After(time.Second):
			t.Fatalf("relay %d was not closed immediately by Shutdown", i)
		}
	}
	waitLifecycle(t, "associations were not reclaimed after Shutdown", func() bool {
		return registeredCount(s) == 0
	})

	// RunnerGroup.Wait() itself sleeps 3s before returning after listeners close
	// and serializes Start/Stop errors as JSON rather than wrapping net.ErrClosed.
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), net.ErrClosed.Error()) {
			t.Fatalf("Start returned unexpected error after Shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after Shutdown")
	}
}

func TestSOCKS5ServerStartAfterShutdownReturnsErrClosed(t *testing.T) {
	origTCP := socks5.DialTCP
	t.Cleanup(func() { socks5.DialTCP = origTCP })

	s, err := NewSOCKS5Server(SOCKS5Config{
		Addr:    "127.0.0.1:0",
		TCPOnly: true,
		Logger:  log.New(io.Discard, "", 0),
		DialTCP: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(); err != nil {
		t.Fatalf("Shutdown returned error: %v", err)
	}
	if err := s.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start after Shutdown = %v, want net.ErrClosed", err)
	}
}

func TestSOCKSUDPZeroSourceAddrPort(t *testing.T) {
	// Ensure addrPortOf strips IPv4-mapped IPv6 addresses consistently for registry lookup.
	mapped := netip.MustParseAddr("::ffff:127.0.0.1")
	got, ok := addrPortOf(&net.UDPAddr{IP: mapped.AsSlice(), Port: 12345})
	if !ok || got.Addr() != netip.MustParseAddr("127.0.0.1") || got.Port() != 12345 {
		t.Fatalf("addrPortOf(%v) = (%v, %v), want 127.0.0.1:12345", mapped, got, ok)
	}
}
