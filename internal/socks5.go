package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/txthinking/runnergroup"
	"github.com/txthinking/socks5"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// SOCKS5Config holds listen address, auth, tunnel dialers, and timeouts for [SOCKS5Server].
type SOCKS5Config struct {
	Addr       string
	Username   string
	Password   string
	Resolver   *TunnelDNSResolver
	TunNet     *netstack.Net
	DialTCP    func(ctx context.Context, network, address string) (net.Conn, error)
	TCPOnly    bool
	TCPTimeout time.Duration // 0 = no deadline on TCP CONNECT relay
	UDPTimeout time.Duration // 0 = no deadline on remote UDP reads
	Logger     *log.Logger
}

type pendingUDPAssociation struct {
	ch  chan byte
	src string
}

// SOCKS5Server wraps txthinking/socks5; DialTCP/DialUDP are package globals (last NewSOCKS5Server wins).
type SOCKS5Server struct {
	cfg    SOCKS5Config
	server *socks5.Server
	// Serialize creation/retirement for one UDP source without a global dial
	// lock. A striped lock also bounds memory under untrusted source churn.
	udpSources [64]sync.Mutex

	pendingMu  sync.Mutex
	pendingUDP map[string][]*pendingUDPAssociation

	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
}

func (s *SOCKS5Server) udpSourceLock(src string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(src))
	return &s.udpSources[h.Sum32()%uint32(len(s.udpSources))]
}

// Closing the control TCP connection must wake silent UDP readers immediately,
// including when UDPTimeout is zero. Checking ch only before Read cannot do so.
func (s *SOCKS5Server) closeUDPAssociation(srv *socks5.Server, src string, ch chan byte) {
	lock := s.udpSourceLock(src)
	lock.Lock()
	var closing []net.Conn
	if current, ok := srv.AssociatedUDP.Get(src); ok && current == ch {
		srv.AssociatedUDP.Delete(src)
		for key, item := range srv.UDPExchanges.Items() {
			if ue, ok := item.Object.(*socks5.UDPExchange); ok && ue.ClientAddr.String() == src {
				srv.UDPExchanges.Delete(key)
				closing = append(closing, ue.RemoteConn)
			}
		}
	}
	close(ch)
	lock.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}

const maxPendingUDPAssociationsPerIP = 256

func normalizedClientIP(addr net.Addr) string {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	default:
		return ""
	}
	parsed, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}
	return parsed.Unmap().String()
}

func isZeroUDPAssociateRequest(r *socks5.Request) bool {
	if r == nil || len(r.DstPort) != 2 || binary.BigEndian.Uint16(r.DstPort) != 0 {
		return false
	}
	switch r.Atyp {
	case socks5.ATYPIPv4, socks5.ATYPIPv6:
		addr, ok := netip.AddrFromSlice(r.DstAddr)
		return ok && addr.Unmap().IsUnspecified()
	default:
		return false
	}
}

func (s *SOCKS5Server) addPendingUDPAssociation(clientIP string, assoc *pendingUDPAssociation) error {
	if clientIP == "" {
		return fmt.Errorf("missing client IP for zero-source UDP association")
	}
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if len(s.pendingUDP[clientIP]) >= maxPendingUDPAssociationsPerIP {
		return fmt.Errorf("too many pending zero-source UDP associations for %s", clientIP)
	}
	s.pendingUDP[clientIP] = append(s.pendingUDP[clientIP], assoc)
	return nil
}

// removePendingUDPAssociation keeps lock ordering strictly pendingMu before
// udpSourceLock by releasing pendingMu prior to closing a claimed association.
func (s *SOCKS5Server) removePendingUDPAssociation(srv *socks5.Server, clientIP string, assoc *pendingUDPAssociation) {
	s.pendingMu.Lock()
	claimedSrc := assoc.src
	if claimedSrc == "" {
		queue := s.pendingUDP[clientIP]
		for i, candidate := range queue {
			if candidate == assoc {
				queue = append(queue[:i], queue[i+1:]...)
				break
			}
		}
		if len(queue) == 0 {
			delete(s.pendingUDP, clientIP)
		} else {
			s.pendingUDP[clientIP] = queue
		}
		close(assoc.ch)
		s.pendingMu.Unlock()
		return
	}
	s.pendingMu.Unlock()
	s.closeUDPAssociation(srv, claimedSrc, assoc.ch)
}

// Caller must hold s.udpSourceLock(src); lock order is udpSourceLock -> pendingMu.
func (s *SOCKS5Server) claimPendingUDPAssociation(srv *socks5.Server, addr *net.UDPAddr, src string) (chan byte, bool) {
	clientIP := normalizedClientIP(addr)
	if clientIP == "" {
		return nil, false
	}
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	queue := s.pendingUDP[clientIP]
	if len(queue) == 0 {
		return nil, false
	}
	assoc := queue[0]
	if len(queue) == 1 {
		delete(s.pendingUDP, clientIP)
	} else {
		s.pendingUDP[clientIP] = queue[1:]
	}
	assoc.src = src
	srv.AssociatedUDP.Set(src, assoc.ch, -1)
	return assoc.ch, true
}

func (s *SOCKS5Server) trackConn(c net.Conn) bool {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.closed {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *SOCKS5Server) untrackConn(c net.Conn) {
	s.connsMu.Lock()
	delete(s.conns, c)
	s.connsMu.Unlock()
}

// Shutdown stops accepting new SOCKS5 connections, closes active client
// connections so open UDP relays reclaim promptly, and shuts down listeners.
func (s *SOCKS5Server) Shutdown() error {
	if s == nil {
		return nil
	}
	s.connsMu.Lock()
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if s.server == nil {
		return nil
	}
	return s.server.Shutdown()
}

func NewSOCKS5Server(cfg SOCKS5Config) (*SOCKS5Server, error) {
	if cfg.DialTCP == nil {
		if cfg.Resolver == nil {
			return nil, errors.New("socks5: Resolver is required")
		}
		if cfg.TunNet == nil {
			return nil, errors.New("socks5: TunNet is required")
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}

	// BND.ADDR for UDP ASSOCIATE is set in TCPHandle via c.LocalAddr(), not here.
	srv, err := socks5.NewClassicServer(
		cfg.Addr,
		"",
		cfg.Username,
		cfg.Password,
		int(cfg.TCPTimeout/time.Second),
		int(cfg.UDPTimeout/time.Second),
	)
	if err != nil {
		return nil, err
	}

	s := &SOCKS5Server{
		cfg:        cfg,
		server:     srv,
		pendingUDP: make(map[string][]*pendingUDPAssociation),
		conns:      make(map[net.Conn]struct{}),
	}
	if cfg.TCPOnly {
		srv.SupportedCommands = []byte{socks5.CmdConnect}
	}
	srv.LimitUDP = !cfg.TCPOnly
	socks5.DialTCP = s.dialTCP
	if !cfg.TCPOnly {
		socks5.DialUDP = s.dialUDP
	}
	return s, nil
}

// udpReadBufPool avoids allocating 64 KiB per SOCKS5 UDP datagram. The stock
// txthinking ListenAndServe uses make([]byte, 65507) every ReadFromUDP, which
// drives heap growth proportional to DHT/uTP packet rate (statviz stays high
// until a full GC cycle, and can look like a leak under load).
var udpReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65507)
		return &b
	},
}

// udpWireBufPool holds SOCKS5 UDP encapsulation frames for replies to the client.
// socks5.Datagram.Bytes() allocates a fresh slice every call; that dominated heap
// under uTP/DHT when multiplied by packet rate.
var udpWireBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 65507)
		return &b
	},
}

var tcpRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Each SOCKS5 UDP datagram from the client is handled in a goroutine that must
// keep the pooled read buffer until UDPHandle returns. Without a bound, DHT/uTP
// packet rate creates unbounded concurrency and the pool grows one ~64 KiB buffer
// per in-flight handler (see heap: flat on udpReadBufPool.Get in listenAndServe).
const maxConcurrentUDPClientHandlers = 256

var udpClientHandleSem = make(chan struct{}, maxConcurrentUDPClientHandlers)

// Remote UDP relay goroutines (one per distinct client→dst flow) also pin a 64 KiB
// udpReadBufPool buffer. DHT opens many flows; cap relays so heap stays bounded.
const maxConcurrentUDPRelayHandlers = 256

var udpRelaySem = make(chan struct{}, maxConcurrentUDPRelayHandlers)

func (s *SOCKS5Server) Start() error {
	return s.listenAndServe()
}

// listenAndServe mirrors socks5.Server.ListenAndServe but the UDP relay uses
// udpReadBufPool. Datagrams reference the buffer until UDPHandle returns.
func (s *SOCKS5Server) listenAndServe() error {
	s.connsMu.Lock()
	closed := s.closed
	s.connsMu.Unlock()
	if closed {
		return net.ErrClosed
	}

	srv := s.server
	srv.Handle = socks5.Handler(s)

	addr, err := net.ResolveTCPAddr("tcp", srv.Addr)
	if err != nil {
		return err
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return err
	}
	srv.RunnerGroup.Add(&runnergroup.Runner{
		Start: func() error {
			for {
				c, err := l.AcceptTCP()
				if err != nil {
					return err
				}
				if !s.trackConn(c) {
					_ = c.Close()
					continue
				}
				go func(c *net.TCPConn) {
					defer func() {
						s.untrackConn(c)
						_ = c.Close()
					}()
					if err := srv.Negotiate(c); err != nil {
						logSOCKSError("negotiation", c.RemoteAddr(), err)
						return
					}
					r, err := srv.GetRequest(c)
					if err != nil {
						logSOCKSError("request parsing", c.RemoteAddr(), err)
						return
					}
					if err := srv.Handle.TCPHandle(srv, c, r); err != nil {
						log.Printf("SOCKS TCP handle from %s failed: %v", c.RemoteAddr(), err)
					}
				}(c)
			}
		},
		Stop: func() error {
			return l.Close()
		},
	})
	if s.cfg.TCPOnly {
		return srv.RunnerGroup.Wait()
	}

	addr1, err := net.ResolveUDPAddr("udp", srv.Addr)
	if err != nil {
		_ = l.Close()
		return err
	}
	srv.UDPConn, err = net.ListenUDP("udp", addr1)
	if err != nil {
		_ = l.Close()
		return err
	}
	srv.RunnerGroup.Add(&runnergroup.Runner{
		Start: func() error {
			for {
				bp := udpReadBufPool.Get().(*[]byte)
				buf := *bp
				n, addr, err := srv.UDPConn.ReadFromUDP(buf)
				if err != nil {
					udpReadBufPool.Put(bp)
					return err
				}
				udpClientHandleSem <- struct{}{}
				go func(addr *net.UDPAddr, bp *[]byte, n int) {
					defer func() {
						udpReadBufPool.Put(bp)
						<-udpClientHandleSem
					}()
					payload := (*bp)[:n]
					d, err := socks5.NewDatagramFromBytes(payload)
					if err != nil {
						log.Println(err)
						return
					}
					if d.Frag != 0x00 {
						return
					}
					if err := srv.Handle.UDPHandle(srv, addr, d); err != nil {
						log.Println(err)
					}
				}(addr, bp, n)
			}
		},
		Stop: func() error {
			return srv.UDPConn.Close()
		},
	})
	return srv.RunnerGroup.Wait()
}

func logSOCKSError(stage string, addr net.Addr, err error) {
	if errors.Is(err, io.EOF) {
		log.Printf("SOCKS client %s closed during %s", addr, stage)
		return
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		log.Printf("SOCKS client %s disconnected during %s: unexpected EOF", addr, stage)
		return
	}
	log.Printf("SOCKS client %s failed during %s: %v", addr, stage, err)
}

func (s *SOCKS5Server) dialTCP(network, _, raddr string) (net.Conn, error) {
	if s.cfg.DialTCP != nil {
		return s.cfg.DialTCP(context.Background(), network, raddr)
	}
	// Default (tunnel DNS): one netstack lookup + dial, same as the old things-go WithDial path.
	if s.cfg.Resolver.TunNet != nil {
		return s.cfg.TunNet.DialContext(context.Background(), network, raddr)
	}
	host, port, err := net.SplitHostPort(raddr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, err := net.ResolveTCPAddr(network, raddr)
		if err != nil {
			return nil, err
		}
		return s.cfg.TunNet.DialContextTCP(context.Background(), addr)
	}
	resIP, err := s.cfg.Resolver.Resolve(context.Background(), host)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveTCPAddr(network, net.JoinHostPort(resIP.String(), port))
	if err != nil {
		return nil, err
	}
	return s.cfg.TunNet.DialContextTCP(context.Background(), addr)
}

func (s *SOCKS5Server) dialUDP(network, laddr, raddr string) (net.Conn, error) {
	if s.cfg.Resolver.TunNet != nil {
		c, err := s.cfg.TunNet.DialContext(context.Background(), network, raddr)
		if err != nil {
			if strings.Contains(err.Error(), "port is in use") {
				return nil, &net.AddrError{Err: "address already in use", Addr: laddr}
			}
			return nil, err
		}
		return c, nil
	}
	host, port, err := net.SplitHostPort(raddr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, err := net.ResolveUDPAddr(network, raddr)
		if err != nil {
			return nil, err
		}
		return s.cfg.TunNet.DialUDP(nil, addr)
	}
	resIP, err := s.cfg.Resolver.Resolve(context.Background(), host)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr(network, net.JoinHostPort(resIP.String(), port))
	if err != nil {
		return nil, err
	}
	rc, err := s.cfg.TunNet.DialUDP(nil, addr)
	if err != nil {
		if strings.Contains(err.Error(), "port is in use") {
			return nil, &net.AddrError{Err: "address already in use", Addr: laddr}
		}
		return nil, err
	}
	return rc, nil
}

func (s *SOCKS5Server) TCPHandle(srv *socks5.Server, c *net.TCPConn, r *socks5.Request) error {
	switch r.Cmd {
	case socks5.CmdConnect:
		rc, err := r.Connect(c)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		s.relayTCP(c, rc, time.Duration(srv.TCPTimeout)*time.Second)
		return nil

	case socks5.CmdUDP:
		if isZeroUDPAssociateRequest(r) {
			if _, err := r.UDP(c, c.LocalAddr()); err != nil {
				return err
			}
			clientIP := normalizedClientIP(c.RemoteAddr())
			assoc := &pendingUDPAssociation{ch: make(chan byte)}
			if err := s.addPendingUDPAssociation(clientIP, assoc); err != nil {
				return err
			}
			defer s.removePendingUDPAssociation(srv, clientIP, assoc)
			_, _ = io.Copy(io.Discard, c)
			return nil
		}
		caddr, err := r.UDP(c, c.LocalAddr())
		if err != nil {
			return err
		}
		ch := make(chan byte)
		src := caddr.String()
		lock := s.udpSourceLock(src)
		lock.Lock()
		if _, exists := srv.AssociatedUDP.Get(src); exists {
			lock.Unlock()
			return fmt.Errorf("UDP source %s already has a control association", src)
		}
		srv.AssociatedUDP.Set(src, ch, -1)
		lock.Unlock()
		defer s.closeUDPAssociation(srv, src, ch)
		_, _ = io.Copy(io.Discard, c)
		return nil
	}

	return socks5.ErrUnsupportCmd
}

type closeWriter interface {
	CloseWrite() error
}

func (s *SOCKS5Server) relayTCP(a, b net.Conn, timeout time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	relay := func(dst, src net.Conn) {
		defer wg.Done()
		bp := tcpRelayBufPool.Get().(*[]byte)
		buf := *bp
		defer tcpRelayBufPool.Put(bp)
		for {
			if timeout > 0 {
				if err := src.SetReadDeadline(time.Now().Add(timeout)); err != nil {
					return
				}
			}
			n, err := src.Read(buf)
			if n > 0 {
				if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
					return
				}
			}
			if err != nil {
				if cw, ok := dst.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
				return
			}
		}
	}
	go relay(a, b)
	go relay(b, a)
	wg.Wait()
}

// UDPHandle is like txthinking DefaultHandle.UDPHandle but does not use srv.UDPSrc.
func (s *SOCKS5Server) UDPHandle(srv *socks5.Server, addr *net.UDPAddr, d *socks5.Datagram) error {
	src := addr.String()
	// The UDP listener starts one goroutine per datagram. Without serialization,
	// several Initial packets can all miss the cache, allocate duplicate relays,
	// overwrite each other and consume the bounded relay slots until timeout.
	lock := s.udpSourceLock(src)
	lock.Lock()
	defer lock.Unlock()
	var ch chan byte
	if srv.LimitUDP {
		any, ok := srv.AssociatedUDP.Get(src)
		if !ok {
			claimed, claimedOK := s.claimPendingUDPAssociation(srv, addr, src)
			if !claimedOK {
				return fmt.Errorf("udp address %s is not associated with tcp", src)
			}
			ch = claimed
		} else {
			ch = any.(chan byte)
		}
	}
	send := func(ue *socks5.UDPExchange, data []byte) error {
		select {
		case <-ch:
			return fmt.Errorf("udp address %s is not associated with tcp", src)
		default:
			_, err := ue.RemoteConn.Write(data)
			return err
		}
	}

	dst := d.Address()
	if iue, ok := srv.UDPExchanges.Get(src + dst); ok {
		return send(iue.(*socks5.UDPExchange), d.Data)
	}

	select {
	case udpRelaySem <- struct{}{}:
	default:
		return fmt.Errorf("too many active UDP relay exchanges")
	}

	rc, err := socks5.DialUDP("udp", "", dst)
	if err != nil {
		<-udpRelaySem
		return err
	}
	ue := &socks5.UDPExchange{
		ClientAddr: addr,
		RemoteConn: rc,
	}
	if err := send(ue, d.Data); err != nil {
		_ = ue.RemoteConn.Close()
		<-udpRelaySem
		return err
	}
	srv.UDPExchanges.Set(src+dst, ue, -1)

	go func(ue *socks5.UDPExchange, dst string) {
		defer func() {
			lock := s.udpSourceLock(ue.ClientAddr.String())
			lock.Lock()
			key := ue.ClientAddr.String() + dst
			if current, ok := srv.UDPExchanges.Get(key); ok && current == ue {
				srv.UDPExchanges.Delete(key)
			}
			lock.Unlock()
			_ = ue.RemoteConn.Close()
			<-udpRelaySem
		}()
		// A stack [65507]byte here escapes to the heap per goroutine (~64 KiB each);
		// with hundreds of DHT peers that dominates inuse_space.
		rbp := udpReadBufPool.Get().(*[]byte)
		b := *rbp
		defer udpReadBufPool.Put(rbp)
		for {
			select {
			case <-ch:
				return
			default:
				// Use full time.Duration (NewClassicServer only gets whole seconds).
				// int(cfg.UDPTimeout/time.Second) truncates e.g. 500ms to 0 → no deadline → stuck relays.
				if t := s.cfg.UDPTimeout; t > 0 {
					if err := ue.RemoteConn.SetReadDeadline(time.Now().Add(t)); err != nil {
						s.cfg.Logger.Printf("set read deadline on %s: %v", dst, err)
						return
					}
				}
				n, err := ue.RemoteConn.Read(b)
				if err != nil {
					return
				}
				a, haddr, hport, err := socks5.ParseAddress(dst)
				if err != nil {
					s.cfg.Logger.Printf("parse address %s: %v", dst, err)
					return
				}
				if a == socks5.ATYPDomain {
					haddr = haddr[1:]
				}
				dg := socks5.NewDatagram(a, haddr, hport, b[:n])
				wp := udpWireBufPool.Get().(*[]byte)
				w := (*wp)[:0]
				w = append(w, dg.Rsv...)
				w = append(w, dg.Frag)
				w = append(w, dg.Atyp)
				w = append(w, dg.DstAddr...)
				w = append(w, dg.DstPort...)
				w = append(w, dg.Data...)
				_, err = srv.UDPConn.WriteToUDP(w, ue.ClientAddr)
				*wp = w
				udpWireBufPool.Put(wp)
				if err != nil {
					return
				}
			}
		}
	}(ue, dst)

	return nil
}
