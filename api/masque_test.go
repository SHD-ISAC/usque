package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func selfSignedTLSConfigForTest(t *testing.T, nextProtos []string) (*tls.Config, *ecdsa.PublicKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "consumer-masque.cloudflareclient.com"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
		NextProtos: nextProtos,
	}, &priv.PublicKey
}

func TestNewHTTP2ClientClosesConnectionWhenDisableKeepAlives(t *testing.T) {
	srvTLS, pub := selfSignedTLSConfigForTest(t, []string{"h2"})
	var openConns atomic.Int64
	closed := make(chan struct{}, 4)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = srvTLS
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			openConns.Add(1)
		case http.StateClosed:
			openConns.Add(-1)
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	srv.StartTLS()
	defer srv.Close()

	baseTLS := &tls.Config{
		ServerName:         "consumer-masque.cloudflareclient.com",
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			_ = pub
			_ = cert
			return nil
		},
	}

	endpoint := srv.Listener.Addr().(*net.TCPAddr)
	client, closeH2, err := newHTTP2Client(baseTLS, endpoint, "https://consumer-masque.cloudflareclient.com/")
	if err != nil {
		t.Fatalf("newHTTP2Client: %v", err)
	}
	defer closeH2()

	resp, err := client.Get("https://consumer-masque.cloudflareclient.com/test")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	_ = resp.Body.Close()

	client.CloseIdleConnections()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("HTTP/2 server connection remained open (%d)", openConns.Load())
	}
}

func TestNewHTTP2ClientRejectsNonH2ALPN(t *testing.T) {
	srvTLS, _ := selfSignedTLSConfigForTest(t, []string{"http/1.1"})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	baseTLS := &tls.Config{
		ServerName:         "consumer-masque.cloudflareclient.com",
		InsecureSkipVerify: true,
	}
	endpoint := srv.Listener.Addr().(*net.TCPAddr)
	client, closeH2, err := newHTTP2Client(baseTLS, endpoint, "https://consumer-masque.cloudflareclient.com/")
	if err != nil {
		t.Fatalf("newHTTP2Client: %v", err)
	}
	defer closeH2()

	resp, err := client.Get("https://consumer-masque.cloudflareclient.com/test")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected HTTP/2 ALPN enforcement error against HTTP/1.1 server")
	}
}
