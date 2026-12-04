// Local TLS servers for testing quantumcheck.py without the internet.
//
//	go run . -addr 127.0.0.1:8443 -mode pq       // X25519MLKEM768 on (Go 1.24+ default)
//	go run . -addr 127.0.0.1:8444 -mode classic  // TLS 1.3, classic key exchange only
//	go run . -addr 127.0.0.1:8445 -mode tls12    // TLS 1.2 only
//	go run . -addr 127.0.0.1:8446 -mode weak     // TLS 1.0-1.3, CBC/RSA ciphers, RSA cert expiring soon,
//	                                             // no security headers (plus plain HTTP on -http, no redirect)
//	go run . -addr 127.0.0.1:2525 -mode smtp     // SMTP with STARTTLS (classic TLS 1.3)
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// weakCert returns a leaf signed by a throwaway test CA, and writes the CA
// certificate (PEM) to caFile so clients can be told to trust it.
func weakCert(caFile string) tls.Certificate {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"Test CA"}},
		NotBefore:             time.Now().Add(-365 * 24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	if caFile != "" {
		os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		Issuer:       ca.Subject,
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "sharmadental.example", Organization: []string{"Test Server"}},
		DNSNames:     []string{"sharmadental.example", "www.sharmadental.example"},
		NotBefore:    time.Now().Add(-70 * 24 * time.Hour),
		NotAfter:     time.Now().Add(19 * 24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
}

func smtp(addr string, cfg *tls.Config) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			r := bufio.NewReader(c)
			c.Write([]byte("220 mx.test ESMTP\r\n"))
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				cmd := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(cmd, "EHLO"):
					c.Write([]byte("250-mx.test\r\n250-SIZE 10240000\r\n250 STARTTLS\r\n"))
				case cmd == "STARTTLS":
					c.Write([]byte("220 Ready to start TLS\r\n"))
					t := tls.Server(c, cfg)
					t.Handshake()
					return
				default:
					c.Write([]byte("250 OK\r\n"))
				}
			}
		}(c)
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	mode := flag.String("mode", "pq", "pq | classic | tls12 | weak | smtp")
	httpAddr := flag.String("http", "", "also serve plain HTTP here (weak mode)")
	caFile := flag.String("cafile", "", "write the test CA certificate here (weak mode)")
	flag.Parse()
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned()}}
	switch *mode {
	case "classic":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	case "tls12":
		cfg.MaxVersion = tls.VersionTLS12
	case "weak":
		cfg.Certificates = []tls.Certificate{weakCert(*caFile)}
		cfg.MinVersion = tls.VersionTLS10
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		cfg.CipherSuites = []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		}
		if *httpAddr != "" {
			go http.ListenAndServe(*httpAddr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("plain http, no redirect\n"))
			}))
		}
	case "smtp":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		smtp(*addr, cfg)
		return
	}
	srv := &http.Server{Addr: *addr, TLSConfig: cfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *mode == "weak" {
			w.Header().Set("Server", "nginx/1.18.0 (Ubuntu)")
			w.Header().Set("X-Powered-By", "PHP/7.4.3")
		} else {
			w.Header().Set("Server", "testserver-"+*mode)
		}
		w.Write([]byte("ok\n"))
	})}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
