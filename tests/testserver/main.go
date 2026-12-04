// Local TLS servers for testing quantumcheck.py without the internet.
//
//	go run . -addr 127.0.0.1:8443 -mode pq       // X25519MLKEM768 on (Go 1.24+ default)
//	go run . -addr 127.0.0.1:8444 -mode classic  // TLS 1.3, classic key exchange only
//	go run . -addr 127.0.0.1:8445 -mode tls12    // TLS 1.2 only
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"log"
	"math/big"
	"net/http"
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

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	mode := flag.String("mode", "pq", "pq | classic | tls12")
	flag.Parse()
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned()}}
	switch *mode {
	case "classic":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	case "tls12":
		cfg.MaxVersion = tls.VersionTLS12
	}
	srv := &http.Server{Addr: *addr, TLSConfig: cfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "testserver-"+*mode)
		w.Write([]byte("ok\n"))
	})}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
