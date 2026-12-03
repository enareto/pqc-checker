// Local TLS test servers for PQC Checker.
//
//   https://localhost:8443/   post-quantum hybrid (X25519MLKEM768)
//   https://localhost:8444/   classic only (X25519)
//   https://localhost:8445/   post-quantum page embedding a classic iframe + image from 127.0.0.1:8444
//   http://localhost:8080/    301 redirect to https://127.0.0.1:8443/ (different host)
//
// Run: cd tests && go run ./servers   (Go 1.24+; uses a throwaway self-signed cert)
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"net"
	"net/http"
	"time"
)

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serveTLS(addr string, curves []tls.CurveID, h http.Handler, cert tls.Certificate) {
	srv := &http.Server{
		Addr:    addr,
		Handler: h,
		TLSConfig: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: curves,
		},
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func html(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<!DOCTYPE html><title>test</title>" + body))
	}
}

func main() {
	cert := selfSigned()
	pq := []tls.CurveID{tls.X25519MLKEM768}
	classic := []tls.CurveID{tls.X25519}

	go serveTLS(":8443", pq, html("<h1>post-quantum</h1>"), cert)
	go serveTLS(":8444", classic, html("<h1>classic</h1>"), cert)
	go serveTLS(":8445", pq, html(`<h1>parent</h1><iframe src="https://127.0.0.1:8444/"></iframe><img src="https://127.0.0.1:8444/x.png">`), cert)
	go func() {
		log.Fatal(http.ListenAndServe(":8080", http.RedirectHandler("https://127.0.0.1:8443/", http.StatusMovedPermanently)))
	}()
	log.Println("test servers on :8443 (PQ), :8444 (classic), :8445 (iframe), :8080 (redirect)")
	select {}
}
