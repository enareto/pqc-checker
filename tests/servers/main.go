// Local TLS test servers for PQC Checker.
//
//   https://localhost:8443/   post-quantum hybrid (X25519MLKEM768)
//   https://localhost:8444/   classic only (X25519)
//   https://localhost:8445/   post-quantum page embedding a classic iframe + image from 127.0.0.1:8444
//   https://localhost:8446/   post-quantum, but the chain has an ECDSA P-256 intermediate CA
//   http://localhost:8080/    301 redirect to https://127.0.0.1:8443/ (different host)
//
// Certificates come from a throwaway test CA (root P-384). Ports 8443-8445
// chain through a P-384 intermediate; 8446 through a P-256 one, which Chrome
// plans to distrust from March 15, 2027. Each server sends leaf, intermediate
// and root, so the browser (run with --ignore-certificate-errors) sees the
// whole chain.
//
// Run: cd tests && go run ./servers   (Go 1.24+; certs are regenerated each run)
package main

import (
	"crypto"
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

type issued struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

// issue creates a certificate for a new key on curve, signed by parent
// (self-signed when parent is nil).
func issue(curve elliptic.Curve, name string, isCA bool, parent *issued) issued {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.DNSNames = []string{"localhost", "pq-site.test", "classic-site.test", "p256-ca-site.test"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signer, signerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		log.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return issued{cert, der, key}
}

// chain returns a TLS certificate for a new leaf issued by inter, sent with
// the intermediate and root.
func chain(inter, root issued) tls.Certificate {
	leaf := issue(elliptic.P384(), "localhost", false, &inter)
	return tls.Certificate{Certificate: [][]byte{leaf.der, inter.der, root.der}, PrivateKey: leaf.key}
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
	root := issue(elliptic.P384(), "PQC Checker Test Root", true, nil)
	p384CA := issue(elliptic.P384(), "PQC Checker Test CA 1", true, &root)
	p256CA := issue(elliptic.P256(), "PQC Checker Test CA 2", true, &root)
	good, flagged := chain(p384CA, root), chain(p256CA, root)

	pq := []tls.CurveID{tls.X25519MLKEM768}
	classic := []tls.CurveID{tls.X25519}

	go serveTLS(":8443", pq, html("<h1>post-quantum</h1>"), good)
	go serveTLS(":8444", classic, html("<h1>classic</h1>"), good)
	go serveTLS(":8445", pq, html(`<h1>parent</h1><iframe src="https://127.0.0.1:8444/"></iframe><img src="https://127.0.0.1:8444/x.png">`), good)
	go serveTLS(":8446", pq, html("<h1>post-quantum, P-256 CA</h1>"), flagged)
	go func() {
		log.Fatal(http.ListenAndServe(":8080", http.RedirectHandler("https://127.0.0.1:8443/", http.StatusMovedPermanently)))
	}()
	log.Println("test servers on :8443 (PQ), :8444 (classic), :8445 (iframe), :8446 (PQ, P-256 CA), :8080 (redirect)")
	select {}
}
