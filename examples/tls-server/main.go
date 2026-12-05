// Command tls-server is an HTTPS server restricted to the CNSA suite.
//
// The directive below enables FIPS 140-3 mode with the cryptographic module
// in the Go tree, which is convenient for a demonstration. Production builds
// select a validated module with GOFIPS140 instead; see the README.
//
//go:debug fips140=on
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/juburr/cnsa"
)

func main() {
	addr := flag.String("addr", "localhost:8443", "address to listen on")
	certFile := flag.String("cert", "server.crt", "PEM file with the server certificate and its intermediates")
	keyFile := flag.String("key", "server.key", "PEM file with the server private key")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("loading the certificate: %v", err)
	}

	// TLSConfig fails here, at startup, if the certificate does not meet the
	// profile or if FIPS 140-3 mode is off.
	cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s, %s, key exchange %v\n",
			tls.VersionName(r.TLS.Version), tls.CipherSuiteName(r.TLS.CipherSuite), r.TLS.CurveID)
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		TLSConfig:         cfg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on https://%s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
