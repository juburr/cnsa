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

	"github.com/juburr/cnsa/v2"
)

func main() {
	addr := flag.String("addr", "localhost:8443", "address to listen on")
	certFile := flag.String("cert", "server.crt", "PEM file with the server certificate and its intermediates")
	keyFile := flag.String("key", "server.key", "PEM file with the server private key")
	profileName := flag.String("profile", "transitional", "transitional or post-quantum")
	flag.Parse()

	profile, err := parseProfile(*profileName)
	if err != nil {
		log.Fatal(err)
	}

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("loading the certificate: %v", err)
	}

	// TLSConfig fails here, at startup, if the certificate does not meet the
	// profile or if FIPS 140-3 mode is off.
	cfg, err := profile.TLSConfig(&tls.Config{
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
	log.Printf("listening on https://%s with the %v profile", *addr, profile)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// parseProfile maps the -profile flag to a profile.
func parseProfile(name string) (cnsa.Profile, error) {
	switch name {
	case "transitional":
		return cnsa.Transitional, nil
	case "post-quantum":
		return cnsa.PostQuantum, nil
	default:
		return 0, fmt.Errorf("unknown profile %q: use transitional or post-quantum", name)
	}
}
