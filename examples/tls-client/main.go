// Command tls-client fetches a URL over TLS restricted to the CNSA suite and
// prints what was negotiated.
//
// The directive below enables FIPS 140-3 mode with the cryptographic module
// in the Go tree, which is convenient for a demonstration. Production builds
// select a validated module with GOFIPS140 instead; see the README.
//
//go:debug fips140=on
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/juburr/cnsa"
)

func main() {
	url := flag.String("url", "https://localhost:8443/", "URL to fetch")
	caFile := flag.String("ca", "ca.crt", "PEM file with the certificate authorities to trust")
	flag.Parse()

	pem, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatalf("reading the certificate authorities: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatalf("no certificates found in %s", *caFile)
	}

	cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{RootCAs: roots})
	if err != nil {
		log.Fatal(err)
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: cfg},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get(*url)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()

	fmt.Printf("%s, %s, key exchange %v\n",
		tls.VersionName(resp.TLS.Version), tls.CipherSuiteName(resp.TLS.CipherSuite), resp.TLS.CurveID)
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		log.Fatal(err)
	}
}
