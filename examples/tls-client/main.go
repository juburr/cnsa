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
	profileName := flag.String("profile", "transitional", "transitional or post-quantum")
	flag.Parse()

	profile, err := parseProfile(*profileName)
	if err != nil {
		log.Fatal(err)
	}

	pem, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatalf("reading the certificate authorities: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatalf("no certificates found in %s", *caFile)
	}

	cfg, err := profile.TLSConfig(&tls.Config{RootCAs: roots})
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
