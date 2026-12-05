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
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/juburr/cnsa/v2"
)

func main() {
	rawURL := flag.String("url", "https://localhost:8443/", "https URL to fetch")
	caFile := flag.String("ca", "ca.crt", "PEM file with the certificate authorities to trust")
	profileName := flag.String("profile", "transitional", "transitional or post-quantum")
	flag.Parse()

	profile, err := parseProfile(*profileName)
	if err != nil {
		log.Fatal(err)
	}

	// Nothing in the TLS configuration applies to a plain HTTP request, so
	// only https URLs are fetched.
	target, err := url.Parse(*rawURL)
	if err != nil {
		log.Fatal(err)
	}
	if target.Scheme != "https" {
		log.Fatalf("%s is not an https URL", target)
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
		// The server may redirect anywhere, including to plain HTTP, which
		// the TLS configuration has no say over.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing the redirect to %s, which is not an https URL", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
	resp, err := client.Get(target.String())
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil {
		log.Fatal("the response did not arrive over TLS")
	}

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
