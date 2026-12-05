// Command mldsa-certs writes an ML-DSA-87 certificate authority and a server
// certificate for localhost, for trying the PostQuantum profile with the TLS
// examples. The certificates are for demonstration only.
package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func main() {
	dir := flag.String("dir", ".", "directory to write ca.crt, server.crt and server.key to")
	flag.Parse()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		// Builds against v1.0.0 of the Go Cryptographic Module end up here.
		log.Fatalf("generating the authority key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example ML-DSA-87 CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		log.Fatalf("creating the authority certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		log.Fatal(err)
	}

	serverKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		log.Fatalf("generating the server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, serverKey.Public(), caKey)
	if err != nil {
		log.Fatalf("creating the server certificate: %v", err)
	}

	writePEM(filepath.Join(*dir, "ca.crt"), "CERTIFICATE", caDER, 0o644)
	writePEM(filepath.Join(*dir, "server.crt"), "CERTIFICATE", serverDER, 0o644)
	writePEM(filepath.Join(*dir, "server.key"), "PRIVATE KEY", marshalKey(serverKey), 0o600)
}

func marshalKey(key crypto.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		log.Fatalf("encoding the server key: %v", err)
	}
	return der
}

func writePEM(file, blockType string, der []byte, mode os.FileMode) {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(file, data, mode); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %s", file)
}
