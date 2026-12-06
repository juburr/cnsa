// Command mldsa-certs writes an ML-DSA-87 certificate authority and a server
// certificate for localhost, for trying the PostQuantum profile with the TLS
// examples. The certificates are for demonstration only.
package main

import (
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

	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		log.Fatalf("encoding the server key: %v", err)
	}

	files := []struct {
		name, blockType string
		der             []byte
		mode            os.FileMode
	}{
		{"ca.crt", "CERTIFICATE", caDER, 0o644},
		{"server.crt", "CERTIFICATE", serverDER, 0o644},
		{"server.key", "PRIVATE KEY", serverKeyDER, 0o600},
	}
	for _, f := range files {
		file := filepath.Join(*dir, f.name)
		if err := writePEM(file, f.blockType, f.der, f.mode); err != nil {
			log.Fatalf("writing %s: %v", file, err)
		}
		log.Printf("wrote %s", file)
	}
}

// writePEM replaces file with a PEM block. It writes to a new file that only
// the owner can read and then renames it into place. Writing to an existing
// file would keep that file's permissions, so a private key could end up
// readable by others, and would follow a symbolic link left at that name.
func writePEM(file, blockType string, der []byte, mode os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err := pem.Encode(tmp, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
