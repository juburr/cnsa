package cnsa_test

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"net/http"
	"os"

	"github.com/juburr/cnsa/v2"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func ExampleProfile_TLSConfig_server() {
	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: ":8443", TLSConfig: cfg}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// The PostQuantum profile needs an ML-DSA-87 certificate chain and a peer
// that offers ML-KEM-1024.
func ExampleProfile_TLSConfig_postQuantum() {
	cert, err := tls.LoadX509KeyPair("mldsa87.crt", "mldsa87.key")
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := cnsa.PostQuantum.TLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: ":8443", TLSConfig: cfg}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func ExampleProfile_TLSConfig_client() {
	pem, err := os.ReadFile("ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)

	cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{RootCAs: roots})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := client.Get("https://example.com/")
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
}

func ExampleProfile_SSHClientConfig() {
	pem, err := os.ReadFile("id_ecdsa")
	if err != nil {
		log.Fatal(err)
	}
	key, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		log.Fatal(err)
	}
	// SSHSigner checks the key and pins an RSA key to SHA-512 signatures.
	signer, err := cnsa.Transitional.SSHSigner(key)
	if err != nil {
		log.Fatal(err)
	}
	verifyHostKey, err := knownhosts.New("known_hosts")
	if err != nil {
		log.Fatal(err)
	}

	cfg, err := cnsa.Transitional.SSHClientConfig("alice", verifyHostKey, ssh.PublicKeys(signer))
	if err != nil {
		log.Fatal(err)
	}
	client, err := ssh.Dial("tcp", "host.example.com:22", cfg)
	if err != nil {
		log.Fatal(err)
	}
	client.Close()
}
