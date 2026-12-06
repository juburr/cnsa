package cnsa_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"
)

// serverName is the DNS name in every test leaf certificate.
const serverName = "cnsa.test"

// hasMLDSA reports whether this build of the standard library implements
// ML-DSA. It does not when built with GOFIPS140=v1.0.0.
var hasMLDSA = sync.OnceValue(func() bool {
	_, err := mldsa.GenerateKey(mldsa.MLDSA87())
	return err == nil
})

func needMLDSA(t *testing.T) {
	t.Helper()
	if !hasMLDSA() {
		t.Skip("ML-DSA is not available in this build")
	}
}

type keyKind int

const (
	p384 keyKind = iota
	p256
	rsa3072
	rsa2048
	ed25519Key
	mldsa87
	mldsa65
)

// RSA keys are slow to generate, so every test shares one of each size.
var (
	sharedRSA3072 = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 3072) })
	sharedRSA2048 = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
)

func newKey(t *testing.T, kind keyKind) crypto.Signer {
	t.Helper()
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case p384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case p256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case rsa3072:
		key, err = sharedRSA3072()
	case rsa2048:
		key, err = sharedRSA2048()
	case ed25519Key:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case mldsa87:
		needMLDSA(t)
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	case mldsa65:
		needMLDSA(t)
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	default:
		t.Fatalf("unknown key kind %d", kind)
	}
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	return key
}

// An authority is a certificate that can issue others.
type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
	// chain holds the DER encoding of this certificate and of every
	// intermediate above it, but not the root.
	chain [][]byte
}

var serial = struct {
	sync.Mutex
	n int64
}{}

func nextSerial() *big.Int {
	serial.Lock()
	defer serial.Unlock()
	serial.n++
	return big.NewInt(serial.n)
}

func issue(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer, sigAlg x509.SignatureAlgorithm) (*x509.Certificate, []byte) {
	t.Helper()
	tmpl.SerialNumber = nextSerial()
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	tmpl.SignatureAlgorithm = sigAlg
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("creating certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	return cert, der
}

func caTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

// newRoot returns a self-signed root. A zero sigAlg selects the default
// algorithm for the key, as it does for the other constructors.
func newRoot(t *testing.T, kind keyKind, sigAlg x509.SignatureAlgorithm) *authority {
	t.Helper()
	key := newKey(t, kind)
	cert, _ := issue(t, caTemplate("root"), nil, key.Public(), key, sigAlg)
	return &authority{cert: cert, key: key}
}

// intermediate returns a CA certificate signed by a.
func (a *authority) intermediate(t *testing.T, kind keyKind, sigAlg x509.SignatureAlgorithm) *authority {
	t.Helper()
	key := newKey(t, kind)
	cert, der := issue(t, caTemplate("intermediate"), a.cert, key.Public(), a.key, sigAlg)
	return &authority{cert: cert, key: key, chain: append([][]byte{der}, a.chain...)}
}

// leaf returns a certificate signed by a that is valid for TLS servers and
// clients, together with the intermediates above it.
func (a *authority) leaf(t *testing.T, kind keyKind, sigAlg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	key := newKey(t, kind)
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf"},
		DNSNames:    []string{serverName},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	cert, der := issue(t, tmpl, a.cert, key.Public(), a.key, sigAlg)
	return tls.Certificate{
		Certificate: append([][]byte{der}, a.chain...),
		PrivateKey:  key,
		Leaf:        cert,
	}
}

// pool returns a certificate pool that holds only a.
func (a *authority) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	return pool
}
