package cnsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// checkRSAPublicKey reports whether an RSA public key has the parameters that
// the CNSA 1.0 profiles permit. CNSA itself sets a minimum modulus of 3072
// bits, but RFC 9151 and RFC 9212 support exactly two sizes, and RFC 9212
// forbids accepting a signature from any other. The bounds on the exponent
// are those of RFC 8603; an int cannot reach its upper bound of 2^256.
func checkRSAPublicKey(pub *rsa.PublicKey) error {
	if pub == nil {
		return errors.New("RSA public key is nil")
	}
	bits := 0
	if pub.N != nil {
		bits = pub.N.BitLen()
	}
	if bits != 3072 && bits != 4096 {
		return fmt.Errorf("RSA modulus is %d bits, not 3072 or 4096", bits)
	}
	if pub.E <= 1<<16 || pub.E%2 == 0 {
		return fmt.Errorf("RSA public exponent is %d, not an odd number greater than 65536", pub.E)
	}
	return nil
}

// checkECDSAPublicKey reports whether an ECDSA public key is on P-384.
func checkECDSAPublicKey(pub *ecdsa.PublicKey) error {
	if pub == nil {
		return errors.New("ECDSA public key is nil")
	}
	if pub.Curve == elliptic.P384() {
		return nil
	}
	name := "an unknown curve"
	if pub.Curve != nil {
		name = "curve " + pub.Curve.Params().Name
	}
	return fmt.Errorf("ECDSA public key is on %s, not P-384", name)
}

// checkMLDSAPublicKey reports whether an ML-DSA public key is an ML-DSA-87
// key.
func checkMLDSAPublicKey(pub *mldsa.PublicKey) error {
	if pub == nil {
		return errors.New("ML-DSA public key is nil")
	}
	if !mldsaAvailable {
		// No such key can come out of a parser in this build, and its
		// methods panic.
		return errors.New("ML-DSA public key, which v1.0.0 of the Go Cryptographic Module does not support")
	}
	if params := pub.Parameters(); params != mldsa.MLDSA87() {
		return fmt.Errorf("ML-DSA public key is %v, not ML-DSA-87", params)
	}
	return nil
}

// CheckChain reports whether a verified certificate chain meets the profile.
//
// The chain is ordered as [x509.Certificate.Verify] and
// [tls.ConnectionState.VerifiedChains] order it: the leaf first and the trust
// anchor last. CheckChain does not verify the chain; it inspects the public
// key of every certificate and the algorithm that signed every certificate
// except the trust anchor, whose own signature nothing relies on.
//
// The certificates are expected to come from a parser such as
// [x509.ParseCertificate], as verified chains do. A nil certificate or public
// key is reported as an error, but a certificate assembled by hand around an
// incomplete key can make CheckChain panic, as it does the standard library.
func (p Profile) CheckChain(chain []*x509.Certificate) error {
	if err := p.check(); err != nil {
		return err
	}
	if len(chain) == 0 {
		return errors.New("cnsa: empty certificate chain")
	}
	for i, cert := range chain {
		if cert == nil {
			return fmt.Errorf("cnsa: certificate %d of the chain is nil", i)
		}
		if err := p.checkPublicKey(cert, i == 0); err != nil {
			return err
		}
		if i < len(chain)-1 {
			if err := p.checkSignatureAlgorithm(cert); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckTLSCertificate reports whether a certificate that this program is
// about to present meets the profile. It checks the leaf and every other
// certificate in cert.Certificate, including the algorithm that signed each
// of them.
//
// The encoded certificates are what crypto/tls sends, so they are parsed and
// checked; cert.Leaf is ignored.
func (p Profile) CheckTLSCertificate(cert *tls.Certificate) error {
	if err := p.check(); err != nil {
		return err
	}
	if cert == nil {
		return errors.New("cnsa: no certificate")
	}
	_, err := p.checkEncodedChain(cert.Certificate)
	return err
}

// checkEncodedChain parses a chain that this program is about to present,
// reports whether it meets the profile, and returns the parsed leaf.
func (p Profile) checkEncodedChain(chain [][]byte) (leaf *x509.Certificate, err error) {
	if len(chain) == 0 {
		return nil, errors.New("cnsa: no certificate")
	}
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("cnsa: parsing certificate %d of the chain: %w", i, err)
		}
		if err := p.checkPublicKey(c, i == 0); err != nil {
			return nil, err
		}
		if err := p.checkSignatureAlgorithm(c); err != nil {
			return nil, err
		}
		if i == 0 {
			leaf = c
		}
	}
	return leaf, nil
}

// checkPublicKey reports whether the public key of cert is acceptable. Leaf
// keys sign the TLS handshake; the keys of other certificates only sign
// certificates.
func (p Profile) checkPublicKey(cert *x509.Certificate, leaf bool) error {
	switch pub := cert.PublicKey.(type) {
	case *mldsa.PublicKey:
		if err := checkMLDSAPublicKey(pub); err != nil {
			return certErrorf(cert, "%v", err)
		}
		return nil
	case *ecdsa.PublicKey:
		if p == PostQuantum {
			return certErrorf(cert, "ECDSA public key is not allowed by the %v profile, which requires ML-DSA-87", p)
		}
		if err := checkECDSAPublicKey(pub); err != nil {
			return certErrorf(cert, "%v", err)
		}
		return nil
	case *rsa.PublicKey:
		if p == PostQuantum {
			return certErrorf(cert, "RSA public key is not allowed by the %v profile, which requires ML-DSA-87", p)
		}
		if leaf {
			// TLS 1.3 lets the signer of an RSA handshake signature choose
			// the hash, and crypto/tls neither lets a verifier require
			// SHA-384 nor reports which hash the peer used.
			return certErrorf(cert, "RSA public key in a leaf certificate: crypto/tls cannot require SHA-384 in the handshake signature; use ECDSA P-384 or ML-DSA-87")
		}
		if err := checkRSAPublicKey(pub); err != nil {
			return certErrorf(cert, "%v", err)
		}
		return nil
	default:
		return certErrorf(cert, "%v public key is not a CNSA algorithm", cert.PublicKeyAlgorithm)
	}
}

// checkSignatureAlgorithm reports whether cert was signed with an acceptable
// algorithm.
func (p Profile) checkSignatureAlgorithm(cert *x509.Certificate) error {
	switch cert.SignatureAlgorithm {
	case x509.MLDSA87:
		return nil
	case x509.ECDSAWithSHA384, x509.SHA384WithRSA, x509.SHA384WithRSAPSS:
		if p == Transitional {
			return nil
		}
	}
	return certErrorf(cert, "signed with %v, which the %v profile does not allow", cert.SignatureAlgorithm, p)
}

func certErrorf(cert *x509.Certificate, format string, args ...any) error {
	name := cert.Subject.String()
	if name == "" {
		name = "serial " + cert.SerialNumber.String()
	}
	return fmt.Errorf("cnsa: certificate %q: %s", name, fmt.Sprintf(format, args...))
}
