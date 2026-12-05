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

// minRSABits is the smallest RSA modulus that CNSA 1.0 permits.
const minRSABits = 3072

// CheckChain reports whether a verified certificate chain meets the profile.
//
// The chain is ordered as [x509.Certificate.Verify] and
// [tls.ConnectionState.VerifiedChains] order it: the leaf first and the trust
// anchor last. CheckChain does not verify the chain; it inspects the public
// key of every certificate and the algorithm that signed every certificate
// except the trust anchor, whose own signature nothing relies on.
func (p Profile) CheckChain(chain []*x509.Certificate) error {
	if err := p.check(); err != nil {
		return err
	}
	if len(chain) == 0 {
		return errors.New("cnsa: empty certificate chain")
	}
	for i, cert := range chain {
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
func (p Profile) CheckTLSCertificate(cert *tls.Certificate) error {
	if err := p.check(); err != nil {
		return err
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return errors.New("cnsa: no certificate")
	}
	for i, der := range cert.Certificate {
		c := cert.Leaf
		if i > 0 || c == nil {
			var err error
			if c, err = x509.ParseCertificate(der); err != nil {
				return fmt.Errorf("cnsa: parsing certificate %d of the chain: %w", i, err)
			}
		}
		if err := p.checkPublicKey(c, i == 0); err != nil {
			return err
		}
		if err := p.checkSignatureAlgorithm(c); err != nil {
			return err
		}
	}
	return nil
}

// checkPublicKey reports whether the public key of cert is acceptable. Leaf
// keys sign the TLS handshake; the keys of other certificates only sign
// certificates.
func (p Profile) checkPublicKey(cert *x509.Certificate, leaf bool) error {
	switch pub := cert.PublicKey.(type) {
	case *mldsa.PublicKey:
		if pub.Parameters() != mldsa.MLDSA87() {
			return certErrorf(cert, "public key is %v, not ML-DSA-87", pub.Parameters())
		}
		return nil
	case *ecdsa.PublicKey:
		if p == PostQuantum {
			return certErrorf(cert, "ECDSA public key is not allowed by the %v profile, which requires ML-DSA-87", p)
		}
		if pub.Curve != elliptic.P384() {
			return certErrorf(cert, "ECDSA public key is on curve %s, not P-384", pub.Curve.Params().Name)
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
		if bits := pub.N.BitLen(); bits < minRSABits {
			return certErrorf(cert, "RSA public key is %d bits, less than %d", bits, minRSABits)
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
