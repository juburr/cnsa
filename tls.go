package cnsa

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

// TLSConfig returns a copy of base that is restricted to the profile. The
// result can be used by clients and by servers; base may be nil.
//
// The returned configuration:
//
//   - negotiates TLS 1.3 only;
//   - offers only the key exchange groups of the profile: ML-KEM-1024 for
//     [PostQuantum], and additionally the SecP384r1MLKEM1024 hybrid and ECDH
//     with P-384 for [Transitional];
//   - rejects a peer unless one of its verified certificate chains passes
//     [Profile.CheckChain], before any callback of base sees the chain;
//   - disables session tickets and resumption, because crypto/tls encrypts
//     the tickets it issues with AES-128.
//
// TLSConfig returns an error if base cannot meet the profile: if a certificate
// in Certificates or NameToCertificate fails [Profile.CheckTLSCertificate], if
// InsecureSkipVerify is set, if ClientAuth asks for a client certificate
// without verifying it, or if EncryptedClientHelloConfigList is set.
// Certificates supplied later by GetCertificate or GetClientCertificate are
// checked when they are used, which fails that handshake, and a configuration
// returned by GetConfigForClient is restricted in the same way as base.
//
// Encrypted Client Hello is refused for clients because crypto/tls runs
// neither VerifyPeerCertificate nor VerifyConnection when a server rejects
// it, so the certificate that vouches for the server's retry configuration
// would go unchecked, and because the algorithms that protect the inner
// ClientHello cannot be restricted.
//
// A server only authenticates its clients if base asks for it: set ClientAuth
// to [tls.RequireAndVerifyClientCert] to require a client certificate.
//
// The result has its own copy of the certificates, so later changes to those
// of base do not affect it; only the private keys are shared. Every other
// field of base is preserved, including VerifyPeerCertificate and
// VerifyConnection, which run after the checks above and only for a peer that
// passed them. Changing the fields listed above on the returned configuration
// undoes the profile.
//
// The callbacks of base are trusted. They run inside the handshake and are
// handed the certificates that crypto/tls itself goes on to use, which, as
// crypto/tls documents, they must not modify.
//
// TLSConfig cannot remove TLS_AES_128_GCM_SHA256 from the cipher suites that
// crypto/tls negotiates; see the package documentation.
func (p Profile) TLSConfig(base *tls.Config) (*tls.Config, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	if p == PostQuantum && !mldsaAvailable {
		return nil, fmt.Errorf("cnsa: the %v profile requires ML-DSA, which v1.0.0 of the Go Cryptographic Module does not include: %w", p, errors.ErrUnsupported)
	}

	cfg := &tls.Config{}
	if base != nil {
		cfg = base.Clone()
	}

	if cfg.InsecureSkipVerify {
		return nil, errors.New("cnsa: InsecureSkipVerify is set, so the server would not be authenticated")
	}
	switch cfg.ClientAuth {
	case tls.NoClientCert, tls.VerifyClientCertIfGiven, tls.RequireAndVerifyClientCert:
	default:
		return nil, fmt.Errorf("cnsa: ClientAuth is %v, which accepts client certificates without verifying them", cfg.ClientAuth)
	}
	if cfg.EncryptedClientHelloConfigList != nil {
		return nil, errors.New("cnsa: EncryptedClientHelloConfigList is set, and a server that rejects Encrypted Client Hello would not be checked against the profile")
	}

	// Clone shares the certificates with base. Copy them, so that a later
	// change to base cannot put an unchecked certificate into the result.
	// NameToCertificate is deprecated, but crypto/tls still selects from it
	// by server name, and its entries need not be in Certificates.
	certs := make([]tls.Certificate, len(cfg.Certificates))
	for i := range cfg.Certificates {
		cert, err := p.copyCertificate(&cfg.Certificates[i])
		if err != nil {
			return nil, fmt.Errorf("%w (Certificates[%d])", err, i)
		}
		certs[i] = *cert
	}
	cfg.Certificates = certs
	if cfg.NameToCertificate != nil {
		byName := make(map[string]*tls.Certificate, len(cfg.NameToCertificate))
		copies := make(map[*tls.Certificate]*tls.Certificate)
		for name, orig := range cfg.NameToCertificate {
			cert, ok := copies[orig]
			if !ok {
				var err error
				if cert, err = p.copyCertificate(orig); err != nil {
					return nil, fmt.Errorf("%w (NameToCertificate[%q])", err, name)
				}
				copies[orig] = cert
			}
			byName[name] = cert
		}
		cfg.NameToCertificate = byName
	}

	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.CurvePreferences = p.tlsGroups()
	cfg.SessionTicketsDisabled = true

	// The callbacks get the same treatment as the certificates above: what
	// they return is copied, and the copy is what is checked and served.
	if get := cfg.GetCertificate; get != nil {
		cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := get(hello)
			if err != nil || cert == nil {
				return cert, err
			}
			return p.copyCertificate(cert)
		}
	}
	if get := cfg.GetClientCertificate; get != nil {
		cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := get(req)
			// A certificate without a chain tells crypto/tls to send none.
			if err != nil || cert == nil || len(cert.Certificate) == 0 {
				return cert, err
			}
			return p.copyCertificate(cert)
		}
	}
	if get := cfg.GetConfigForClient; get != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			c, err := get(hello)
			if err != nil || c == nil {
				return c, err
			}
			return p.TLSConfig(c)
		}
	}

	// The peer is checked twice. VerifyPeerCertificate is the first callback
	// crypto/tls runs after it has verified the chain, so the check there
	// comes before any code of the application, which is handed the same
	// certificates and could change them. VerifyConnection also runs on
	// resumed connections, which skip VerifyPeerCertificate.
	verifyPeer := cfg.VerifyPeerCertificate
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
		if err := p.checkPeer(len(rawCerts) > 0, chains); err != nil {
			return err
		}
		if verifyPeer != nil {
			return verifyPeer(rawCerts, chains)
		}
		return nil
	}
	verifyConn := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := p.checkPeer(len(cs.PeerCertificates) > 0, cs.VerifiedChains); err != nil {
			return err
		}
		if verifyConn != nil {
			return verifyConn(cs)
		}
		return nil
	}

	return cfg, nil
}

// copyCertificate returns a copy of cert that shares nothing with it but the
// private key, after checking that the copy meets the profile.
func (p Profile) copyCertificate(cert *tls.Certificate) (*tls.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("cnsa: no certificate")
	}
	c := *cert
	c.Certificate = cloneByteSlices(cert.Certificate)
	c.OCSPStaple = bytes.Clone(cert.OCSPStaple)
	c.SignedCertificateTimestamps = cloneByteSlices(cert.SignedCertificateTimestamps)
	c.SupportedSignatureAlgorithms = slices.Clone(cert.SupportedSignatureAlgorithms)
	// The copy gets a leaf parsed from its own encoding instead of the
	// caller's, which can be out of date and which the caller can change.
	leaf, err := p.checkEncodedChain(c.Certificate)
	if err != nil {
		return nil, err
	}
	c.Leaf = leaf
	return &c, nil
}

// cloneByteSlices returns a deep copy of s.
func cloneByteSlices(s [][]byte) [][]byte {
	if s == nil {
		return nil
	}
	c := make([][]byte, len(s))
	for i, b := range s {
		c[i] = bytes.Clone(b)
	}
	return c
}

// tlsGroups returns the key exchange groups of the profile. crypto/tls
// ignores the order and prefers post-quantum groups on its own.
func (p Profile) tlsGroups() []tls.CurveID {
	if p == PostQuantum {
		return []tls.CurveID{tls.MLKEM1024}
	}
	return []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024, tls.CurveP384}
}

// checkPeer reports whether the peer of a connection authenticated itself
// with a certificate chain that meets the profile.
func (p Profile) checkPeer(presented bool, verifiedChains [][]*x509.Certificate) error {
	if !presented {
		// A server that did not ask for a client certificate, or that let a
		// client in without one. A client always receives a certificate
		// from the server.
		return nil
	}
	if len(verifiedChains) == 0 {
		return errors.New("cnsa: the peer's certificate was not verified")
	}
	// The peer is authenticated by any one valid chain, so one chain that
	// meets the profile is enough. crypto/tls applies its FIPS 140-3 rules
	// to chains in the same way.
	var first error
	for _, chain := range verifiedChains {
		err := p.CheckChain(chain)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}
