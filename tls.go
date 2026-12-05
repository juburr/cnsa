package cnsa

import (
	"crypto/tls"
	"errors"
	"fmt"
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
//     [Profile.CheckChain];
//   - disables session tickets and resumption, because crypto/tls encrypts
//     the tickets it issues with AES-128.
//
// TLSConfig returns an error if base cannot meet the profile: if one of its
// certificates fails [Profile.CheckTLSCertificate], if InsecureSkipVerify is
// set, or if ClientAuth asks for a client certificate without verifying it.
// Certificates supplied later by GetCertificate or GetClientCertificate are
// checked when they are used, and a configuration returned by
// GetConfigForClient is restricted in the same way as base.
//
// Every other field of base is preserved, including VerifyPeerCertificate and
// VerifyConnection, which run in addition to the checks above. Changing the
// fields listed above on the returned configuration undoes the profile.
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
	for i := range cfg.Certificates {
		if err := p.CheckTLSCertificate(&cfg.Certificates[i]); err != nil {
			return nil, fmt.Errorf("%w (Certificates[%d])", err, i)
		}
	}

	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.CurvePreferences = p.tlsGroups()
	cfg.SessionTicketsDisabled = true

	if get := cfg.GetCertificate; get != nil {
		cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := get(hello)
			if err != nil || cert == nil {
				return cert, err
			}
			if err := p.CheckTLSCertificate(cert); err != nil {
				return nil, err
			}
			return cert, nil
		}
	}
	if get := cfg.GetClientCertificate; get != nil {
		cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := get(req)
			// A certificate without a chain tells crypto/tls to send none.
			if err != nil || cert == nil || len(cert.Certificate) == 0 {
				return cert, err
			}
			if err := p.CheckTLSCertificate(cert); err != nil {
				return nil, err
			}
			return cert, nil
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
	next := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := p.checkPeer(cs); err != nil {
			return err
		}
		if next != nil {
			return next(cs)
		}
		return nil
	}

	return cfg, nil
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
// with a certificate chain that meets the profile. It runs on every
// connection, including resumed ones.
func (p Profile) checkPeer(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		// A server that did not ask for a client certificate. A client
		// always receives one from the server.
		return nil
	}
	if len(cs.VerifiedChains) == 0 {
		return errors.New("cnsa: the peer's certificate was not verified")
	}
	// The peer is authenticated by any one valid chain, so one chain that
	// meets the profile is enough. crypto/tls applies its FIPS 140-3 rules
	// to chains in the same way.
	var first error
	for _, chain := range cs.VerifiedChains {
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
