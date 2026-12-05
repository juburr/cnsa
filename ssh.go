package cnsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"slices"

	"golang.org/x/crypto/ssh"
)

// The SSH settings follow RFC 9212, the CNSA 1.0 profile for SSH, and add the
// ML-DSA-87 public key algorithm of CNSA 2.0. The CNSA 2.0 key exchange,
// mlkem1024-sha384, is not implemented by golang.org/x/crypto/ssh, which is
// why only the Transitional profile is available for SSH.

// checkSSH reports whether the profile can be used for SSH.
func (p Profile) checkSSH() error {
	if err := p.check(); err != nil {
		return err
	}
	if p == PostQuantum {
		return fmt.Errorf("cnsa: the %v profile requires the mlkem1024-sha384 key exchange, which golang.org/x/crypto/ssh does not implement: %w", p, errors.ErrUnsupported)
	}
	return nil
}

// sshTransport returns the key exchange, cipher and MAC settings.
func sshTransport() ssh.Config {
	return ssh.Config{
		KeyExchanges: []string{ssh.KeyExchangeECDHP384},
		Ciphers:      []string{ssh.CipherAES256GCM},
		// AES-GCM authenticates packets itself, so no MAC is ever
		// negotiated with the only cipher above. The list is set anyway,
		// because an empty one selects the package defaults.
		MACs: []string{ssh.HMACSHA512ETM, ssh.HMACSHA512},
	}
}

// sshKeyAlgorithms returns the public key algorithms accepted for host keys
// and for user authentication, most preferred first.
func sshKeyAlgorithms() []string {
	algos := []string{ssh.KeyAlgoMLDSA87, ssh.KeyAlgoECDSA384, ssh.KeyAlgoRSASHA512}
	// ML-DSA is missing from builds against v1.0.0 of the Go Cryptographic
	// Module.
	supported := ssh.SupportedAlgorithms().HostKeys
	return slices.DeleteFunc(algos, func(algo string) bool {
		return !slices.Contains(supported, algo)
	})
}

// CheckSSHPublicKey reports whether an SSH public key meets the profile: an
// ML-DSA-87 key, an ECDSA key on P-384, or an RSA key of 3072 or 4096 bits.
// SSH certificates are not supported.
func (p Profile) CheckSSHPublicKey(key ssh.PublicKey) error {
	if err := p.checkSSH(); err != nil {
		return err
	}
	if key == nil {
		return errors.New("cnsa: no SSH public key")
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return fmt.Errorf("cnsa: SSH certificates (%s) are not supported", key.Type())
	}
	cpk, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return fmt.Errorf("cnsa: SSH public key of type %s is not a CNSA algorithm", key.Type())
	}
	switch pub := cpk.CryptoPublicKey().(type) {
	case *mldsa.PublicKey:
		if pub.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("cnsa: SSH public key is %v, not ML-DSA-87", pub.Parameters())
		}
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P384() {
			return fmt.Errorf("cnsa: SSH ECDSA public key is on curve %s, not P-384", pub.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		if err := checkRSAPublicKey(pub); err != nil {
			return fmt.Errorf("cnsa: SSH public key: %w", err)
		}
	default:
		return fmt.Errorf("cnsa: SSH public key of type %s is not a CNSA algorithm", key.Type())
	}
	return nil
}

// SSHSigner checks that the public key of signer meets the profile and
// returns a signer that only produces signatures the profile allows. Use it
// for client keys before passing them to [ssh.PublicKeys]; host keys given to
// [Profile.SSHServerConfig] go through it automatically.
func (p Profile) SSHSigner(signer ssh.Signer) (ssh.Signer, error) {
	if signer == nil {
		return nil, errors.New("cnsa: no SSH signer")
	}
	if err := p.CheckSSHPublicKey(signer.PublicKey()); err != nil {
		return nil, err
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoRSA {
		return signer, nil
	}
	// An RSA key can sign with SHA-1, SHA-256 or SHA-512. Pin it to SHA-512.
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("cnsa: the RSA signer cannot be restricted to rsa-sha2-512 because it does not implement ssh.AlgorithmSigner")
	}
	return ssh.NewSignerWithAlgorithms(as, []string{ssh.KeyAlgoRSASHA512})
}

// SSHServerConfig returns a server configuration restricted to the profile.
//
// At least one host key is required. Users can only authenticate with a
// public key: authorize is called for a key that meets the profile and
// decides whether that key may log in as the connecting user, exactly like
// [ssh.ServerConfig.PublicKeyCallback]. Keys that do not meet the profile are
// rejected before authorize is called.
//
// The caller may set other fields of the returned configuration, such as
// ServerVersion or BannerCallback. Adding a host key directly, or replacing
// the algorithm lists, undoes the profile.
func (p Profile) SSHServerConfig(hostKeys []ssh.Signer, authorize func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error)) (*ssh.ServerConfig, error) {
	if err := p.checkSSH(); err != nil {
		return nil, err
	}
	if len(hostKeys) == 0 {
		return nil, errors.New("cnsa: an SSH server needs at least one host key")
	}
	if authorize == nil {
		return nil, errors.New("cnsa: an SSH server needs a callback that authorizes user public keys")
	}

	cfg := &ssh.ServerConfig{
		Config:                  sshTransport(),
		PublicKeyAuthAlgorithms: sshKeyAlgorithms(),
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if err := p.CheckSSHPublicKey(key); err != nil {
				return nil, err
			}
			return authorize(conn, key)
		},
	}
	for i, key := range hostKeys {
		signer, err := p.SSHSigner(key)
		if err != nil {
			return nil, fmt.Errorf("%w (host key %d)", err, i)
		}
		cfg.AddHostKey(signer)
	}
	return cfg, nil
}

// SSHClientConfig returns a client configuration restricted to the profile.
//
// verifyHostKey decides whether a host key belongs to the server, exactly
// like [ssh.ClientConfig.HostKeyCallback]; it is required, and it is only
// called for host keys that meet the profile. The CNSA profiles for SSH do
// not allow trusting a host key on first use, so do not pass
// [ssh.InsecureIgnoreHostKey].
//
// The authentication methods are used as given: the profile restricts the
// transport and the host key, not how the user authenticates. Pass client
// keys through [Profile.SSHSigner] before turning them into an
// authentication method with [ssh.PublicKeys]. RFC 9212 also permits
// passwords and no other method.
func (p Profile) SSHClientConfig(user string, verifyHostKey ssh.HostKeyCallback, auth ...ssh.AuthMethod) (*ssh.ClientConfig, error) {
	if err := p.checkSSH(); err != nil {
		return nil, err
	}
	if user == "" {
		return nil, errors.New("cnsa: an SSH client needs a user name")
	}
	if verifyHostKey == nil {
		return nil, errors.New("cnsa: an SSH client needs a callback that verifies the host key")
	}

	return &ssh.ClientConfig{
		Config:            sshTransport(),
		User:              user,
		Auth:              auth,
		HostKeyAlgorithms: sshKeyAlgorithms(),
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := p.CheckSSHPublicKey(key); err != nil {
				return fmt.Errorf("%w (host key of %s)", err, hostname)
			}
			return verifyHostKey(hostname, remote, key)
		},
	}, nil
}
