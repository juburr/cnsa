package cnsa

import (
	"crypto/ecdsa"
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
//
// The key is expected to come from a parser or from a signer, as the keys
// that golang.org/x/crypto/ssh hands to its callbacks do. A nil key is
// reported as an error, but a key assembled by hand that is incomplete can
// make CheckSSHPublicKey panic, as it does golang.org/x/crypto/ssh.
func (p Profile) CheckSSHPublicKey(key ssh.PublicKey) error {
	if err := p.checkSSH(); err != nil {
		return err
	}
	if key == nil {
		return errors.New("cnsa: no SSH public key")
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return errors.New("cnsa: SSH certificates are not supported")
	}
	cpk, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return fmt.Errorf("cnsa: SSH public key of type %s is not a CNSA algorithm", key.Type())
	}
	switch pub := cpk.CryptoPublicKey().(type) {
	case *mldsa.PublicKey:
		if err := checkMLDSAPublicKey(pub); err != nil {
			return fmt.Errorf("cnsa: SSH public key: %w", err)
		}
	case *ecdsa.PublicKey:
		if err := checkECDSAPublicKey(pub); err != nil {
			return fmt.Errorf("cnsa: SSH public key: %w", err)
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
// At least one host key is required. Users authenticate with a public key:
// authorize is called for a key that meets the profile and decides whether
// that key may log in as the connecting user, exactly like
// [ssh.ServerConfig.PublicKeyCallback]. Keys that do not meet the profile are
// rejected before authorize is called.
//
// authorize can ask for a further step by returning an
// [ssh.PartialSuccessError]. The steps it names are held to the profile too:
// further public keys are checked in the same way, a password is allowed, as
// it is by RFC 9212, and a step that offers keyboard-interactive or GSSAPI
// authentication fails the attempt.
//
// The caller may set other fields of the returned configuration, such as
// ServerVersion or BannerCallback, but not the ones that decide who gets in.
// Adding a host key directly, replacing the algorithm lists or
// PublicKeyCallback, or setting PasswordCallback, KeyboardInteractiveCallback,
// GSSAPIWithMICConfig, NoClientAuth or NoClientAuthCallback undoes the
// profile.
//
// A VerifiedPublicKeyCallback may be added only when users authenticate in a
// single step; it cannot be combined with further steps. While one is set,
// golang.org/x/crypto/ssh aborts the connection if authorize returns an
// [ssh.PartialSuccessError], and it installs the steps named by a partial
// success from VerifiedPublicKeyCallback itself as they are, without the
// checks of the profile.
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
		PublicKeyCallback:       p.sshPublicKeyCallback(authorize),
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

// sshPublicKeyCallback wraps a server callback so that it only sees keys that
// meet the profile.
func (p Profile) sshPublicKeyCallback(authorize func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error)) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
	return func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if err := p.CheckSSHPublicKey(key); err != nil {
			return nil, err
		}
		perms, err := authorize(conn, key)
		return perms, p.sshNextStep(err)
	}
}

// sshNextStep restricts the error of a server authentication callback. An
// [ssh.PartialSuccessError] replaces the callbacks of the server with its
// own, which would otherwise run without the checks of the profile.
func (p Profile) sshNextStep(err error) error {
	// A type assertion, as in golang.org/x/crypto/ssh: a wrapped
	// PartialSuccessError is an ordinary failure there.
	partial, ok := err.(*ssh.PartialSuccessError)
	if !ok {
		return err
	}
	next := partial.Next
	if next.KeyboardInteractiveCallback != nil || next.GSSAPIWithMICConfig != nil {
		return errors.New("cnsa: the next authentication step offers keyboard-interactive or GSSAPI authentication, and RFC 9212 allows only public keys and passwords")
	}
	var restricted ssh.ServerAuthCallbacks
	if next.PublicKeyCallback != nil {
		restricted.PublicKeyCallback = p.sshPublicKeyCallback(next.PublicKeyCallback)
	}
	if password := next.PasswordCallback; password != nil {
		restricted.PasswordCallback = func(conn ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			perms, err := password(conn, pw)
			return perms, p.sshNextStep(err)
		}
	}
	return &ssh.PartialSuccessError{Next: restricted}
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
