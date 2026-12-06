package cnsa_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/juburr/cnsa/v2"
	"golang.org/x/crypto/ssh"
)

func newSSHSigner(t *testing.T, kind keyKind) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(newKey(t, kind))
	if err != nil {
		t.Fatalf("creating SSH signer: %v", err)
	}
	return signer
}

// allowKey returns a server callback that authorizes exactly one key.
func allowKey(key ssh.PublicKey) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
	return func(_ ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(offered.Marshal(), key.Marshal()) {
			return nil, errors.New("unknown key")
		}
		return nil, nil
	}
}

// sshHandshake connects a client to a server over the loopback interface and
// returns the algorithms they negotiated and the error each side saw.
func sshHandshake(t *testing.T, server *ssh.ServerConfig, client *ssh.ClientConfig) (algos ssh.NegotiatedAlgorithms, srvErr, cliErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		conn, _, _, err := ssh.NewServerConn(raw, server)
		if err == nil {
			conn.Close()
		}
		done <- err
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn, _, _, cliErr := ssh.NewClientConn(raw, ln.Addr().String(), client)
	if cliErr == nil {
		algos = conn.(ssh.AlgorithmsConnMetadata).Algorithms()
		conn.Close()
	} else {
		raw.Close()
	}
	return algos, <-done, cliErr
}

func mustSSHServer(t *testing.T, hostKey ssh.Signer, userKey ssh.PublicKey) *ssh.ServerConfig {
	t.Helper()
	cfg, err := cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey}, allowKey(userKey))
	if err != nil {
		t.Fatalf("SSHServerConfig: %v", err)
	}
	return cfg
}

func mustSSHClient(t *testing.T, hostKey ssh.PublicKey, userKey ssh.Signer) *ssh.ClientConfig {
	t.Helper()
	signer, err := cnsa.Transitional.SSHSigner(userKey)
	if err != nil {
		t.Fatalf("SSHSigner: %v", err)
	}
	cfg, err := cnsa.Transitional.SSHClientConfig("alice", ssh.FixedHostKey(hostKey), ssh.PublicKeys(signer))
	if err != nil {
		t.Fatalf("SSHClientConfig: %v", err)
	}
	return cfg
}

func TestSSHHandshake(t *testing.T) {
	tests := []struct {
		name     string
		kind     keyKind
		wantHost string
	}{
		{"ECDSA P-384", p384, ssh.KeyAlgoECDSA384},
		{"RSA 3072", rsa3072, ssh.KeyAlgoRSASHA512},
		{"ML-DSA-87", mldsa87, ssh.KeyAlgoMLDSA87},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hostKey, userKey := newSSHSigner(t, tt.kind), newSSHSigner(t, tt.kind)
			server := mustSSHServer(t, hostKey, userKey.PublicKey())
			client := mustSSHClient(t, hostKey.PublicKey(), userKey)

			algos, srvErr, cliErr := sshHandshake(t, server, client)
			if srvErr != nil || cliErr != nil {
				t.Fatalf("handshake failed: server: %v, client: %v", srvErr, cliErr)
			}
			if algos.KeyExchange != ssh.KeyExchangeECDHP384 {
				t.Errorf("key exchange is %s, want %s", algos.KeyExchange, ssh.KeyExchangeECDHP384)
			}
			if algos.HostKey != tt.wantHost {
				t.Errorf("host key algorithm is %s, want %s", algos.HostKey, tt.wantHost)
			}
			for dir, a := range map[string]ssh.DirectionAlgorithms{"read": algos.Read, "write": algos.Write} {
				if a.Cipher != ssh.CipherAES256GCM {
					t.Errorf("%s cipher is %s, want %s", dir, a.Cipher, ssh.CipherAES256GCM)
				}
				if a.MAC != "" {
					t.Errorf("%s MAC is %s, want none with an AEAD cipher", dir, a.MAC)
				}
			}
		})
	}
}

// TestSSHServerRejectsClient connects unrestricted clients to a restricted
// server.
func TestSSHServerRejectsClient(t *testing.T) {
	hostKey := newSSHSigner(t, p384)

	tests := []struct {
		name   string
		kind   keyKind
		config ssh.Config
		want   string
	}{
		{name: "ECDSA P-256 user key", kind: p256, want: "unable to authenticate"},
		{name: "RSA 2048 user key", kind: rsa2048, want: "unable to authenticate"},
		{name: "Ed25519 user key", kind: ed25519Key, want: "unable to authenticate"},
		{
			name:   "no CNSA key exchange",
			kind:   p384,
			config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP521}},
			want:   "no common algorithm for key exchange",
		},
		{
			name:   "no CNSA cipher",
			kind:   p384,
			config: ssh.Config{Ciphers: []string{ssh.CipherAES128GCM, ssh.CipherAES256CTR}},
			want:   "no common algorithm for client to server cipher",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userKey := newSSHSigner(t, tt.kind)
			var authorized int
			server, err := cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey},
				func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
					authorized++
					return nil, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			client := &ssh.ClientConfig{
				Config:          tt.config,
				User:            "alice",
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(userKey)},
				HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
			}
			_, _, cliErr := sshHandshake(t, server, client)
			wantErr(t, "client handshake", cliErr, tt.want)
			if authorized != 0 {
				t.Errorf("the authorization callback ran %d times for a key that does not meet the profile", authorized)
			}
		})
	}
}

// TestSSHServerRestrictsRSASignatures checks that the server only offers
// SHA-512 for RSA user keys, so a client that can only sign with SHA-256 has
// nothing to authenticate with.
func TestSSHServerRestrictsRSASignatures(t *testing.T) {
	hostKey, userKey := newSSHSigner(t, p384), newSSHSigner(t, rsa3072)
	server := mustSSHServer(t, hostKey, userKey.PublicKey())

	sha256Only, err := ssh.NewSignerWithAlgorithms(userKey.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA256})
	if err != nil {
		t.Fatal(err)
	}
	client := &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(sha256Only)},
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
	}
	_, _, cliErr := sshHandshake(t, server, client)
	wantErr(t, "client handshake", cliErr, "no common public key signature algorithm")
}

// TestSSHClientRejectsServer connects a restricted client to unrestricted
// servers.
func TestSSHClientRejectsServer(t *testing.T) {
	userKey := newSSHSigner(t, p384)

	tests := []struct {
		name   string
		kind   keyKind
		config ssh.Config
		want   string
	}{
		{name: "ECDSA P-256 host key", kind: p256, want: "no common algorithm for host key"},
		{name: "Ed25519 host key", kind: ed25519Key, want: "no common algorithm for host key"},
		// RSA of any size is negotiated as rsa-sha2-512, so only the check
		// of the key itself can reject a short one.
		{name: "RSA 2048 host key", kind: rsa2048, want: "2048 bits"},
		{
			name:   "no CNSA key exchange",
			kind:   p384,
			config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeECDHP256}},
			want:   "no common algorithm for key exchange",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hostKey := newSSHSigner(t, tt.kind)
			server := &ssh.ServerConfig{
				Config:            tt.config,
				PublicKeyCallback: allowKey(userKey.PublicKey()),
			}
			server.AddHostKey(hostKey)

			var verified int
			client, err := cnsa.Transitional.SSHClientConfig("alice",
				func(string, net.Addr, ssh.PublicKey) error {
					verified++
					return nil
				}, ssh.PublicKeys(userKey))
			if err != nil {
				t.Fatal(err)
			}
			_, _, cliErr := sshHandshake(t, server, client)
			wantErr(t, "client handshake", cliErr, tt.want)
			if verified != 0 {
				t.Errorf("the host key callback ran %d times for a key that does not meet the profile", verified)
			}
		})
	}
}

func TestSSHHostKeyCallbackDecides(t *testing.T) {
	hostKey, userKey := newSSHSigner(t, p384), newSSHSigner(t, p384)
	server := mustSSHServer(t, hostKey, userKey.PublicKey())

	// A compliant key that the application does not recognize.
	client := mustSSHClient(t, newSSHSigner(t, p384).PublicKey(), userKey)
	_, _, cliErr := sshHandshake(t, server, client)
	wantErr(t, "client handshake", cliErr, "host key mismatch")
}

func TestSSHAuthorizationCallbackDecides(t *testing.T) {
	hostKey, userKey := newSSHSigner(t, p384), newSSHSigner(t, p384)
	var user string
	server, err := cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey},
		func(conn ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
			user = conn.User()
			return nil, errors.New("not on the list")
		})
	if err != nil {
		t.Fatal(err)
	}
	client := mustSSHClient(t, hostKey.PublicKey(), userKey)
	_, _, cliErr := sshHandshake(t, server, client)
	wantErr(t, "client handshake", cliErr, "unable to authenticate")
	if user != "alice" {
		t.Errorf("the authorization callback saw user %q, want %q", user, "alice")
	}
}

func TestSSHConfigErrors(t *testing.T) {
	hostKey := newSSHSigner(t, p384)
	authorize := allowKey(hostKey.PublicKey())
	verify := ssh.FixedHostKey(hostKey.PublicKey())

	_, err := cnsa.Transitional.SSHServerConfig(nil, authorize)
	wantErr(t, "no host key", err, "at least one host key")
	_, err = cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey}, nil)
	wantErr(t, "no authorization callback", err, "authorizes user public keys")
	_, err = cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey, newSSHSigner(t, p256)}, authorize)
	wantErr(t, "P-256 host key", err, "not P-384 (host key 1)")
	_, err = cnsa.Transitional.SSHServerConfig([]ssh.Signer{nil}, authorize)
	wantErr(t, "nil host key", err, "no SSH signer")

	_, err = cnsa.Transitional.SSHClientConfig("", verify)
	wantErr(t, "no user", err, "user name")
	_, err = cnsa.Transitional.SSHClientConfig("alice", nil)
	wantErr(t, "no host key callback", err, "verifies the host key")
}

func TestSSHPostQuantumUnsupported(t *testing.T) {
	hostKey := newSSHSigner(t, p384)
	_, err := cnsa.PostQuantum.SSHServerConfig([]ssh.Signer{hostKey}, allowKey(hostKey.PublicKey()))
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("SSHServerConfig: got %v, want an error wrapping errors.ErrUnsupported", err)
	}
	_, err = cnsa.PostQuantum.SSHClientConfig("alice", ssh.FixedHostKey(hostKey.PublicKey()))
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("SSHClientConfig: got %v, want an error wrapping errors.ErrUnsupported", err)
	}
	if err := cnsa.PostQuantum.CheckSSHPublicKey(hostKey.PublicKey()); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("CheckSSHPublicKey: got %v, want an error wrapping errors.ErrUnsupported", err)
	}
	if _, err := cnsa.PostQuantum.SSHSigner(hostKey); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("SSHSigner: got %v, want an error wrapping errors.ErrUnsupported", err)
	}
}

func TestCheckSSHPublicKey(t *testing.T) {
	tests := []struct {
		name string
		kind keyKind
		want string
	}{
		{"ECDSA P-384", p384, ""},
		{"RSA 3072", rsa3072, ""},
		{"ML-DSA-87", mldsa87, ""},
		{"ECDSA P-256", p256, "not P-384"},
		{"RSA 2048", rsa2048, "2048 bits"},
		{"Ed25519", ed25519Key, "ssh-ed25519 is not a CNSA algorithm"},
		{"ML-DSA-65", mldsa65, "not ML-DSA-87"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cnsa.Transitional.CheckSSHPublicKey(newSSHSigner(t, tt.kind).PublicKey())
			if tt.want == "" {
				if err != nil {
					t.Fatalf("got %v, want no error", err)
				}
				return
			}
			wantErr(t, "CheckSSHPublicKey", err, tt.want)
		})
	}

	wantErr(t, "nil key", cnsa.Transitional.CheckSSHPublicKey(nil), "no SSH public key")

	// A certificate, even for a compliant key signed by a compliant key.
	ca, subject := newSSHSigner(t, p384), newSSHSigner(t, p384)
	cert := &ssh.Certificate{
		Key:             subject.PublicKey(),
		CertType:        ssh.HostCert,
		ValidPrincipals: []string{"host.test"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "certificate", cnsa.Transitional.CheckSSHPublicKey(cert), "certificates")
}

func TestSSHSigner(t *testing.T) {
	// An RSA signer is pinned to SHA-512.
	signer, err := cnsa.Transitional.SSHSigner(newSSHSigner(t, rsa3072))
	if err != nil {
		t.Fatal(err)
	}
	mas, ok := signer.(ssh.MultiAlgorithmSigner)
	if !ok {
		t.Fatalf("the RSA signer is a %T, want an ssh.MultiAlgorithmSigner", signer)
	}
	if got, want := mas.Algorithms(), []string{ssh.KeyAlgoRSASHA512}; !slices.Equal(got, want) {
		t.Errorf("the RSA signer offers %v, want %v", got, want)
	}

	// Other signers are returned as they are.
	ecdsaSigner := newSSHSigner(t, p384)
	if got, err := cnsa.Transitional.SSHSigner(ecdsaSigner); err != nil || got != ecdsaSigner {
		t.Errorf("ECDSA signer: got %v, %v; want the signer itself", got, err)
	}

	_, err = cnsa.Transitional.SSHSigner(newSSHSigner(t, rsa2048))
	wantErr(t, "RSA 2048", err, "2048 bits")
	_, err = cnsa.Transitional.SSHSigner(nil)
	wantErr(t, "nil", err, "no SSH signer")
}

func TestCheckSSHPublicKeyRSAParameters(t *testing.T) {
	for _, tt := range rsaParameterTests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := ssh.NewPublicKey(rsaPublicKey(tt.bits, tt.e))
			if err != nil {
				t.Fatal(err)
			}
			err = cnsa.Transitional.CheckSSHPublicKey(key)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("got %v, want no error", err)
				}
				return
			}
			wantErr(t, "CheckSSHPublicKey", err, tt.want)
		})
	}
}

// TestSSHPartialSuccess covers authentication in several steps. A callback
// that returns ssh.PartialSuccessError replaces the callbacks of the server,
// and the replacements have to be held to the profile as well.
func TestSSHPartialSuccess(t *testing.T) {
	hostKey := newSSHSigner(t, p384)
	first := newSSHSigner(t, p384)

	// weakSigner returns an RSA 2048 key that signs with rsa-sha2-512, the
	// one RSA algorithm the server accepts.
	weakSigner := func(t *testing.T) ssh.Signer {
		t.Helper()
		signer, err := ssh.NewSignerWithAlgorithms(newSSHSigner(t, rsa2048).(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA512})
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	// then returns an authorization callback that accepts the first key and
	// asks for the given next step.
	then := func(next ssh.ServerAuthCallbacks) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(key.Marshal(), first.PublicKey().Marshal()) {
				return nil, errors.New("unknown key")
			}
			return nil, &ssh.PartialSuccessError{Next: next}
		}
	}
	// anyKeyExcept accepts every key but the one that already logged in, and
	// records what it was asked about.
	anyKeyExcept := func(used ssh.PublicKey, seen *[]string) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), used.Marshal()) {
				return nil, errors.New("key already used")
			}
			*seen = append(*seen, key.Type())
			return nil, nil
		}
	}
	run := func(t *testing.T, authorize func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error), auth ...ssh.AuthMethod) error {
		t.Helper()
		server, err := cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey}, authorize)
		if err != nil {
			t.Fatal(err)
		}
		client, err := cnsa.Transitional.SSHClientConfig("alice", ssh.FixedHostKey(hostKey.PublicKey()), auth...)
		if err != nil {
			t.Fatal(err)
		}
		_, _, cliErr := sshHandshake(t, server, client)
		return cliErr
	}

	t.Run("second key that meets the profile", func(t *testing.T) {
		var seen []string
		second := newSSHSigner(t, p384)
		err := run(t, then(ssh.ServerAuthCallbacks{PublicKeyCallback: anyKeyExcept(first.PublicKey(), &seen)}),
			ssh.PublicKeys(first, second))
		if err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
		if len(seen) == 0 {
			t.Error("the second callback was never called")
		}
	})

	t.Run("second key that does not", func(t *testing.T) {
		var seen []string
		err := run(t, then(ssh.ServerAuthCallbacks{PublicKeyCallback: anyKeyExcept(first.PublicKey(), &seen)}),
			ssh.PublicKeys(first, weakSigner(t)))
		wantErr(t, "client handshake", err, "unable to authenticate")
		if len(seen) != 0 {
			t.Errorf("the second callback was asked about %v", seen)
		}
	})

	t.Run("password", func(t *testing.T) {
		password := func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) != "correct horse" {
				return nil, errors.New("wrong password")
			}
			return nil, nil
		}
		err := run(t, then(ssh.ServerAuthCallbacks{PasswordCallback: password}),
			ssh.PublicKeys(first), ssh.Password("correct horse"))
		if err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
	})

	t.Run("key after a password", func(t *testing.T) {
		var seen []string
		password := func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				PublicKeyCallback: anyKeyExcept(first.PublicKey(), &seen),
			}}
		}
		err := run(t, then(ssh.ServerAuthCallbacks{PasswordCallback: password}),
			ssh.PublicKeys(first, weakSigner(t)), ssh.Password("correct horse"))
		wantErr(t, "client handshake", err, "unable to authenticate")
		if len(seen) != 0 {
			t.Errorf("the third callback was asked about %v", seen)
		}
	})

	t.Run("keyboard-interactive", func(t *testing.T) {
		var asked bool
		next := ssh.ServerAuthCallbacks{
			KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				asked = true
				return nil, nil
			},
		}
		err := run(t, then(next), ssh.PublicKeys(first),
			ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil }))
		wantErr(t, "client handshake", err, "unable to authenticate")
		if asked {
			t.Error("the keyboard-interactive callback ran")
		}
	})
}

// TestSSHVerifiedPublicKeyCallback pins what the documentation of
// SSHServerConfig says about golang.org/x/crypto/ssh: a
// VerifiedPublicKeyCallback works with authentication in one step, and the
// connection is aborted when authorize asks for another step while one is
// set.
func TestSSHVerifiedPublicKeyCallback(t *testing.T) {
	hostKey, userKey := newSSHSigner(t, p384), newSSHSigner(t, p384)
	client := mustSSHClient(t, hostKey.PublicKey(), userKey)

	t.Run("one step", func(t *testing.T) {
		server := mustSSHServer(t, hostKey, userKey.PublicKey())
		var verified bool
		server.VerifiedPublicKeyCallback = func(_ ssh.ConnMetadata, _ ssh.PublicKey, perms *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			verified = true
			return perms, nil
		}
		if _, srvErr, cliErr := sshHandshake(t, server, client); srvErr != nil || cliErr != nil {
			t.Fatalf("handshake failed: server: %v, client: %v", srvErr, cliErr)
		}
		if !verified {
			t.Error("VerifiedPublicKeyCallback was not called")
		}
	})

	t.Run("with a further step", func(t *testing.T) {
		server, err := cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey},
			func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
				return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
					PublicKeyCallback: allowKey(userKey.PublicKey()),
				}}
			})
		if err != nil {
			t.Fatal(err)
		}
		server.VerifiedPublicKeyCallback = func(_ ssh.ConnMetadata, _ ssh.PublicKey, perms *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			return perms, nil
		}
		_, srvErr, cliErr := sshHandshake(t, server, client)
		wantErr(t, "server handshake", srvErr, "must not return partial success when VerifiedPublicKeyCallback is defined")
		if cliErr == nil {
			t.Error("the client logged in")
		}
	})
}

// TestCheckSSHPublicKeyCertificates checks that certificates are refused
// whatever state they are in.
func TestCheckSSHPublicKeyCertificates(t *testing.T) {
	for name, cert := range map[string]*ssh.Certificate{
		"empty":     {},
		"typed nil": nil,
	} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, "CheckSSHPublicKey", cnsa.Transitional.CheckSSHPublicKey(cert), "SSH certificates are not supported")
		})
	}
}
