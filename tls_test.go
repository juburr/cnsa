package cnsa_test

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juburr/cnsa/v2"
)

// result is the outcome of one side of a handshake.
type result struct {
	state tls.ConnectionState
	err   error
}

// handshake connects a client to a server over the loopback interface and
// returns what each side saw. A side that rejects the other after its own
// handshake messages are sent, as a TLS 1.3 server does with a client
// certificate, shows up as an error on both sides.
func handshake(t *testing.T, server, client *tls.Config) (srv, cli result) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan result, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		conn := tls.Server(raw, server)
		if err := conn.Handshake(); err != nil {
			done <- result{err: err}
			return
		}
		_, err = conn.Write([]byte("ok"))
		done <- result{state: conn.ConnectionState(), err: err}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn := tls.Client(raw, client)
	if cli.err = conn.Handshake(); cli.err == nil {
		_, cli.err = io.ReadFull(conn, make([]byte, 2))
	}
	cli.state = conn.ConnectionState()
	if cli.err != nil {
		// Unblock a server that is still waiting for the client.
		raw.Close()
	}
	return <-done, cli
}

// mustTLS applies the profile to base and fails the test on error.
func mustTLS(t *testing.T, p cnsa.Profile, base *tls.Config) *tls.Config {
	t.Helper()
	cfg, err := p.TLSConfig(base)
	if err != nil {
		t.Fatalf("%v.TLSConfig: %v", p, err)
	}
	return cfg
}

// wantErr fails the test unless err mentions want.
func wantErr(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: got no error, want one containing %q", what, want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: got error %q, want one containing %q", what, err, want)
	}
}

func TestTLSHandshake(t *testing.T) {
	tests := []struct {
		name    string
		profile cnsa.Profile
		chain   func(t *testing.T) (*authority, tls.Certificate)
		groups  []tls.CurveID
	}{
		{
			name:    "Transitional with ECDSA P-384",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.intermediate(t, p384, 0).leaf(t, p384, 0)
			},
			groups: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
		},
		{
			name:    "Transitional with an RSA 3072 authority",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, rsa3072, x509.SHA384WithRSAPSS)
				return root, root.intermediate(t, rsa3072, x509.SHA384WithRSA).leaf(t, p384, x509.SHA384WithRSA)
			},
			groups: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
		},
		{
			name:    "Transitional with ML-DSA-87",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, mldsa87, 0)
				return root, root.leaf(t, mldsa87, 0)
			},
			groups: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
		},
		{
			name:    "Transitional with an ML-DSA-87 leaf under ECDSA P-384",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, mldsa87, 0)
			},
			groups: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
		},
		{
			name:    "PostQuantum with ML-DSA-87",
			profile: cnsa.PostQuantum,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, mldsa87, 0)
				return root, root.intermediate(t, mldsa87, 0).leaf(t, mldsa87, 0)
			},
			groups: []tls.CurveID{tls.MLKEM1024},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, cert := tt.chain(t)
			server := mustTLS(t, tt.profile, &tls.Config{Certificates: []tls.Certificate{cert}})
			client := mustTLS(t, tt.profile, &tls.Config{RootCAs: root.pool(), ServerName: serverName})

			srv, cli := handshake(t, server, client)
			if srv.err != nil || cli.err != nil {
				t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
			}
			for side, state := range map[string]tls.ConnectionState{"server": srv.state, "client": cli.state} {
				if state.Version != tls.VersionTLS13 {
					t.Errorf("%s negotiated %s, want TLS 1.3", side, tls.VersionName(state.Version))
				}
				if !slices.Contains(tt.groups, state.CurveID) {
					t.Errorf("%s negotiated %v, want one of %v", side, state.CurveID, tt.groups)
				}
				if state.DidResume {
					t.Errorf("%s resumed a session", side)
				}
			}
			t.Logf("negotiated %s with %v", tls.CipherSuiteName(cli.state.CipherSuite), cli.state.CurveID)
		})
	}
}

// TestTLSPeerCertificates connects a restricted client to an unrestricted
// server, so that only the client's check of the server's chain can fail.
func TestTLSPeerCertificates(t *testing.T) {
	tests := []struct {
		name    string
		profile cnsa.Profile
		chain   func(t *testing.T) (*authority, tls.Certificate)
		want    string // empty if the chain is acceptable
	}{
		{
			name:    "ECDSA P-256 leaf",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, p256, 0)
			},
			want: "not P-384",
		},
		{
			name:    "RSA leaf",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, rsa3072, 0)
			},
			want: "RSA public key in a leaf certificate",
		},
		{
			name:    "Ed25519 leaf",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, ed25519Key, 0)
			},
			want: "Ed25519 public key is not a CNSA algorithm",
		},
		{
			name:    "ML-DSA-65 leaf",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, mldsa65, 0)
			},
			want: "not ML-DSA-87",
		},
		{
			name:    "leaf signed with SHA-256",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, p384, x509.ECDSAWithSHA256)
			},
			want: "signed with ECDSA-SHA256",
		},
		{
			name:    "intermediate signed with SHA-512",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.intermediate(t, p384, x509.ECDSAWithSHA512).leaf(t, p384, 0)
			},
			want: "signed with ECDSA-SHA512",
		},
		{
			name:    "ECDSA P-256 intermediate",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.intermediate(t, p256, 0).leaf(t, p384, x509.ECDSAWithSHA384)
			},
			want: "not P-384",
		},
		{
			name:    "RSA 2048 root",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, rsa2048, x509.SHA384WithRSA)
				return root, root.leaf(t, p384, x509.SHA384WithRSA)
			},
			want: "2048 bits",
		},
		{
			// Nothing relies on the signature of a trust anchor.
			name:    "root self-signed with SHA-256",
			profile: cnsa.Transitional,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, x509.ECDSAWithSHA256)
				return root, root.leaf(t, p384, 0)
			},
		},
		{
			name:    "PostQuantum with an ECDSA P-384 leaf",
			profile: cnsa.PostQuantum,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, mldsa87, 0)
				return root, root.leaf(t, p384, 0)
			},
			want: "ECDSA public key is not allowed by the PostQuantum profile",
		},
		{
			name:    "PostQuantum with an ECDSA P-384 root",
			profile: cnsa.PostQuantum,
			chain: func(t *testing.T) (*authority, tls.Certificate) {
				root := newRoot(t, p384, 0)
				return root, root.leaf(t, mldsa87, 0)
			},
			want: "signed with ECDSA-SHA384",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, cert := tt.chain(t)
			server := &tls.Config{
				Certificates: []tls.Certificate{cert},
				// Go does not enable pure ML-KEM-1024 by default, and the
				// PostQuantum profile offers nothing else.
				CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024, tls.CurveP384},
			}
			client := mustTLS(t, tt.profile, &tls.Config{RootCAs: root.pool(), ServerName: serverName})

			_, cli := handshake(t, server, client)
			if tt.want == "" {
				if cli.err != nil {
					t.Fatalf("client rejected the server: %v", cli.err)
				}
				return
			}
			wantErr(t, "client handshake", cli.err, tt.want)
		})
	}
}

// TestTLSOneCompliantChain checks that a peer is accepted when one of several
// valid chains meets the profile, as happens with cross-signed authorities.
func TestTLSOneCompliantChain(t *testing.T) {
	good := newRoot(t, p384, 0)
	legacy := newRoot(t, rsa2048, x509.SHA384WithRSA)

	// The same intermediate key and name, signed by both roots.
	inter := good.intermediate(t, p384, 0)
	_, crossDER := issue(t, caTemplate("intermediate"), legacy.cert, inter.key.Public(), legacy.key, x509.SHA384WithRSA)
	cert := inter.leaf(t, p384, 0)
	cert.Certificate = append(cert.Certificate, crossDER)

	pool := good.pool()
	pool.AddCert(legacy.cert)

	var chains int
	client := mustTLS(t, cnsa.Transitional, &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			chains = len(cs.VerifiedChains)
			return nil
		},
	})
	_, cli := handshake(t, &tls.Config{Certificates: []tls.Certificate{cert}}, client)
	if cli.err != nil {
		t.Fatalf("client rejected the server: %v", cli.err)
	}
	if chains != 2 {
		t.Fatalf("the client verified %d chains, want 2 for the test to mean anything", chains)
	}

	// With only the legacy root trusted, no chain meets the profile.
	client = mustTLS(t, cnsa.Transitional, &tls.Config{RootCAs: legacy.pool(), ServerName: serverName})
	_, cli = handshake(t, &tls.Config{Certificates: []tls.Certificate{cert}}, client)
	wantErr(t, "client handshake", cli.err, "2048 bits")
}

func TestTLSKeyExchange(t *testing.T) {
	root := newRoot(t, p384, 0)
	cert := root.leaf(t, p384, 0)

	tests := []struct {
		name    string
		profile cnsa.Profile
		groups  []tls.CurveID // of the unrestricted server
		want    tls.CurveID   // zero if the handshake must fail
	}{
		{"Transitional falls back to ECDH P-384", cnsa.Transitional, []tls.CurveID{tls.CurveP384}, tls.CurveP384},
		{"Transitional uses pure ML-KEM-1024", cnsa.Transitional, []tls.CurveID{tls.MLKEM1024, tls.CurveP256}, tls.MLKEM1024},
		{"Transitional refuses ECDH P-256", cnsa.Transitional, []tls.CurveID{tls.CurveP256, tls.SecP256r1MLKEM768}, 0},
		{"PostQuantum refuses the hybrid", cnsa.PostQuantum, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.profile == cnsa.PostQuantum {
				needMLDSA(t)
			}
			server := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: tt.groups}
			client := mustTLS(t, tt.profile, &tls.Config{RootCAs: root.pool(), ServerName: serverName})
			_, cli := handshake(t, server, client)
			if tt.want == 0 {
				// The server finds no group in common and aborts before any
				// certificate is sent.
				wantErr(t, "client handshake", cli.err, "handshake failure")
				return
			}
			if cli.err != nil {
				t.Fatalf("handshake failed: %v", cli.err)
			}
			if got := cli.state.CurveID; got != tt.want {
				t.Errorf("negotiated %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTLSMutualAuthentication(t *testing.T) {
	root := newRoot(t, p384, 0)
	server := mustTLS(t, cnsa.Transitional, &tls.Config{
		Certificates: []tls.Certificate{root.leaf(t, p384, 0)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    root.pool(),
	})

	t.Run("compliant client certificate", func(t *testing.T) {
		client := mustTLS(t, cnsa.Transitional, &tls.Config{
			Certificates: []tls.Certificate{root.leaf(t, p384, 0)},
			RootCAs:      root.pool(),
			ServerName:   serverName,
		})
		srv, cli := handshake(t, server, client)
		if srv.err != nil || cli.err != nil {
			t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
		}
		if len(srv.state.PeerCertificates) == 0 {
			t.Error("the server saw no client certificate")
		}
	})

	t.Run("ECDSA P-256 client certificate", func(t *testing.T) {
		// An unrestricted client, so that only the server can object.
		client := &tls.Config{
			Certificates: []tls.Certificate{root.leaf(t, p256, 0)},
			RootCAs:      root.pool(),
			ServerName:   serverName,
		}
		srv, cli := handshake(t, server, client)
		wantErr(t, "server handshake", srv.err, "not P-384")
		if cli.err == nil {
			t.Error("the client did not notice that the server rejected it")
		}
	})

	t.Run("no client certificate when none is requested", func(t *testing.T) {
		server := mustTLS(t, cnsa.Transitional, &tls.Config{Certificates: []tls.Certificate{root.leaf(t, p384, 0)}})
		client := mustTLS(t, cnsa.Transitional, &tls.Config{RootCAs: root.pool(), ServerName: serverName})
		srv, cli := handshake(t, server, client)
		if srv.err != nil || cli.err != nil {
			t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
		}
	})
}

func TestTLSConfigRejectsBase(t *testing.T) {
	root := newRoot(t, p384, 0)
	tests := []struct {
		name string
		base func(t *testing.T) *tls.Config
		want string
	}{
		{
			name: "InsecureSkipVerify",
			base: func(*testing.T) *tls.Config { return &tls.Config{InsecureSkipVerify: true} },
			want: "InsecureSkipVerify",
		},
		{
			name: "RequestClientCert",
			base: func(*testing.T) *tls.Config { return &tls.Config{ClientAuth: tls.RequestClientCert} },
			want: "without verifying them",
		},
		{
			name: "RequireAnyClientCert",
			base: func(*testing.T) *tls.Config { return &tls.Config{ClientAuth: tls.RequireAnyClientCert} },
			want: "without verifying them",
		},
		{
			name: "Encrypted Client Hello",
			base: func(*testing.T) *tls.Config { return &tls.Config{EncryptedClientHelloConfigList: []byte{0}} },
			want: "EncryptedClientHelloConfigList",
		},
		{
			name: "ECDSA P-256 certificate",
			base: func(t *testing.T) *tls.Config {
				return &tls.Config{Certificates: []tls.Certificate{root.leaf(t, p384, 0), root.leaf(t, p256, 0)}}
			},
			want: "not P-384 (Certificates[1])",
		},
		{
			name: "RSA certificate",
			base: func(t *testing.T) *tls.Config {
				return &tls.Config{Certificates: []tls.Certificate{root.leaf(t, rsa3072, 0)}}
			},
			want: "RSA public key in a leaf certificate",
		},
		{
			name: "certificate signed with SHA-256",
			base: func(t *testing.T) *tls.Config {
				return &tls.Config{Certificates: []tls.Certificate{root.leaf(t, p384, x509.ECDSAWithSHA256)}}
			},
			want: "signed with ECDSA-SHA256",
		},
		{
			name: "intermediate with an RSA 2048 key",
			base: func(t *testing.T) *tls.Config {
				weak := newRoot(t, rsa3072, x509.SHA384WithRSA).intermediate(t, rsa2048, x509.SHA384WithRSA)
				return &tls.Config{Certificates: []tls.Certificate{weak.leaf(t, p384, x509.SHA384WithRSA)}}
			},
			want: "2048 bits",
		},
		{
			name: "certificate without a chain",
			base: func(*testing.T) *tls.Config { return &tls.Config{Certificates: []tls.Certificate{{}}} },
			want: "no certificate",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cnsa.Transitional.TLSConfig(tt.base(t))
			wantErr(t, "TLSConfig", err, tt.want)
		})
	}
}

func TestTLSConfigPostQuantumRejectsClassicalCertificate(t *testing.T) {
	needMLDSA(t)
	root := newRoot(t, p384, 0)
	_, err := cnsa.PostQuantum.TLSConfig(&tls.Config{Certificates: []tls.Certificate{root.leaf(t, p384, 0)}})
	wantErr(t, "TLSConfig", err, "requires ML-DSA-87")
}

// TestTLSConfigPostQuantumWithoutMLDSA covers builds against v1.0.0 of the Go
// Cryptographic Module, which cannot meet the profile at all.
func TestTLSConfigPostQuantumWithoutMLDSA(t *testing.T) {
	if hasMLDSA() {
		t.Skip("ML-DSA is available in this build")
	}
	_, err := cnsa.PostQuantum.TLSConfig(nil)
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("TLSConfig: got %v, want an error wrapping errors.ErrUnsupported", err)
	}
}

func TestTLSConfigCopiesBase(t *testing.T) {
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2"},
		ServerName: serverName,
	}
	cfg := mustTLS(t, cnsa.Transitional, base)
	if cfg == base {
		t.Fatal("TLSConfig returned base itself")
	}
	if base.MinVersion != tls.VersionTLS12 || base.MaxVersion != 0 || base.CurvePreferences != nil ||
		base.SessionTicketsDisabled || base.VerifyConnection != nil {
		t.Errorf("TLSConfig modified base: %+v", base)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions are %x to %x, want TLS 1.3 only", cfg.MinVersion, cfg.MaxVersion)
	}
	if !cfg.SessionTicketsDisabled {
		t.Error("session tickets are enabled")
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "h2" || cfg.ServerName != serverName {
		t.Errorf("unrelated fields were not preserved: %+v", cfg)
	}

	if cfg := mustTLS(t, cnsa.Transitional, nil); cfg.MinVersion != tls.VersionTLS13 {
		t.Error("a nil base did not produce a restricted configuration")
	}
}

func TestTLSConfigKeepsVerifyConnection(t *testing.T) {
	root := newRoot(t, p384, 0)
	sentinel := errors.New("rejected by the application")
	var calls int
	base := &tls.Config{
		RootCAs:    root.pool(),
		ServerName: serverName,
		VerifyConnection: func(tls.ConnectionState) error {
			calls++
			return sentinel
		},
	}
	client := mustTLS(t, cnsa.Transitional, base)

	// A compliant server reaches the application's callback.
	_, cli := handshake(t, &tls.Config{Certificates: []tls.Certificate{root.leaf(t, p384, 0)}}, client)
	if !errors.Is(cli.err, sentinel) || calls != 1 {
		t.Fatalf("got error %v after %d calls, want the application's error after 1 call", cli.err, calls)
	}

	// A server that fails the profile does not.
	_, cli = handshake(t, &tls.Config{Certificates: []tls.Certificate{root.leaf(t, p256, 0)}}, client)
	wantErr(t, "client handshake", cli.err, "not P-384")
	if calls != 1 {
		t.Errorf("the application's callback ran %d times, want 1", calls)
	}
}

func TestTLSGetCertificate(t *testing.T) {
	root := newRoot(t, p384, 0)
	good, bad := root.leaf(t, p384, 0), root.leaf(t, p256, 0)
	client := &tls.Config{RootCAs: root.pool(), ServerName: serverName}

	for _, tt := range []struct {
		name string
		cert *tls.Certificate
		want string
	}{
		{"compliant", &good, ""},
		{"ECDSA P-256", &bad, "not P-384"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := mustTLS(t, cnsa.Transitional, &tls.Config{
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return tt.cert, nil },
			})
			srv, cli := handshake(t, server, client)
			if tt.want == "" {
				if srv.err != nil || cli.err != nil {
					t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
				}
				return
			}
			wantErr(t, "server handshake", srv.err, tt.want)
		})
	}
}

func TestTLSGetClientCertificate(t *testing.T) {
	root := newRoot(t, p384, 0)
	good, bad := root.leaf(t, p384, 0), root.leaf(t, p256, 0)
	// An unrestricted server that asks for a certificate but accepts none.
	server := &tls.Config{
		Certificates: []tls.Certificate{root.leaf(t, p384, 0)},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    root.pool(),
	}

	for _, tt := range []struct {
		name  string
		cert  *tls.Certificate
		want  string
		certs int // client certificates the server should see
	}{
		{"compliant", &good, "", 1},
		{"none", &tls.Certificate{}, "", 0},
		{"ECDSA P-256", &bad, "not P-384", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := mustTLS(t, cnsa.Transitional, &tls.Config{
				RootCAs:    root.pool(),
				ServerName: serverName,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return tt.cert, nil
				},
			})
			srv, cli := handshake(t, server, client)
			if tt.want != "" {
				wantErr(t, "client handshake", cli.err, tt.want)
				return
			}
			if srv.err != nil || cli.err != nil {
				t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
			}
			if got := len(srv.state.PeerCertificates); got != tt.certs {
				t.Errorf("the server saw %d client certificates, want %d", got, tt.certs)
			}
		})
	}
}

func TestTLSGetConfigForClient(t *testing.T) {
	root := newRoot(t, p384, 0)
	good, bad := root.leaf(t, p384, 0), root.leaf(t, p256, 0)
	client := &tls.Config{RootCAs: root.pool(), ServerName: serverName}

	t.Run("the returned configuration is restricted", func(t *testing.T) {
		server := mustTLS(t, cnsa.Transitional, &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				// Deliberately loose: TLS 1.2 only.
				return &tls.Config{Certificates: []tls.Certificate{good}, MaxVersion: tls.VersionTLS12}, nil
			},
		})
		srv, cli := handshake(t, server, client)
		if srv.err != nil || cli.err != nil {
			t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
		}
		if cli.state.Version != tls.VersionTLS13 {
			t.Errorf("negotiated %s, want TLS 1.3", tls.VersionName(cli.state.Version))
		}
	})

	t.Run("a returned configuration that cannot meet the profile fails", func(t *testing.T) {
		server := mustTLS(t, cnsa.Transitional, &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return &tls.Config{Certificates: []tls.Certificate{bad}}, nil
			},
		})
		srv, _ := handshake(t, server, client)
		wantErr(t, "server handshake", srv.err, "not P-384")
	})

	t.Run("nil falls back to the outer configuration", func(t *testing.T) {
		server := mustTLS(t, cnsa.Transitional, &tls.Config{
			Certificates:       []tls.Certificate{good},
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil },
		})
		srv, cli := handshake(t, server, client)
		if srv.err != nil || cli.err != nil {
			t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
		}
	})
}

// TestTLSNoResumption checks both sides: a restricted server issues no
// tickets, and a restricted client does not use the tickets of another server.
func TestTLSNoResumption(t *testing.T) {
	root := newRoot(t, p384, 0)
	cert := root.leaf(t, p384, 0)
	clientBase := func() *tls.Config {
		return &tls.Config{
			RootCAs:            root.pool(),
			ServerName:         serverName,
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		}
	}
	tests := []struct {
		name           string
		server, client *tls.Config
		wantResumed    bool
	}{
		{
			name:        "unrestricted peers resume",
			server:      &tls.Config{Certificates: []tls.Certificate{cert}},
			client:      clientBase(),
			wantResumed: true,
		},
		{
			name:   "restricted server",
			server: mustTLS(t, cnsa.Transitional, &tls.Config{Certificates: []tls.Certificate{cert}}),
			client: clientBase(),
		},
		{
			name:   "restricted client",
			server: &tls.Config{Certificates: []tls.Certificate{cert}},
			client: mustTLS(t, cnsa.Transitional, clientBase()),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var resumed bool
			for i := range 2 {
				srv, cli := handshake(t, tt.server, tt.client)
				if srv.err != nil || cli.err != nil {
					t.Fatalf("handshake %d failed: server: %v, client: %v", i, srv.err, cli.err)
				}
				resumed = cli.state.DidResume
			}
			if resumed != tt.wantResumed {
				t.Errorf("second handshake resumed: %v, want %v", resumed, tt.wantResumed)
			}
		})
	}
}

func TestCheckChain(t *testing.T) {
	root := newRoot(t, p384, 0)
	inter := root.intermediate(t, p384, 0)
	leaf := inter.leaf(t, p384, 0)

	if err := cnsa.Transitional.CheckChain([]*x509.Certificate{leaf.Leaf, inter.cert, root.cert}); err != nil {
		t.Errorf("compliant chain: %v", err)
	}
	// A chain of one is a leaf that is trusted directly.
	if err := cnsa.Transitional.CheckChain([]*x509.Certificate{leaf.Leaf}); err != nil {
		t.Errorf("directly trusted leaf: %v", err)
	}
	wantErr(t, "empty chain", cnsa.Transitional.CheckChain(nil), "empty certificate chain")
	wantErr(t, "nil certificate", cnsa.Transitional.CheckChain([]*x509.Certificate{leaf.Leaf, nil}), "certificate 1 of the chain is nil")
	wantErr(t, "certificate without a key", cnsa.Transitional.CheckChain([]*x509.Certificate{{}}), "not a CNSA algorithm")
	wantErr(t, "RSA key without a modulus", cnsa.Transitional.CheckChain([]*x509.Certificate{leaf.Leaf, {PublicKey: &rsa.PublicKey{E: 65537}}}), "RSA modulus is 0 bits")
	// A nil public key is one of the malformed inputs that is reported as an
	// error. Other hand-built keys are outside the contract of CheckChain.
	wantErr(t, "nil RSA key", cnsa.Transitional.CheckChain([]*x509.Certificate{leaf.Leaf, {PublicKey: (*rsa.PublicKey)(nil)}}), "RSA public key is nil")
	wantErr(t, "nil ECDSA key", cnsa.Transitional.CheckChain([]*x509.Certificate{{PublicKey: (*ecdsa.PublicKey)(nil)}}), "ECDSA public key is nil")
	wantErr(t, "nil ML-DSA key", cnsa.Transitional.CheckChain([]*x509.Certificate{{PublicKey: (*mldsa.PublicKey)(nil)}}), "ML-DSA public key is nil")
	wantErr(t, "nil ML-DSA key, PostQuantum", cnsa.PostQuantum.CheckChain([]*x509.Certificate{{PublicKey: (*mldsa.PublicKey)(nil)}}), "ML-DSA public key is nil")
	wantErr(t, "ECDSA key without a curve", cnsa.Transitional.CheckChain([]*x509.Certificate{{PublicKey: &ecdsa.PublicKey{}}}), "not P-384")

	// An RSA key is acceptable for an authority but not for a leaf.
	rsaRoot := newRoot(t, rsa3072, x509.SHA384WithRSA)
	wantErr(t, "RSA leaf", cnsa.Transitional.CheckChain([]*x509.Certificate{rsaRoot.cert}), "RSA public key in a leaf certificate")
	wantErr(t, "PostQuantum", cnsa.PostQuantum.CheckChain([]*x509.Certificate{leaf.Leaf, inter.cert, root.cert}), "requires ML-DSA-87")
}

func TestCheckTLSCertificate(t *testing.T) {
	root := newRoot(t, p384, 0)
	cert := root.leaf(t, p384, 0)
	if err := cnsa.Transitional.CheckTLSCertificate(&cert); err != nil {
		t.Errorf("compliant certificate: %v", err)
	}

	// The leaf is parsed when Leaf is not set.
	cert.Leaf = nil
	if err := cnsa.Transitional.CheckTLSCertificate(&cert); err != nil {
		t.Errorf("compliant certificate without Leaf: %v", err)
	}
	weak := root.leaf(t, p256, 0)
	weak.Leaf = nil
	wantErr(t, "P-256 without Leaf", cnsa.Transitional.CheckTLSCertificate(&weak), "not P-384")

	wantErr(t, "nil", cnsa.Transitional.CheckTLSCertificate(nil), "no certificate")
	wantErr(t, "garbage", cnsa.Transitional.CheckTLSCertificate(&tls.Certificate{Certificate: [][]byte{{1, 2, 3}}}), "parsing certificate 0")
}

// TestTLSCertificateIgnoresLeaf checks that the encoded certificate is what
// gets checked, whatever the cached Leaf says.
func TestTLSCertificateIgnoresLeaf(t *testing.T) {
	root := newRoot(t, p384, 0)
	const want = "signed with ECDSA-SHA256"

	for _, tt := range []struct {
		name string
		leaf func(t *testing.T, weak *x509.Certificate) *x509.Certificate
	}{
		{"Leaf of another certificate", func(t *testing.T, _ *x509.Certificate) *x509.Certificate {
			return root.leaf(t, p384, 0).Leaf
		}},
		// The same encoding, so comparing Raw does not catch it.
		{"Leaf with altered fields", func(_ *testing.T, weak *x509.Certificate) *x509.Certificate {
			forged := *weak
			forged.SignatureAlgorithm = x509.ECDSAWithSHA384
			return &forged
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			weak := root.leaf(t, p384, x509.ECDSAWithSHA256)
			weak.Leaf = tt.leaf(t, weak.Leaf)

			wantErr(t, "CheckTLSCertificate", cnsa.Transitional.CheckTLSCertificate(&weak), want)

			_, err := cnsa.Transitional.TLSConfig(&tls.Config{Certificates: []tls.Certificate{weak}})
			wantErr(t, "TLSConfig", err, want)

			server := mustTLS(t, cnsa.Transitional, &tls.Config{
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &weak, nil },
			})
			srv, _ := handshake(t, server, &tls.Config{RootCAs: root.pool(), ServerName: serverName})
			wantErr(t, "server handshake", srv.err, want)

			client := mustTLS(t, cnsa.Transitional, &tls.Config{
				RootCAs:    root.pool(),
				ServerName: serverName,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &weak, nil
				},
			})
			_, cli := handshake(t, &tls.Config{
				Certificates: []tls.Certificate{root.leaf(t, p384, 0)},
				ClientAuth:   tls.RequireAnyClientCert,
			}, client)
			wantErr(t, "client handshake", cli.err, want)
		})
	}
}

// TestTLSProfileRunsBeforeVerifyPeerCertificate checks that the callback of
// the application only sees chains that passed the profile. crypto/tls hands
// it the very certificates that the profile inspects, so a callback that ran
// first could change them.
func TestTLSProfileRunsBeforeVerifyPeerCertificate(t *testing.T) {
	root := newRoot(t, p384, 0)
	var calls int
	client := mustTLS(t, cnsa.Transitional, &tls.Config{
		RootCAs:    root.pool(),
		ServerName: serverName,
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			calls++
			for _, chain := range chains {
				chain[0].SignatureAlgorithm = x509.ECDSAWithSHA384
			}
			return nil
		},
	})

	weak := root.leaf(t, p384, x509.ECDSAWithSHA256)
	_, cli := handshake(t, &tls.Config{Certificates: []tls.Certificate{weak}}, client)
	wantErr(t, "client handshake", cli.err, "signed with ECDSA-SHA256")
	if calls != 0 {
		t.Errorf("the application's callback ran %d times for a chain that fails the profile", calls)
	}

	// It still runs for a chain that passes.
	_, cli = handshake(t, &tls.Config{Certificates: []tls.Certificate{root.leaf(t, p384, 0)}}, client)
	if cli.err != nil || calls != 1 {
		t.Errorf("got error %v after %d calls, want no error after 1 call", cli.err, calls)
	}
}

// TestTLSClientWithoutCertificate checks that the wrapped callbacks let a
// client through that was allowed not to present a certificate.
func TestTLSClientWithoutCertificate(t *testing.T) {
	root := newRoot(t, p384, 0)
	server := mustTLS(t, cnsa.Transitional, &tls.Config{
		Certificates: []tls.Certificate{root.leaf(t, p384, 0)},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    root.pool(),
	})
	srv, cli := handshake(t, server, &tls.Config{RootCAs: root.pool(), ServerName: serverName})
	if srv.err != nil || cli.err != nil {
		t.Fatalf("handshake failed: server: %v, client: %v", srv.err, cli.err)
	}
}

// TestTLSNameToCertificate covers the deprecated field that crypto/tls still
// selects certificates from by server name.
func TestTLSNameToCertificate(t *testing.T) {
	root := newRoot(t, p384, 0)
	first, second, named := root.leaf(t, p384, 0), root.leaf(t, p384, 0), root.leaf(t, p384, 0)
	weak := root.leaf(t, p256, 0)
	certs := []tls.Certificate{first, second} // the map is only used with more than one

	_, err := cnsa.Transitional.TLSConfig(&tls.Config{
		Certificates:      certs,
		NameToCertificate: map[string]*tls.Certificate{serverName: &weak},
	})
	wantErr(t, "P-256 entry", err, `not P-384 (NameToCertificate["cnsa.test"])`)

	_, err = cnsa.Transitional.TLSConfig(&tls.Config{
		Certificates:      certs,
		NameToCertificate: map[string]*tls.Certificate{serverName: nil},
	})
	wantErr(t, "nil entry", err, "no certificate")

	// A compliant entry is still the one that is served for its name.
	server := mustTLS(t, cnsa.Transitional, &tls.Config{
		Certificates:      certs,
		NameToCertificate: map[string]*tls.Certificate{serverName: &named, "alias.test": &named},
	})
	if server.NameToCertificate[serverName] != server.NameToCertificate["alias.test"] {
		t.Error("two names for one certificate no longer share it")
	}
	_, cli := handshake(t, server, &tls.Config{RootCAs: root.pool(), ServerName: serverName})
	if cli.err != nil {
		t.Fatalf("handshake failed: %v", cli.err)
	}
	if !cli.state.PeerCertificates[0].Equal(named.Leaf) {
		t.Error("the server did not present the certificate registered for the name")
	}
}

// TestTLSConfigOwnsCertificates checks that changing the certificates of base
// after the fact cannot put an unchecked certificate into the result.
func TestTLSConfigOwnsCertificates(t *testing.T) {
	root := newRoot(t, p384, 0)
	weak := root.leaf(t, p256, 0)
	client := &tls.Config{RootCAs: root.pool(), ServerName: serverName}

	served := func(t *testing.T, server *tls.Config) *x509.Certificate {
		t.Helper()
		_, cli := handshake(t, server, client)
		if cli.err != nil {
			t.Fatalf("handshake failed: %v", cli.err)
		}
		return cli.state.PeerCertificates[0]
	}

	t.Run("Certificates", func(t *testing.T) {
		good := root.leaf(t, p384, 0)
		want := good.Leaf
		base := &tls.Config{Certificates: []tls.Certificate{good}}
		server := mustTLS(t, cnsa.Transitional, base)

		base.Certificates[0] = weak
		if got := served(t, server); !got.Equal(want) {
			t.Errorf("the server presented %v after base changed", got.PublicKeyAlgorithm)
		}
	})

	t.Run("encoded chain", func(t *testing.T) {
		good := root.leaf(t, p384, 0)
		want := good.Leaf
		base := &tls.Config{Certificates: []tls.Certificate{good}}
		server := mustTLS(t, cnsa.Transitional, base)

		base.Certificates[0].Certificate[0] = weak.Certificate[0]
		if got := served(t, server); !got.Equal(want) {
			t.Error("the server presented a different certificate after base changed")
		}
	})

	// None of these fields matter to the profile, but the copy is documented
	// as independent of base.
	t.Run("staple, timestamps and signature algorithms", func(t *testing.T) {
		good := root.leaf(t, p384, 0)
		good.OCSPStaple = []byte("staple")
		good.SignedCertificateTimestamps = [][]byte{[]byte("timestamp")}
		good.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384}
		base := &tls.Config{Certificates: []tls.Certificate{good}}
		server := mustTLS(t, cnsa.Transitional, base)

		orig := &base.Certificates[0]
		orig.OCSPStaple[0] = 'X'
		orig.SignedCertificateTimestamps[0][0] = 'X'
		orig.SignedCertificateTimestamps[0] = nil
		orig.SupportedSignatureAlgorithms[0] = tls.ECDSAWithP256AndSHA256

		got := server.Certificates[0]
		if string(got.OCSPStaple) != "staple" {
			t.Errorf("OCSPStaple is %q after base changed", got.OCSPStaple)
		}
		if len(got.SignedCertificateTimestamps) != 1 || string(got.SignedCertificateTimestamps[0]) != "timestamp" {
			t.Errorf("SignedCertificateTimestamps is %q after base changed", got.SignedCertificateTimestamps)
		}
		if len(got.SupportedSignatureAlgorithms) != 1 || got.SupportedSignatureAlgorithms[0] != tls.ECDSAWithP384AndSHA384 {
			t.Errorf("SupportedSignatureAlgorithms is %v after base changed", got.SupportedSignatureAlgorithms)
		}
	})

	t.Run("NameToCertificate", func(t *testing.T) {
		first, second, named := root.leaf(t, p384, 0), root.leaf(t, p384, 0), root.leaf(t, p384, 0)
		want := named.Leaf
		base := &tls.Config{
			Certificates:      []tls.Certificate{first, second},
			NameToCertificate: map[string]*tls.Certificate{serverName: &named},
		}
		server := mustTLS(t, cnsa.Transitional, base)

		named = weak                               // the certificate the map points to
		base.NameToCertificate[serverName] = &weak // and the map itself
		if got := served(t, server); !got.Equal(want) {
			t.Error("the server presented a different certificate after base changed")
		}
	})
}

// rsaPublicKey returns an RSA public key with a modulus of the given size and
// no known private key.
func rsaPublicKey(bits, e int) *rsa.PublicKey {
	n := big.NewInt(1)
	n.SetBit(n, bits-1, 1)
	return &rsa.PublicKey{N: n, E: e}
}

var rsaParameterTests = []struct {
	name string
	bits int
	e    int
	want string // empty if the key is acceptable
}{
	{"3072 bits", 3072, 65537, ""},
	{"4096 bits", 4096, 65537, ""},
	{"largest exponent that fits", 3072, 1<<31 - 1, ""},
	{"2048 bits", 2048, 65537, "RSA modulus is 2048 bits, not 3072 or 4096"},
	{"3584 bits", 3584, 65537, "RSA modulus is 3584 bits, not 3072 or 4096"},
	{"8192 bits", 8192, 65537, "RSA modulus is 8192 bits, not 3072 or 4096"},
	{"exponent 3", 3072, 3, "RSA public exponent is 3"},
	{"exponent 65535", 3072, 65535, "RSA public exponent is 65535"},
	{"even exponent", 3072, 65538, "RSA public exponent is 65538"},
}

func TestCheckChainRSAParameters(t *testing.T) {
	root := newRoot(t, p384, 0)
	leaf := root.leaf(t, p384, 0)
	for _, tt := range rsaParameterTests {
		t.Run(tt.name, func(t *testing.T) {
			// CheckChain inspects certificates without verifying them, so an
			// authority certificate for a key nobody holds is enough.
			authority, _ := issue(t, caTemplate("rsa"), root.cert, rsaPublicKey(tt.bits, tt.e), root.key, 0)
			err := cnsa.Transitional.CheckChain([]*x509.Certificate{leaf.Leaf, authority, root.cert})
			if tt.want == "" {
				if err != nil {
					t.Fatalf("got %v, want no error", err)
				}
				return
			}
			wantErr(t, "CheckChain", err, tt.want)
		})
	}
}
