package cnsa_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juburr/cnsa"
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
