// The tests need the FIPS 140-3 mode, like every program that uses the
// package.
//
//go:debug fips140=on

package cnsa_test

import (
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/juburr/cnsa/v2"
)

func TestMain(m *testing.M) {
	if os.Getenv("CNSA_TEST_FIPS_OFF") == "" && !fips140.Enabled() {
		// A GODEBUG=fips140=off in the environment overrides the directive
		// above, and every test would fail for the same reason.
		fmt.Fprintln(os.Stderr, "the tests need FIPS 140-3 mode: unset GODEBUG=fips140=off")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestProfileString(t *testing.T) {
	for p, want := range map[cnsa.Profile]string{
		cnsa.Transitional: "Transitional",
		cnsa.PostQuantum:  "PostQuantum",
		cnsa.Profile(0):   "Profile(0)",
		cnsa.Profile(7):   "Profile(7)",
	} {
		if got := p.String(); got != want {
			t.Errorf("Profile(%d).String() = %q, want %q", int(p), got, want)
		}
	}
}

func TestUnknownProfile(t *testing.T) {
	for _, p := range []cnsa.Profile{0, 3, -1} {
		if _, err := p.TLSConfig(nil); err == nil || !strings.Contains(err.Error(), "unknown profile") {
			t.Errorf("%v.TLSConfig: got %v, want an unknown profile error", p, err)
		}
		if err := p.CheckChain(nil); err == nil || !strings.Contains(err.Error(), "unknown profile") {
			t.Errorf("%v.CheckChain: got %v, want an unknown profile error", p, err)
		}
		if _, err := p.SSHClientConfig("user", nil); err == nil || !strings.Contains(err.Error(), "unknown profile") {
			t.Errorf("%v.SSHClientConfig: got %v, want an unknown profile error", p, err)
		}
	}
}

// TestFIPSRequired runs the test binary again with FIPS 140-3 mode switched
// off, because the mode cannot change while a program runs.
func TestFIPSRequired(t *testing.T) {
	if os.Getenv("CNSA_TEST_FIPS_OFF") != "" {
		if fips140.Enabled() {
			t.Fatal("FIPS 140-3 mode is still enabled in the child process")
		}
		if _, err := cnsa.Transitional.TLSConfig(&tls.Config{}); !errors.Is(err, cnsa.ErrFIPSRequired) {
			t.Errorf("TLSConfig: got %v, want ErrFIPSRequired", err)
		}
		if err := cnsa.Transitional.CheckChain(nil); !errors.Is(err, cnsa.ErrFIPSRequired) {
			t.Errorf("CheckChain: got %v, want ErrFIPSRequired", err)
		}
		if err := cnsa.Transitional.CheckTLSCertificate(&tls.Certificate{}); !errors.Is(err, cnsa.ErrFIPSRequired) {
			t.Errorf("CheckTLSCertificate: got %v, want ErrFIPSRequired", err)
		}
		if _, err := cnsa.Transitional.SSHServerConfig(nil, nil); !errors.Is(err, cnsa.ErrFIPSRequired) {
			t.Errorf("SSHServerConfig: got %v, want ErrFIPSRequired", err)
		}
		if _, err := cnsa.Transitional.SSHClientConfig("user", nil); !errors.Is(err, cnsa.ErrFIPSRequired) {
			t.Errorf("SSHClientConfig: got %v, want ErrFIPSRequired", err)
		}
		if err := cnsa.Transitional.CheckSSHPublicKey(nil); !errors.Is(err, cnsa.ErrFIPSRequired) {
			t.Errorf("CheckSSHPublicKey: got %v, want ErrFIPSRequired", err)
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestFIPSRequired$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=off", "CNSA_TEST_FIPS_OFF=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PASS: TestFIPSRequired") {
		t.Fatalf("the child process did not run the test:\n%s", out)
	}
}
