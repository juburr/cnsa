// Package cnsa configures Go's TLS and SSH implementations to use only the
// algorithms of the NSA's Commercial National Security Algorithm (CNSA) Suite.
//
// A [Profile] selects which algorithms are acceptable. [Transitional] prefers
// the quantum-resistant CNSA 2.0 algorithms and still accepts the CNSA 1.0
// algorithms, so that it can talk to peers that have not migrated yet.
// [PostQuantum] accepts the CNSA 2.0 algorithms only.
//
//	cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{
//		Certificates: []tls.Certificate{cert},
//	})
//
// The package builds on the FIPS 140-3 mode of the Go standard library and
// refuses to produce a configuration unless that mode is enabled. See
// https://go.dev/doc/security/fips140 for how to enable it.
//
// # Limitations
//
// The package can only restrict what the standard library lets a caller
// restrict, and it does not make a system CNSA compliant on its own. In
// particular, crypto/tls offers no way to remove TLS_AES_128_GCM_SHA256 from
// TLS 1.3, and a Go server in FIPS 140-3 mode selects that cipher suite
// whenever the client offers it. The README lists every known gap.
package cnsa

import (
	"crypto/fips140"
	"errors"
	"fmt"
)

// A Profile selects the set of algorithms that a configuration accepts.
//
// The zero value is not a valid profile, so a Profile that was never set
// produces an error instead of a weaker configuration.
type Profile int

const (
	// Transitional prefers the CNSA 2.0 algorithms and also accepts the
	// CNSA 1.0 algorithms. Use it while peers and certificate authorities
	// are still migrating to ML-KEM and ML-DSA.
	Transitional Profile = iota + 1

	// PostQuantum accepts the CNSA 2.0 algorithms only: ML-KEM-1024 for key
	// establishment and ML-DSA-87 for signatures.
	PostQuantum
)

// String returns the name of the profile.
func (p Profile) String() string {
	switch p {
	case Transitional:
		return "Transitional"
	case PostQuantum:
		return "PostQuantum"
	default:
		return fmt.Sprintf("Profile(%d)", int(p))
	}
}

// ErrFIPSRequired is returned when the program is not running in the FIPS
// 140-3 mode of the Go standard library.
var ErrFIPSRequired = errors.New("cnsa: FIPS 140-3 mode is not enabled (build with GOFIPS140 or set GODEBUG=fips140=on)")

// check reports whether p is a known profile and whether the program can
// honor it at all.
func (p Profile) check() error {
	if p != Transitional && p != PostQuantum {
		return fmt.Errorf("cnsa: unknown profile %v", p)
	}
	if !fips140.Enabled() {
		return ErrFIPSRequired
	}
	return nil
}
