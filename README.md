<div align="center">
  <img align="center" width="200" src="assets/logos/cnsa.png" alt="CNSA">
  <h1>CNSA for Go</h1>
  <i>Restrict Go's TLS and SSH to the algorithms of the NSA's Commercial National Security Algorithm Suite, including ML-KEM-1024 and ML-DSA-87.</i><br /><br />
</div>

## Summary

This package narrows `crypto/tls` and `golang.org/x/crypto/ssh` from what Go's FIPS 140-3 mode allows down to what the CNSA suite allows. FIPS 140-3 mode on its own still accepts P-256, RSA 2048, SHA-256 signatures, TLS 1.2 and the smaller ML-KEM and ML-DSA parameter sets; CNSA does not.

```go
cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{
	Certificates: []tls.Certificate{cert},
})
```

There are two profiles. `cnsa.Transitional`, above, prefers the quantum-resistant CNSA 2.0 algorithms and still accepts CNSA 1.0. `cnsa.PostQuantum` accepts CNSA 2.0 only. [Profiles](#profiles) compares them.

Everything fails closed. A configuration is refused when it is created if FIPS 140-3 mode is off, if a certificate or host key you configured does not meet the profile, or if the settings you passed in would accept a certificate without verifying it. A certificate that one of your callbacks supplies later is checked when it is used, and fails that handshake. Whether a TLS server asks its clients for a certificate at all remains your decision; see [TLS](#tls).

> [!IMPORTANT]
> This package does not make a system CNSA compliant on its own. It can only restrict what the Go standard library lets a caller restrict, and one gap matters in particular: **Go cannot disable `TLS_AES_128_GCM_SHA256` in TLS 1.3**, and two Go programs talking to each other always negotiate it. Read [Known limitations](#known-limitations) before you rely on it.

## Requirements

- Go 1.27 or later.
- FIPS 140-3 mode, enabled as described under [Enabling FIPS 140-3 mode](#enabling-fips-140-3-mode).

```sh
go get github.com/juburr/cnsa/v2
```

## Profiles

A `cnsa.Profile` selects which algorithms are acceptable. The zero value is not a valid profile.

| | `cnsa.Transitional` | `cnsa.PostQuantum` |
| --- | --- | --- |
| Purpose | Prefer CNSA 2.0, still accept CNSA 1.0 | CNSA 2.0 only |
| TLS version | 1.3 | 1.3 |
| TLS key exchange | ML-KEM-1024, P-384 + ML-KEM-1024 hybrid, ECDH P-384 | ML-KEM-1024 |
| TLS leaf certificate key | ML-DSA-87 or ECDSA P-384 | ML-DSA-87 |
| TLS authority key | ML-DSA-87, ECDSA P-384, or RSA of 3072 or 4096 bits | ML-DSA-87 |
| TLS certificate signatures | ML-DSA-87, or SHA-384 with ECDSA, RSA or RSA-PSS | ML-DSA-87 |
| SSH | Supported, see [SSH](#ssh) | Not available |

### Choosing a profile

**Use `Transitional`** while your peers or certificate authorities are still migrating. It is the only profile that works with ECDSA P-384 certificates, with peers that have no ML-KEM, and with SSH. Two `Transitional` peers already negotiate a post-quantum key exchange with each other; the profile only falls back to ECDH P-384 for a peer that offers nothing better.

**Use `PostQuantum`** when a connection must not fall back to a CNSA 1.0 algorithm. It needs all of the following, and refuses to start or to connect otherwise:

- **An ML-DSA-87 certificate chain** on every side that presents a certificate: the leaf, every intermediate and the trust anchor.
- **A peer that offers pure ML-KEM-1024.** Go does not enable it by default, so a Go peer has to use this package or list `tls.MLKEM1024` in `CurvePreferences`. OpenSSL 3.0 does not implement it.
- **Version v1.26.0 or later of the Go Cryptographic Module**, because v1.0.0 has no ML-DSA.

The two profiles interoperate in one direction only. A `Transitional` peer accepts a `PostQuantum` peer, since ML-KEM-1024 and ML-DSA-87 are in both. A `PostQuantum` peer rejects a `Transitional` peer that presents an ECDSA or RSA chain.

A profile is an ordinary value, so a program can choose it from its own configuration and move to `PostQuantum` without a code change:

```go
profile := cnsa.Transitional
if os.Getenv("TLS_PROFILE") == "post-quantum" {
	profile = cnsa.PostQuantum
}
cfg, err := profile.TLSConfig(base)
```

## TLS

`TLSConfig` takes the configuration you would have written anyway and returns a restricted copy. It works for servers and for clients.

```go
// Server
cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
if err != nil {
	log.Fatal(err)
}
cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{
	Certificates: []tls.Certificate{cert},
})
if err != nil {
	log.Fatal(err) // FIPS mode is off, or the certificate does not meet the profile
}
srv := &http.Server{Addr: ":8443", TLSConfig: cfg}
log.Fatal(srv.ListenAndServeTLS("", ""))
```

```go
// Client
cfg, err := cnsa.Transitional.TLSConfig(&tls.Config{RootCAs: roots})
if err != nil {
	log.Fatal(err)
}
client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
```

A server does not authenticate its clients unless you ask for it. For mutual TLS, set `ClientAuth` to `tls.RequireAndVerifyClientCert` and `ClientCAs` on the server, and `Certificates` on the client, as usual. With `tls.VerifyClientCertIfGiven`, a client that presents no certificate is still let in.

`PostQuantum` is used the same way, with an ML-DSA-87 certificate:

```go
cfg, err := cnsa.PostQuantum.TLSConfig(&tls.Config{
	Certificates: []tls.Certificate{mldsaCert},
})
if err != nil {
	// For example: certificate "CN=localhost": ECDSA public key is not
	// allowed by the PostQuantum profile, which requires ML-DSA-87
	log.Fatal(err)
}
```

The returned configuration:

- **Negotiates TLS 1.3 only.**
- **Offers only the key exchange groups of the profile.**
- **Checks the peer's certificate chain** before your own callbacks see it. Every certificate in the chain must have an acceptable key, and every certificate except the trust anchor must be signed with an acceptable algorithm. When several chains are valid, as with cross-signed authorities, one chain that meets the profile is enough. The check also covers client certificates.
- **Checks your own certificates**, those in `Certificates` and in the deprecated `NameToCertificate`, when the configuration is created, and keeps its own copy of them. Certificates returned by `GetCertificate` and `GetClientCertificate` are copied and checked when they are used. The encoded certificates are what is checked; `Leaf` is ignored. A configuration returned by `GetConfigForClient` is restricted in the same way.
- **Disables session tickets and resumption.** `crypto/tls` encrypts the tickets it issues with AES-128.
- **Refuses** `InsecureSkipVerify`, the `ClientAuth` modes that accept a client certificate without verifying it, and `EncryptedClientHelloConfigList`. It does not turn client authentication on.

Your own `VerifyConnection` and `VerifyPeerCertificate` callbacks are kept. They run after these checks, and only for a peer that passed them. They are trusted code: `crypto/tls` hands them the certificates it goes on to use, and they must not modify them. Every other field is left as you set it.

`CheckChain` and `CheckTLSCertificate` expose the certificate rules on their own, for example to validate a certificate at deployment time.

## SSH

Only the `Transitional` profile is available for SSH, because `golang.org/x/crypto/ssh` does not implement the CNSA 2.0 key exchange. The settings follow [RFC 9212](https://www.rfc-editor.org/rfc/rfc9212) and add ML-DSA-87 keys:

| | |
| --- | --- |
| Key exchange | `ecdh-sha2-nistp384` |
| Cipher | `aes256-gcm@openssh.com` |
| Host keys and user keys | `ssh-mldsa-87`, `ecdsa-sha2-nistp384`, or RSA of 3072 or 4096 bits with `rsa-sha2-512` |
| User authentication accepted by a server | Public key; further steps may ask for more public keys or a password |

```go
// Server
cfg, err := cnsa.Transitional.SSHServerConfig(
	[]ssh.Signer{hostKey},
	func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		// Called only for keys that meet the profile. Decide here whether
		// this key may log in as conn.User().
		return nil, authorize(conn.User(), key)
	},
)
```

```go
// Client
signer, err := cnsa.Transitional.SSHSigner(userKey) // checks the key, pins RSA to SHA-512
if err != nil {
	log.Fatal(err)
}
cfg, err := cnsa.Transitional.SSHClientConfig("alice", knownHosts, ssh.PublicKeys(signer))
```

The server callback can require a further step by returning an `ssh.PartialSuccessError`. Keys offered in later steps are checked like the first, a password is allowed, as RFC 9212 allows it, and a step that offers keyboard-interactive or GSSAPI authentication fails the attempt.

Leave the fields of the returned `ssh.ServerConfig` that decide who gets in as they are: setting another authentication callback, or replacing `PublicKeyCallback`, the host keys or the algorithm lists, undoes the profile. A `VerifiedPublicKeyCallback` may be added only when users authenticate in a single step. While one is set, `golang.org/x/crypto/ssh` aborts the connection if the server callback asks for a further step, and the steps named by a partial success from `VerifiedPublicKeyCallback` itself are installed without the profile's checks.

`SSHClientConfig` restricts the transport and the host key, and uses the authentication methods you pass as they are. Pass keys through `SSHSigner` first, as above. RFC 9212 permits passwords as well, and no other method.

The host key callback is required and is only called for host keys that meet the profile. The CNSA profiles for SSH do not allow trusting a host key on first use, so pass a callback that really verifies the key, such as one from `golang.org/x/crypto/ssh/knownhosts`.

## Enabling FIPS 140-3 mode

Every function that builds or checks a configuration returns `cnsa.ErrFIPSRequired` unless the program runs in the FIPS 140-3 mode of the Go standard library. There are two ways to turn it on:

- **Build with `GOFIPS140`.** `GOFIPS140=v1.26.0 go build ./...` builds against that frozen version of the Go Cryptographic Module and enables the mode by default. This is the route to a validated module.
- **Set `GODEBUG=fips140=on`** in the environment, or put `//go:debug fips140=on` in package `main`. This enables the mode with whichever module the program was built with, which by default is the unvalidated code in the Go tree.

[Go's FIPS 140-3 documentation](https://go.dev/doc/security/fips140) lists which module versions hold a CMVP certificate and which Go releases ship them. Two details from it matter here:

- ML-DSA needs module v1.26.0 or later. With `GOFIPS140=v1.0.0` the `Transitional` profile works without ML-DSA, and the `PostQuantum` profile returns an error.
- Go 1.27.4 and earlier ship an earlier iteration of v1.26.0, not the validated one.

## Known limitations

### AES-128 in TLS 1.3

CNSA allows one TLS 1.3 cipher suite, `TLS_AES_256_GCM_SHA384`. In FIPS 140-3 mode Go also enables `TLS_AES_128_GCM_SHA256`, `crypto/tls` has no setting that removes it, and a Go server selects it whenever the client offers it. In practice:

| Client | Go server using this package negotiates |
| --- | --- |
| Go, with or without this package | `TLS_AES_128_GCM_SHA256` |
| OpenSSL or curl with default settings | `TLS_AES_128_GCM_SHA256` |
| Any client that offers only `TLS_AES_256_GCM_SHA384` | `TLS_AES_256_GCM_SHA384` |

A Go client using this package likewise accepts whichever of the two suites the server picks.

Earlier versions offered `WithRejectAES128`, which closed the connection after an AES-128 handshake. It was removed because it does not drop AES-128: it makes the server unreachable for every client in the first two rows, including other Go programs using this package. Until Go offers a way to configure TLS 1.3 cipher suites, the only complete fixes are a peer that is itself restricted to AES-256, or a modified Go toolchain.

### Other gaps

- **Key exchange preference.** `crypto/tls` ignores the order of the configured groups. Between two `Transitional` peers it picks the P-384 + ML-KEM-1024 hybrid, where the CNSA 2.0 profile for TLS asks for pure ML-KEM-1024 first. `PostQuantum` offers pure ML-KEM-1024 only, which Go does not enable by default, so the peer has to enable it explicitly or use this package.
- **RSA leaf certificates are refused in TLS**, whatever their size. TLS 1.3 lets the signer of an RSA handshake signature choose the hash, and `crypto/tls` neither lets the verifier require SHA-384 nor reports which hash the peer used. RSA keys remain acceptable for certificate authorities under `Transitional`, where the hash is part of the certificate and is checked.
- **Encrypted Client Hello is refused for clients.** When a server rejects ECH, `crypto/tls` skips `VerifyPeerCertificate` and `VerifyConnection`, so the certificate that vouches for the server's retry configuration would not be checked against the profile, and the HPKE algorithms that protect the inner ClientHello cannot be restricted. A server's `EncryptedClientHelloKeys` are not inspected; the algorithms in them are yours to choose.
- **Certificate revocation is not checked.** `crypto/tls` does not check CRLs or OCSP, and neither does this package.
- **SSH has no post-quantum key exchange.** `golang.org/x/crypto/ssh` does not implement `mlkem1024-sha384`. Its ML-DSA support follows an Internet-Draft and may not interoperate with other implementations yet.
- **SSH certificates are not supported.** Only plain public keys are accepted for hosts and users.
- **Only TLS and SSH are covered.** Other cryptography in your program, such as data at rest or token signing, is not restricted by this package.

## Background

| | CNSA 1.0 | CNSA 2.0 |
| --- | --- | --- |
| Symmetric encryption | AES-256 | AES-256 |
| Hashing | SHA-384 | SHA-384 or SHA-512 |
| Key establishment | ECDH P-384, or DH or RSA of 3072 bits or more | ML-KEM-1024 |
| Signatures | ECDSA P-384, or RSA of 3072 bits or more | ML-DSA-87 |
| Software and firmware signing | As above | LMS or XMSS |

- [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151): CNSA 1.0 profile for TLS.
- [RFC 9212](https://www.rfc-editor.org/rfc/rfc9212): CNSA 1.0 profile for SSH.
- [draft-becker-cnsa2-tls-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/): CNSA 2.0 profile for TLS 1.3, an Internet-Draft.
- [draft-becker-cnsa2-ssh-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/): CNSA 2.0 profile for SSH, an Internet-Draft.
- DISA's Application Security and Development STIG, rule V-265634 (APSC-DV-002010), points applications at these algorithms.

## Examples

[`examples/`](examples) holds a TLS server, a TLS client, an SSH server and a generator for ML-DSA-87 test certificates. To try the TLS pair, create a P-384 certificate authority and a server certificate:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 30 \
  -subj "/CN=Example CA" -keyout ca.key -out ca.crt
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -copy_extensions copy -sha384 -days 30 -out server.crt
```

Then run the server, and the client from a second terminal:

```console
$ go run ./examples/tls-server
$ go run ./examples/tls-client
TLS 1.3, TLS_AES_128_GCM_SHA256, key exchange SecP384r1MLKEM1024
```

The cipher suite in that output is the limitation described above. `-sha384` matters in the commands: OpenSSL signs with SHA-256 by default, and the package refuses such a certificate.

To try the `PostQuantum` profile, replace the certificates with an ML-DSA-87 chain and pass `-profile post-quantum` to both programs. `examples/mldsa-certs` writes `ca.crt`, `server.crt` and `server.key` to the current directory, overwriting the files above:

```console
$ go run ./examples/mldsa-certs
$ go run ./examples/tls-server -profile post-quantum
$ go run ./examples/tls-client -profile post-quantum
TLS 1.3, TLS_AES_128_GCM_SHA256, key exchange MLKEM1024
```

A `Transitional` client can also reach that server. A `PostQuantum` client refuses a server that presents the P-384 chain from the first walk-through:

```
cnsa: certificate "CN=localhost": ECDSA public key is not allowed by the PostQuantum profile, which requires ML-DSA-87
```

For the SSH server:

```console
$ ssh-keygen -t ecdsa -b 384 -N "" -f ssh_host_ecdsa_key
$ ssh-keygen -t ecdsa -b 384 -N "" -f id_ecdsa
$ cp id_ecdsa.pub authorized_keys
$ go run ./examples/ssh-server
$ ssh -p 2222 -i id_ecdsa demo@localhost
Hello, demo.
```

## Upgrading from v1

The API was redesigned around profiles, and Go 1.27 is now required. Because the changes are not compatible, this is major version 2 of the module, and the import path ends in `/v2`:

```go
import "github.com/juburr/cnsa/v2"
```

The package is still named `cnsa`.

| v1 | v2 |
| --- | --- |
| `NewTLSConfig(options...)` | `cnsa.Transitional.TLSConfig(base)` |
| `WithX509KeyPair` | `tls.LoadX509KeyPair`, then `Certificates` on the base configuration |
| `WithMutualTLS`, `WithMutualTLSFromFile` | `ClientAuth` and `ClientCAs` on the base configuration |
| `WithSessionTicketsEnabled` | Removed; tickets stay disabled |
| `WithRejectAES128` | Removed, see [AES-128 in TLS 1.3](#aes-128-in-tls-13) |
| `ValidateTLSCertificate`, `ValidateX509Certificate` | `CheckTLSCertificate`, `CheckChain` |
| `NewSSHServerConfig`, `WithHostKeyFile`, `WithCNSAPublicKeyAuth` | `SSHServerConfig(hostKeys, authorize)` |
| `NewSSHClientConfig`, `WithCNSACompliantHostKeyCallback` | `SSHClientConfig(user, verifyHostKey, auth...)` |
| `ValidateSSHPublicKey` | `CheckSSHPublicKey` |
| `LoadPrivateHostKeyFromFile`, `LoadAuthorizedKeysFromFile`, `ExampleAuthorizedKeysCallback` | Removed; [`examples/ssh-server`](examples/ssh-server/main.go) shows the same with per-user authorization |

Behavior also changed:

- TLS now offers ML-KEM-1024 key exchange and accepts ML-DSA-87 certificates.
- TLS no longer accepts RSA leaf certificates.
- RSA keys must be 3072 or 4096 bits, the two sizes of RFC 9151 and RFC 9212, with an odd public exponent above 65536. Any size from 3072 bits up was accepted before.
- TLS accepts a peer when one of its valid chains meets the profile, instead of requiring every chain to.
- SSH offers `hmac-sha2-512` MACs in place of `hmac-sha2-384`, which is not an SSH algorithm and was silently ignored. No MAC is negotiated either way, because the only cipher is AES-GCM.

## Testing

```sh
go test ./...
GOFIPS140=v1.0.0 go test ./...   # without ML-DSA
```

The tests enable FIPS 140-3 mode themselves.
