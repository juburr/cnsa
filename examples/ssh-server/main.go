// Command ssh-server is an SSH server restricted to the CNSA suite. It lets
// one user log in with the keys of an authorized_keys file and greets them.
//
// The directive below enables FIPS 140-3 mode with the cryptographic module
// in the Go tree, which is convenient for a demonstration. Production builds
// select a validated module with GOFIPS140 instead; see the README.
//
//go:debug fips140=on
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/juburr/cnsa/v2"
	"golang.org/x/crypto/ssh"
)

func main() {
	addr := flag.String("addr", "localhost:2222", "address to listen on")
	hostKeyFile := flag.String("host-key", "ssh_host_ecdsa_key", "file with the private host key")
	user := flag.String("user", "demo", "the user who may log in")
	authorizedKeysFile := flag.String("authorized-keys", "authorized_keys", "file with the public keys of that user")
	flag.Parse()

	hostKey, err := loadHostKey(*hostKeyFile)
	if err != nil {
		log.Fatal(err)
	}
	authorized, err := loadAuthorizedKeys(*authorizedKeysFile)
	if err != nil {
		log.Fatal(err)
	}

	// The callback only sees keys that meet the profile. It still has to
	// decide whether the key belongs to the user who is logging in.
	authorize := func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if conn.User() != *user {
			return nil, fmt.Errorf("unknown user %q", conn.User())
		}
		for _, k := range authorized {
			if bytes.Equal(k.Marshal(), key.Marshal()) {
				return nil, nil
			}
		}
		return nil, errors.New("key is not authorized")
	}

	// SSHServerConfig fails here, at startup, if the host key does not meet
	// the profile or if FIPS 140-3 mode is off.
	cfg, err := cnsa.Transitional.SSHServerConfig([]ssh.Signer{hostKey}, authorize)
	if err != nil {
		log.Fatal(err)
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", *addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(conn, cfg)
	}
}

func loadHostKey(file string) (ssh.Signer, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading the host key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, fmt.Errorf("parsing the host key in %s: %w", file, err)
	}
	return signer, nil
}

func loadAuthorizedKeys(file string) ([]ssh.PublicKey, error) {
	rest, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading the authorized keys: %w", err)
	}
	var keys []ssh.PublicKey
	for len(bytes.TrimSpace(rest)) > 0 {
		var key ssh.PublicKey
		var options []string
		key, _, options, rest, err = ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", file, err)
		}
		// Options such as from="..." or expiry-time="..." restrict what a
		// key may do. This example does not enforce any of them, and
		// ignoring them would grant more than the file says.
		if len(options) > 0 {
			return nil, fmt.Errorf("%s: the entry for key %s has options (%s), which this example does not enforce",
				file, ssh.FingerprintSHA256(key), strings.Join(options, ","))
		}
		// Refuse to start with a key that could never log in.
		if err := cnsa.Transitional.CheckSSHPublicKey(key); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s holds no keys", file)
	}
	return keys, nil
}

// loginTimeout is how long a client has to complete the handshake and
// authenticate. Without it, a client that connects and stays silent would
// hold on to the connection and its goroutine for as long as it likes.
const loginTimeout = 30 * time.Second

func serve(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(loginTimeout)); err != nil {
		log.Printf("%s: setting the login deadline: %v", raw.RemoteAddr(), err)
		return
	}
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		log.Printf("%s: handshake failed: %v", raw.RemoteAddr(), err)
		return
	}
	defer conn.Close()
	// The user is authenticated; a session may last as long as it needs to.
	if err := raw.SetDeadline(time.Time{}); err != nil {
		log.Printf("%s: clearing the login deadline: %v", raw.RemoteAddr(), err)
		return
	}
	algos := conn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
	log.Printf("%s: %s logged in (%s, %s, %s)", conn.RemoteAddr(), conn.User(),
		algos.KeyExchange, algos.HostKey, algos.Read.Cipher)

	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "only sessions are supported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Printf("%s: accepting the channel: %v", conn.RemoteAddr(), err)
			continue
		}
		go session(channel, requests, conn.User())
	}
}

// session answers a shell or exec request with a greeting and ends.
func session(channel ssh.Channel, requests <-chan *ssh.Request, user string) {
	defer channel.Close()
	for req := range requests {
		switch req.Type {
		case "shell", "exec":
			req.Reply(true, nil)
			fmt.Fprintf(channel, "Hello, %s.\r\n", user)
			// Exit status 0, then close.
			channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		case "pty-req", "env":
			req.Reply(true, nil)
		default:
			req.Reply(false, nil)
		}
	}
}
