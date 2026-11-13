package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// testIdentity 写入一个无口令的 PKCS#8 私钥，并返回路径与公钥。
func testIdentity(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path, signer.PublicKey()
}

// silentServer 接受 TCP 连接、吞掉客户端 banner 但从不发送 SSH banner；
// 对它的握手只可能因 deadline 或 context 取消而结束。
func silentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func(c net.Conn) {
				buf := make([]byte, 1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	return host, port
}

func TestDialConnectTimeoutIsTotalBudget(t *testing.T) {
	identity, _ := testIdentity(t)
	host, port := hostPort(t, silentServer(t))

	start := time.Now()
	_, err := Dial(context.Background(), Config{
		User:                  "u",
		Host:                  host,
		Port:                  port,
		IdentityFile:          identity,
		StrictHostKeyChecking: false,
		ConnectTimeout:        400 * time.Millisecond,
		Version:               "test",
	})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Dial() succeeded against a silent server, want a timeout")
	}
	// 如果按“每步各算一次超时”，这里最坏会等到 800ms。
	if elapsed > 900*time.Millisecond {
		t.Fatalf("Dial() took %s, want about the 400ms connect_timeout budget", elapsed)
	}
}

func TestDialAbortsPromptlyWhenContextIsCanceled(t *testing.T) {
	identity, _ := testIdentity(t)
	host, port := hostPort(t, silentServer(t))

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err := Dial(ctx, Config{
		User:                  "u",
		Host:                  host,
		Port:                  port,
		IdentityFile:          identity,
		StrictHostKeyChecking: false,
		ConnectTimeout:        5 * time.Second,
		Version:               "test",
	})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Dial() succeeded against a silent server, want cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial() error = %v, want context.Canceled in the chain", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Dial() took %s to react to cancellation, want it to abort promptly", elapsed)
	}
}

func TestHostKeyErrorClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"sentinel", fmt.Errorf("%w: host unknown", ErrHostKey), true},
		{"key error", &knownhosts.KeyError{}, true},
		{"legacy string", errors.New("knownhosts: key mismatch"), true},
		{"load error", errors.New("cannot load known_hosts file(s) (/etc/ssh/known_hosts)"), true},
		{"auth", errors.New("ssh: unable to authenticate"), false},
		{"network", errors.New("dial tcp 127.0.0.1:1: connect: connection refused"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsHostKeyError(tc.err); got != tc.want {
				t.Fatalf("IsHostKeyError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestHostKeyErrorIsPreservedThroughWrapping(t *testing.T) {
	err := fmt.Errorf("ssh handshake with h:22 failed: %w", fmt.Errorf("%w: host unknown", ErrHostKey))
	if !IsHostKeyError(err) {
		t.Fatalf("IsHostKeyError(%v) = false, want true", err)
	}
	if hint := Hint(err, Config{Host: "h", Port: 22}); !strings.Contains(hint, "ssh-keyscan") {
		t.Fatalf("Hint() = %q, want an ssh-keyscan hint", hint)
	}
}

func TestMissingKnownHostsHintUsesConfiguredPath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "custom_known_hosts")
	cfg := Config{
		Host:                  "example.com",
		Port:                  2222,
		StrictHostKeyChecking: true,
		KnownHostsFile:        missing,
	}
	cb, err := hostKeyCallback(cfg)
	if err != nil {
		t.Fatalf("hostKeyCallback: %v", err)
	}

	_, pub := testIdentity(t)
	err = cb("example.com:2222", &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2222}, pub)
	if err == nil {
		t.Fatal("callback succeeded without a known_hosts file")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Fatalf("error %q does not mention the configured path %q", err, missing)
	}
	if !IsHostKeyError(err) {
		t.Fatalf("IsHostKeyError(%v) = false, want true", err)
	}
}

func TestMalformedKnownHostsIsClassified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte("this is not a known_hosts line\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	cfg := Config{
		Host:                  "example.com",
		Port:                  22,
		StrictHostKeyChecking: true,
		KnownHostsFiles:       []string{path},
	}

	_, err := hostKeyCallback(cfg)
	if err == nil {
		t.Fatal("hostKeyCallback accepted a malformed known_hosts file")
	}
	if !IsHostKeyError(err) {
		t.Fatalf("IsHostKeyError(%v) = false, want true", err)
	}
	if hint := Hint(err, cfg); !strings.Contains(hint, "valid OpenSSH known_hosts lines") {
		t.Fatalf("Hint() = %q, want a known_hosts syntax hint", hint)
	}
}

func TestClientVersionIsValidIdentification(t *testing.T) {
	if got, want := ClientVersion("0.1.0"), "SSH-2.0-tunnelctl_0.1.0"; got != want {
		t.Fatalf("ClientVersion() = %q, want %q", got, want)
	}
	if got := ClientVersion(""); !strings.HasPrefix(got, "SSH-2.0-tunnelctl_") {
		t.Fatalf("ClientVersion(\"\") = %q", got)
	}
	dirty := ClientVersion("0.1.0 dirty\nversion")
	for _, r := range dirty {
		if r == ' ' || r == '\n' {
			t.Fatalf("ClientVersion() contains invalid characters: %q", dirty)
		}
	}
	if got := ClientVersion(strings.Repeat("x", 200)); len(got) > 80 {
		t.Fatalf("ClientVersion() is too long: %d characters", len(got))
	}
}
