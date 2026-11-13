// Package sshx 封装 tunnelctl 使用的 SSH 客户端：带超时预算的拨号与握手、
// 公钥认证、known_hosts 主机密钥校验以及 SSH 层保活。
package sshx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const clientVersionPrefix = "SSH-2.0-tunnelctl"

// Config 描述一个 SSH 端点。
type Config struct {
	User string
	Host string
	Port int

	// IdentityFile 设置时只使用该私钥；为空时按 DefaultIdentityFiles 的顺序
	// 尝试默认 OpenSSH 密钥位置。
	IdentityFile string

	// KnownHostsFiles 是启用 StrictHostKeyChecking 时使用的、实际存在的
	// known_hosts 文件列表。
	KnownHostsFiles []string

	// KnownHostsFile 是配置中写的路径（即使文件不存在），仅用于生成可操作的
	// 错误提示。
	KnownHostsFile string

	StrictHostKeyChecking bool
	ConnectTimeout        time.Duration

	// Version 会被写入 SSH 客户端标识串。
	Version string
}

// ErrHostKey 标记所有主机密钥校验相关的失败：主机未知、密钥变化，
// 或 known_hosts 文件不可读/格式非法。
var ErrHostKey = errors.New("host key verification failed")

// DefaultIdentityFiles 返回未配置 identity_file 时尝试的默认路径，
// 顺序与常见 OpenSSH 客户端一致。
func DefaultIdentityFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".ssh", "id_rsa"),
		filepath.Join(home, ".ssh", "id_ecdsa"),
	}
}

// ClientVersion 构造合法的 SSH 标识串（"SSH-2.0-..."），其中带有 tunnelctl
// 版本号，便于在服务端的认证日志中识别本工具。
func ClientVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		v = "dev"
	}
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == ' ' || r == '@' {
			return '_'
		}
		return r
	}, v)
	if len(v) > 60 {
		v = v[:60]
	}
	return clientVersionPrefix + "_" + v
}

// Dial 在同一个 ConnectTimeout 预算内完成 TCP 连接与 SSH 握手；取消 ctx
// 会同时中止拨号与握手。返回的客户端可直接用于 DialContext。
func Dial(ctx context.Context, cfg Config) (*ssh.Client, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))

	auth, err := authMethods(cfg)
	if err != nil {
		return nil, err
	}
	hostKey, err := hostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}

	clientConfig := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            auth,
		HostKeyCallback: hostKey,
		ClientVersion:   ClientVersion(cfg.Version),
	}

	// ConnectTimeout 是拨号与握手的总预算，而不是每一步各自超时。
	var deadline time.Time
	dialCtx := ctx
	if cfg.ConnectTimeout > 0 {
		deadline = time.Now().Add(cfg.ConnectTimeout)
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	dialer := net.Dialer{Timeout: cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}

	// ssh.NewClientConn 不感知 ctx，调用方取消时主动打断阻塞中的握手读写。
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	close(stopWatch)
	if err != nil {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("ssh handshake with %s canceled: %w", addr, ctxErr)
		}
		return nil, fmt.Errorf("ssh handshake with %s failed: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Time{})

	return ssh.NewClient(sshConn, chans, reqs), nil
}

func authMethods(cfg Config) ([]ssh.AuthMethod, error) {
	if cfg.IdentityFile != "" {
		signer, err := loadSigner(cfg.IdentityFile)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}

	var signers []ssh.Signer
	var problems []string
	for _, path := range DefaultIdentityFiles() {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		signer, err := loadSigner(path)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		signers = append(signers, signer)
	}

	if len(signers) == 0 {
		if len(problems) == 0 {
			return nil, fmt.Errorf("no identity_file configured and no default private key found (tried %s)",
				strings.Join(DefaultIdentityFiles(), ", "))
		}
		return nil, fmt.Errorf("no usable private key found: %s", strings.Join(problems, "; "))
	}

	methods := make([]ssh.AuthMethod, 0, len(signers))
	for _, signer := range signers {
		methods = append(methods, ssh.PublicKeys(signer))
	}
	return methods, nil
}

// loadSigner 读取无口令私钥；带口令的私钥会被拒绝并给出可操作的提示，
// 因为 tunnelctl 以无人值守方式运行。
func loadSigner(path string) (ssh.Signer, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("identity_file %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("identity_file %s: is a directory, not a private key", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity_file %s: %w", path, err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		var passphraseErr *ssh.PassphraseMissingError
		if errors.As(err, &passphraseErr) {
			return nil, fmt.Errorf("identity_file %s is encrypted with a passphrase; tunnelctl runs unattended and cannot prompt for it (use \"ssh-keygen -p -f %s\" to remove the passphrase, or deploy an unencrypted key)", path, path)
		}
		return nil, fmt.Errorf("identity_file %s: cannot parse private key: %w", path, err)
	}
	return signer, nil
}

// WarnKeyPermissions 在私钥对同组或其他用户可读时告警。建议每条隧道在启动时
// 调用一次；identityFile 为空时检查默认密钥位置。
func WarnKeyPermissions(identityFile string, log *slog.Logger) {
	if log == nil || runtime.GOOS == "windows" {
		return
	}
	paths := []string{identityFile}
	if identityFile == "" {
		paths = DefaultIdentityFiles()
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			log.Warn("private key is readable by group or others", "identity_file", path, "mode", fmt.Sprintf("%04o", perm))
		}
	}
}

func hostKeyCallback(cfg Config) (ssh.HostKeyCallback, error) {
	if !cfg.StrictHostKeyChecking {
		return ssh.InsecureIgnoreHostKey(), nil
	}

	hintFile := cfg.KnownHostsFile
	if hintFile == "" {
		hintFile = filepath.Join("~", ".ssh", "known_hosts")
	}

	if len(cfg.KnownHostsFiles) == 0 {
		return func(string, net.Addr, ssh.PublicKey) error {
			return fmt.Errorf("%w: no known_hosts file found (looked for %s); add the host key with: ssh-keyscan -p %d %s >> %s",
				ErrHostKey, hintFile, cfg.Port, cfg.Host, hintFile)
		}, nil
	}

	check, err := knownhosts.New(cfg.KnownHostsFiles...)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot load known_hosts file(s) (%s): %v",
			ErrHostKey, strings.Join(cfg.KnownHostsFiles, ", "), err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := check(hostname, remote, key)
		if err == nil {
			return nil
		}

		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) {
			if len(keyErr.Want) == 0 {
				return fmt.Errorf("%w: host %s is not present in %s; add it with: ssh-keyscan -p %d %s >> %s",
					ErrHostKey, hostname, strings.Join(cfg.KnownHostsFiles, ", "), cfg.Port, cfg.Host, cfg.KnownHostsFiles[0])
			}
			return fmt.Errorf("%w: the host key for %s does not match %s (the server key was rotated, or this is a man-in-the-middle attack); verify the new key before updating the file",
				ErrHostKey, hostname, keyErr.Want[0].Filename)
		}

		var revoked *knownhosts.RevokedError
		if errors.As(err, &revoked) {
			return fmt.Errorf("%w: the host key for %s is revoked in %s", ErrHostKey, hostname, revoked.Revoked.Filename)
		}
		return fmt.Errorf("%w for %s: %v", ErrHostKey, hostname, err)
	}, nil
}

// IsAuthError 判断 err 是否为 SSH 认证失败。
func IsAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "unable to authenticate") ||
		strings.Contains(msg, "no supported methods remain") ||
		strings.Contains(msg, "no supported methods")
}

// IsHostKeyError 判断 err 是否由主机密钥校验引起。
func IsHostKeyError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrHostKey) {
		return true
	}
	var keyErr *knownhosts.KeyError
	var revoked *knownhosts.RevokedError
	if errors.As(err, &keyErr) || errors.As(err, &revoked) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "host key verification failed") ||
		strings.Contains(msg, "knownhosts: key is unknown") ||
		strings.Contains(msg, "knownhosts: key mismatch") ||
		strings.Contains(msg, "cannot load known_hosts")
}

// Hint 针对常见的拨号错误返回可操作的排查提示。
func Hint(err error, cfg Config) string {
	switch {
	case err == nil:
		return ""
	case strings.Contains(err.Error(), "cannot load known_hosts"):
		return "check that the known_hosts file exists, is readable by the service user and contains valid OpenSSH known_hosts lines"
	case IsHostKeyError(err):
		return fmt.Sprintf("verify the server key with ssh-keyscan -p %d %s, then append it to the known_hosts file (or set strict_host_key_checking: false, which is not recommended)", cfg.Port, cfg.Host)
	case IsAuthError(err):
		return "check that identity_file is correct, readable by the service user and unencrypted, and that its public key is listed in the server's authorized_keys"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return ""
	case strings.Contains(strings.ToLower(err.Error()), "refused"):
		return fmt.Sprintf("nothing is accepting connections on %s; check ssh_port and the server firewall", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	case strings.Contains(err.Error(), "no such host"):
		return fmt.Sprintf("cannot resolve %q; check ssh_host and DNS on this host", cfg.Host)
	}
	return ""
}

// Keepalive 周期性发送 "keepalive@openssh.com" 探针；连续 CountMax 次无应答时
// 关闭客户端，语义对齐 OpenSSH 的 ServerAliveInterval/ServerAliveCountMax。
type Keepalive struct {
	Client   *ssh.Client
	Interval time.Duration
	CountMax int
	Logger   *slog.Logger
}

// Run 阻塞到 ctx 结束、连接关闭或达到失败阈值；达到阈值时会关闭客户端，
// 从而触发所属隧道重连。
func (k *Keepalive) Run(ctx context.Context) {
	if k.Client == nil || k.Interval <= 0 || k.CountMax <= 0 {
		return
	}
	log := k.Logger
	if log == nil {
		log = slog.Default()
	}

	timeout := k.Interval
	if timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	if timeout < time.Second {
		timeout = time.Second
	}

	ticker := time.NewTicker(k.Interval)
	defer ticker.Stop()

	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := k.probe(ctx, timeout)
			if err == nil {
				failures = 0
				continue
			}
			if ctx.Err() != nil {
				return
			}
			failures++
			if failures >= k.CountMax {
				log.Warn("keepalive failed, dropping the SSH connection", "failures", failures, "err", err.Error())
				_ = k.Client.Close()
				return
			}
			log.Debug("keepalive probe failed", "failures", failures, "err", err.Error())
		}
	}
}

func (k *Keepalive) probe(ctx context.Context, timeout time.Duration) error {
	result := make(chan error, 1)
	go func() {
		// 回复 "false" 表示服务端不实现该保活请求；只要收到回复就说明连接仍存活。
		_, _, err := k.Client.SendRequest("keepalive@openssh.com", true, nil)
		result <- err
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-result:
		return err
	case <-timer.C:
		return fmt.Errorf("keepalive probe timed out after %s", timeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}
