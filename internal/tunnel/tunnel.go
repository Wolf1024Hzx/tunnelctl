// Package tunnel 实现单条隧道的生命周期：整个进程生命周期内常驻的本地监听、
// 按指数退避重建的 SSH 连接、SSH 层保活，以及把每条入站连接转发到远端目标。
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"tunnelctl/internal/config"
	"tunnelctl/internal/sshx"
)

// StableUptime 是连接需要存活的时长：超过它之后再失败才复位重连退避。
// 否则“接受后立刻断开”的服务端会让退避永远停留在基础间隔。
const StableUptime = 60 * time.Second

// Tunnel 持有单条隧道的定义与运行时状态。
type Tunnel struct {
	spec    config.Spec
	log     *slog.Logger
	version string

	mu       sync.Mutex
	listener net.Listener
	client   *ssh.Client
	conns    map[net.Conn]struct{}
}

func newTunnel(spec config.Spec, log *slog.Logger, version string) *Tunnel {
	return &Tunnel{
		spec:    spec,
		log:     log,
		version: version,
		conns:   make(map[net.Conn]struct{}),
	}
}

// Run 启动隧道并阻塞到 ctx 被取消；连接问题不会让它返回，
// 每次失败都会记录日志并按退避重试。
func (t *Tunnel) Run(ctx context.Context) {
	defer t.Close()

	t.log.Info("tunnel starting",
		"ssh", t.spec.SSHLogin(),
		"local", t.spec.LocalBind,
		"remote", t.spec.RemoteTarget,
		"keepalive", t.keepaliveSummary(),
		"restart_sec", t.spec.RestartDelay.String(),
		"max_restart_sec", t.spec.MaxRestartDelay.String(),
	)
	sshx.WarnKeyPermissions(t.spec.IdentityFile, t.log)
	if t.spec.StrictHostKeyChecking {
		t.log.Debug("host key verification enabled", "known_hosts", strings.Join(config.KnownHostsFiles(t.spec), ", "))
	} else {
		t.log.Debug("host key verification is disabled by configuration")
	}

	listener, err := t.bind(ctx)
	if err != nil {
		return
	}
	t.setListener(listener)
	t.log.Info("local listener bound", "local", listener.Addr().String())
	go t.acceptLoop(ctx, listener)

	backoff := NewBackoff(t.spec.RestartDelay, t.spec.MaxRestartDelay)
	for {
		if ctx.Err() != nil {
			return
		}

		attempt := backoff.Attempt() + 1
		started := time.Now()
		outcome := t.attemptSafely(ctx, attempt)
		if ctx.Err() != nil {
			return
		}

		err := outcome.err
		if err == nil {
			err = errors.New("ssh connection ended without an error")
		}
		t.log.Warn("connection attempt ended",
			"err", err.Error(),
			"uptime", outcome.connected.Round(time.Millisecond).String(),
			"elapsed", time.Since(started).Round(time.Millisecond).String(),
			"attempt", attempt,
		)

		// 只有真正存活过的连接才计入稳定窗口；拨号超时等失败必须继续放大退避。
		if outcome.connected >= StableUptime {
			backoff.Reset()
			t.log.Debug("connection was stable, reconnect backoff reset", "uptime", outcome.connected.Round(time.Millisecond).String())
		}

		delay := backoff.Next()
		t.log.Info("reconnect scheduled", "in", delay.Round(time.Millisecond).String(), "attempt", backoff.Attempt())
		if sleepCtx(ctx, delay) != nil {
			return
		}
	}
}

// Close 释放监听、SSH 连接与所有转发连接；可以重复调用。
func (t *Tunnel) Close() {
	t.mu.Lock()
	listener := t.listener
	t.listener = nil
	client := t.client
	t.client = nil
	conns := make([]net.Conn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	t.conns = nil
	t.mu.Unlock()

	if listener != nil {
		_ = listener.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if client != nil {
		_ = client.Close()
	}
}

// bind 在 local_bind 上监听，失败时按退避重试，直到成功或 ctx 被取消。
// 监听常驻可以避免 SSH 断开期间端口被其他进程抢走。
func (t *Tunnel) bind(ctx context.Context) (net.Listener, error) {
	backoff := NewBackoff(t.spec.RestartDelay, t.spec.MaxRestartDelay)
	for {
		listener, err := net.Listen("tcp", t.spec.LocalBind)
		if err == nil {
			return listener, nil
		}

		delay := backoff.Next()
		t.log.Error("local bind failed",
			"local", t.spec.LocalBind,
			"err", err.Error(),
			"retry_in", delay.Round(time.Millisecond).String(),
			"attempt", backoff.Attempt(),
		)
		if hint := bindHint(t.spec.LocalBind, err); hint != "" {
			t.log.Error("local bind hint", "hint", hint)
		}
		if sleepCtx(ctx, delay) != nil {
			return nil, ctx.Err()
		}
	}
}

func bindHint(local string, err error) string {
	msg := err.Error()
	port := portOf(local)
	switch {
	case strings.Contains(msg, "address already in use") || strings.Contains(msg, "in use"),
		strings.Contains(msg, "Only one usage of each socket address"):
		return fmt.Sprintf("another process is already listening on %s; free the port or change local_bind (on Linux: ss -ltnp 'sport = :%s')", local, port)
	case strings.Contains(msg, "permission denied"):
		return fmt.Sprintf("binding port %s requires privileges; on Linux either use a port above 1024 or grant CAP_NET_BIND_SERVICE to the service", port)
	}
	return ""
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return port
}

type attemptOutcome struct {
	err error
	// connected 是 SSH 连接实际存活的时长；拨号或握手失败时为 0。
	connected time.Duration
}

func (t *Tunnel) attemptSafely(ctx context.Context, attempt int) (outcome attemptOutcome) {
	defer func() {
		if r := recover(); r != nil {
			outcome = attemptOutcome{err: fmt.Errorf("panic: %v", r)}
			t.log.Error("panic while maintaining the tunnel recovered",
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()),
			)
		}
	}()
	return t.attempt(ctx, attempt)
}

func (t *Tunnel) attempt(ctx context.Context, attempt int) (outcome attemptOutcome) {
	t.log.Info("connecting", "ssh", t.spec.SSHLogin(), "attempt", attempt)

	started := time.Now()
	client, err := sshx.Dial(ctx, t.dialConfig())
	if err != nil {
		t.logDialError(err)
		outcome.err = err
		return outcome
	}
	defer client.Close()

	connectedAt := time.Now()
	defer func() { outcome.connected = time.Since(connectedAt) }()

	t.setClient(client)
	defer t.clearClient(client)
	t.log.Info("ssh connected",
		"ssh", t.spec.SSHLogin(),
		"elapsed", time.Since(started).Round(time.Millisecond).String(),
		"attempt", attempt,
	)

	// 上游断开时不能留下半开的转发连接。
	defer t.closeConns()

	keepaliveCtx, stopKeepalive := context.WithCancel(ctx)
	defer stopKeepalive()
	if t.spec.ServerAliveInterval > 0 {
		keepalive := &sshx.Keepalive{
			Client:   client,
			Interval: t.spec.ServerAliveInterval,
			CountMax: t.spec.ServerAliveCountMax,
			Logger:   t.log,
		}
		go keepalive.Run(keepaliveCtx)
	}

	closed := make(chan error, 1)
	go func() { closed <- client.Wait() }()

	select {
	case <-ctx.Done():
		outcome.err = ctx.Err()
		return outcome
	case err := <-closed:
		if err == nil || errors.Is(err, io.EOF) {
			outcome.err = errors.New("ssh connection closed by peer")
		} else {
			outcome.err = fmt.Errorf("ssh connection closed: %w", err)
		}
		return outcome
	}
}

func (t *Tunnel) dialConfig() sshx.Config {
	return sshx.Config{
		User:                  t.spec.SSHUser,
		Host:                  t.spec.SSHHost,
		Port:                  t.spec.SSHPort,
		IdentityFile:          t.spec.IdentityFile,
		KnownHostsFiles:       config.KnownHostsFiles(t.spec),
		KnownHostsFile:        t.spec.KnownHostsFile,
		StrictHostKeyChecking: t.spec.StrictHostKeyChecking,
		ConnectTimeout:        t.spec.ConnectTimeout,
		Version:               t.version,
	}
}

func (t *Tunnel) logDialError(err error) {
	cfg := t.dialConfig()
	hint := sshx.Hint(err, cfg)
	args := []any{"err", err.Error()}
	if hint != "" {
		args = append(args, "hint", hint)
	}

	switch {
	case sshx.IsHostKeyError(err):
		t.log.Error("host key verification failed", args...)
	case sshx.IsAuthError(err):
		t.log.Error("ssh authentication failed", args...)
	default:
		t.log.Error("ssh connection failed", args...)
	}
}

func (t *Tunnel) acceptLoop(ctx context.Context, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			t.log.Error("accept failed", "err", err.Error())
			if sleepCtx(ctx, time.Second) != nil {
				return
			}
			continue
		}
		go t.handleConnSafely(ctx, conn)
	}
}

func (t *Tunnel) handleConnSafely(ctx context.Context, local net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			_ = local.Close()
			t.log.Error("panic while forwarding a connection recovered",
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()),
			)
		}
	}()
	t.handleConn(ctx, local)
}

func (t *Tunnel) handleConn(ctx context.Context, local net.Conn) {
	defer local.Close()

	client := t.getClient()
	if client == nil {
		// SSH 断开期间监听会被刻意保留以占住端口；这里立即让连接失败，
		// 避免客户端一直挂起。
		t.log.Debug("rejecting inbound connection: ssh connection is down", "peer", local.RemoteAddr().String())
		return
	}

	// 通道打开受 connect_timeout 限制；否则“握手成功但不应答通道请求”的服务端
	// 会为每条入站连接永久占住一个 goroutine 和一个 socket。
	dialCtx, cancelDial := context.WithTimeout(ctx, t.spec.ConnectTimeout)
	upstream, err := client.DialContext(dialCtx, "tcp", t.spec.RemoteTarget)
	cancelDial()
	if err != nil {
		t.log.Warn("cannot open forwarded channel",
			"peer", local.RemoteAddr().String(),
			"remote", t.spec.RemoteTarget,
			"err", err.Error(),
		)
		return
	}
	defer upstream.Close()

	t.trackConns(local, upstream)
	defer t.untrackConns(local, upstream)

	t.log.Debug("forwarding connection",
		"peer", local.RemoteAddr().String(),
		"remote", t.spec.RemoteTarget,
	)

	pipeConns(local, upstream)

	t.log.Debug("forwarded connection closed", "peer", local.RemoteAddr().String())
}

// pipeConns 双向拷贝数据并传递半关闭，与 ssh -L 的行为一致。
func pipeConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeWrite(b)
	}()
	wg.Wait()
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func (t *Tunnel) setListener(listener net.Listener) {
	t.mu.Lock()
	t.listener = listener
	t.mu.Unlock()
}

func (t *Tunnel) setClient(client *ssh.Client) {
	t.mu.Lock()
	t.client = client
	t.mu.Unlock()
}

func (t *Tunnel) clearClient(client *ssh.Client) {
	t.mu.Lock()
	if t.client == client {
		t.client = nil
	}
	t.mu.Unlock()
}

func (t *Tunnel) getClient() *ssh.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.client
}

func (t *Tunnel) trackConns(conns ...net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		return
	}
	for _, c := range conns {
		t.conns[c] = struct{}{}
	}
}

func (t *Tunnel) untrackConns(conns ...net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range conns {
		delete(t.conns, c)
	}
}

func (t *Tunnel) closeConns() {
	t.mu.Lock()
	conns := make([]net.Conn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	t.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func (t *Tunnel) keepaliveSummary() string {
	if t.spec.ServerAliveInterval <= 0 {
		return "disabled"
	}
	return fmt.Sprintf("interval=%s count_max=%d", t.spec.ServerAliveInterval, t.spec.ServerAliveCountMax)
}

// sleepCtx 等待 d 或直到 ctx 被取消；被取消时返回 ctx.Err()。
func sleepCtx(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
