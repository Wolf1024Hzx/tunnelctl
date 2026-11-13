// Package testssh 提供一个进程内的最小 SSH 服务器，用于在不依赖外部 sshd 的
// 情况下测试 tunnelctl：支持公钥认证、direct-tcpip 通道转发（即 ssh -L 使用的
// 通道）、保活应答、连接断开与传输冻结。
package testssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Server 是监听回环地址的单用户 SSH 服务器。
type Server struct {
	hostSigner ssh.Signer
	authorized ssh.PublicKey
	config     *ssh.ServerConfig

	mu       sync.Mutex
	listener net.Listener
	rawConns map[net.Conn]struct{}
	sshConns map[*ssh.ServerConn]struct{}
	gate     *gate

	connCount atomic.Int32

	// hangChannels 模拟“握手成功但不应答 direct-tcpip 通道请求”的服务端。
	hangChannels atomic.Bool
}

// New 生成 ed25519 主机密钥，并准备一个只接受 authorized 的服务器。
func New(authorized ssh.PublicKey) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}

	s := &Server{
		hostSigner: signer,
		authorized: authorized,
		rawConns:   make(map[net.Conn]struct{}),
		sshConns:   make(map[*ssh.ServerConn]struct{}),
		gate:       newGate(),
	}
	s.config = &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if s.authorized != nil && bytes.Equal(key.Marshal(), s.authorized.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("testssh: unauthorized key")
		},
	}
	s.config.AddHostKey(signer)
	return s, nil
}

// Listen 开始在 addr 上接受连接。
func (s *Server) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.listener = ln
	s.gate = newGate()
	s.mu.Unlock()
	go s.acceptLoop(ln)
	return nil
}

// Addr 返回监听地址；调用 Listen 之前返回空字符串。
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// HostKeyLine 用服务端主机密钥为 addr 生成一行 known_hosts 记录。
func (s *Server) HostKeyLine(addr string) string {
	return knownhosts.Line([]string{addr}, s.hostSigner.PublicKey())
}

// ConnCount 返回已完成的 SSH 握手次数。
func (s *Server) ConnCount() int { return int(s.connCount.Load()) }

// Freeze 暂停已建立传输上的所有读写，模拟 TCP 连接仍在但数据被黑洞丢弃的网络路径。
func (s *Server) Freeze() {
	s.mu.Lock()
	g := s.gate
	s.mu.Unlock()
	g.freeze(true)
}

// Unfreeze 恢复传输读写。
func (s *Server) Unfreeze() {
	s.mu.Lock()
	g := s.gate
	s.mu.Unlock()
	g.freeze(false)
}

// DropConnections 关闭所有已建立的 TCP 传输但保持监听，使客户端可以立即重连。
func (s *Server) DropConnections() {
	s.mu.Lock()
	raw := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		raw = append(raw, c)
	}
	sshConns := make([]*ssh.ServerConn, 0, len(s.sshConns))
	for c := range s.sshConns {
		sshConns = append(sshConns, c)
	}
	s.mu.Unlock()

	for _, c := range sshConns {
		_ = c.Close()
	}
	for _, c := range raw {
		_ = c.Close()
	}
}

// Close 停止监听并断开所有连接。
func (s *Server) Close() {
	s.mu.Lock()
	ln := s.listener
	s.listener = nil
	g := s.gate
	raw := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		raw = append(raw, c)
	}
	sshConns := make([]*ssh.ServerConn, 0, len(s.sshConns))
	for c := range s.sshConns {
		sshConns = append(sshConns, c)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	g.close()
	for _, c := range sshConns {
		_ = c.Close()
	}
	for _, c := range raw {
		_ = c.Close()
	}
}

// SetHangChannels 让服务端停止应答 direct-tcpip 通道请求，模拟卡死的服务端；
// 挂起的请求会在几秒后被拒绝。
func (s *Server) SetHangChannels(v bool) { s.hangChannels.Store(v) }

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.rawConns[conn] = struct{}{}
		g := s.gate
		s.mu.Unlock()
		go s.handle(conn, g)
	}
}

func (s *Server) handle(raw net.Conn, g *gate) {
	defer func() {
		s.mu.Lock()
		delete(s.rawConns, raw)
		s.mu.Unlock()
		_ = raw.Close()
	}()

	conn := &gatedConn{Conn: raw, gate: g}
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, s.config)
	if err != nil {
		return
	}
	s.connCount.Add(1)

	s.mu.Lock()
	s.sshConns[sshConn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.sshConns, sshConn)
		s.mu.Unlock()
	}()

	go s.handleRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			_ = newChan.Reject(ssh.UnknownChannelType, "testssh: only direct-tcpip is supported")
			continue
		}
		if s.hangChannels.Load() {
			go hangChannel(newChan)
			continue
		}
		go s.handleDirectTCPIP(newChan)
	}
	_ = sshConn.Close()
}

// hangChannel 不立即接受或拒绝，而是在数秒后拒绝，避免测试服务器永久挂着请求。
func hangChannel(newChan ssh.NewChannel) {
	time.Sleep(5 * time.Second)
	_ = newChan.Reject(ssh.Prohibited, "testssh: channel opens are disabled")
}

func (s *Server) handleRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.WantReply {
			// 回复 true 让客户端保活探针成功；任何回复都能证明传输仍然存活。
			_ = req.Reply(req.Type == "keepalive@openssh.com", nil)
		}
	}
}

type directTCPIPPayload struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func (s *Server) handleDirectTCPIP(newChan ssh.NewChannel) {
	var payload directTCPIPPayload
	if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, "testssh: bad direct-tcpip payload")
		return
	}

	target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
		return
	}

	channel, reqs, err := newChan.Accept()
	if err != nil {
		_ = upstream.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	go func() {
		_, _ = io.Copy(channel, upstream)
		_ = channel.CloseWrite()
	}()
	_, _ = io.Copy(upstream, channel)
	_ = upstream.Close()
	_ = channel.Close()
}

// ClientKey 生成客户端密钥对，返回 signer 以及 ssh.ParsePrivateKey 可解析的
// 无口令 PKCS#8 PEM 编码。
func ClientKey() (ssh.Signer, []byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return signer, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// gate 在冻结期间阻塞传输上的读写。
type gate struct {
	mu     sync.Mutex
	cond   *sync.Cond
	frozen bool
	closed bool
}

func newGate() *gate {
	g := &gate{}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *gate) wait() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.frozen && !g.closed {
		g.cond.Wait()
	}
	return !g.closed
}

func (g *gate) freeze(v bool) {
	g.mu.Lock()
	g.frozen = v
	g.mu.Unlock()
	g.cond.Broadcast()
}

func (g *gate) close() {
	g.mu.Lock()
	g.closed = true
	g.frozen = false
	g.mu.Unlock()
	g.cond.Broadcast()
}

type gatedConn struct {
	net.Conn
	gate *gate
}

func (c *gatedConn) Read(p []byte) (int, error) {
	if !c.gate.wait() {
		return 0, net.ErrClosed
	}
	return c.Conn.Read(p)
}

func (c *gatedConn) Write(p []byte) (int, error) {
	if !c.gate.wait() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}
