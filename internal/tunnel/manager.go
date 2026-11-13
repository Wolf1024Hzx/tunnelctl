package tunnel

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"tunnelctl/internal/config"
)

// DefaultShutdownTimeout 是优雅停机的上限，超时后进程仍会退出；
// 应保持小于 systemd 的 TimeoutStopSec。
const DefaultShutdownTimeout = 10 * time.Second

// Manager 管理一个进程内的全部隧道。
type Manager struct {
	log             *slog.Logger
	tunnels         []*Tunnel
	shutdownTimeout time.Duration
}

// NewManager 为 cfg 中的每条隧道构建运行时状态；隧道在 Run 被调用后才开始连接。
func NewManager(cfg *config.Config, log *slog.Logger, version string) *Manager {
	if log == nil {
		log = slog.Default()
	}
	tunnels := make([]*Tunnel, 0, len(cfg.Tunnels))
	for _, spec := range cfg.Tunnels {
		tunnels = append(tunnels, newTunnel(spec, log.With("tunnel", spec.Name), version))
	}
	return &Manager{
		log:             log,
		tunnels:         tunnels,
		shutdownTimeout: DefaultShutdownTimeout,
	}
}

// Run 并发启动全部隧道，阻塞直到 ctx 被取消，然后释放所有监听与 SSH 连接。
// 单条隧道失败不会中断其他隧道：每条隧道各自重试。
func (m *Manager) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, t := range m.tunnels {
		wg.Add(1)
		go func(t *Tunnel) {
			defer wg.Done()
			t.Run(ctx)
		}(t)
	}

	<-ctx.Done()
	m.log.Info("shutting down", "tunnels", len(m.tunnels))

	// 先关闭监听，确保在剩余连接退出期间不再接受新连接。
	for _, t := range m.tunnels {
		t.Close()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		m.log.Info("all tunnels stopped")
	case <-time.After(m.shutdownTimeout):
		m.log.Warn("shutdown timed out, exiting with tunnels still active", "timeout", m.shutdownTimeout.String())
	}
	return nil
}
