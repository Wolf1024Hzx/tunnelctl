// Package logging 初始化进程级结构化日志。
//
// 日志统一写入一个 writer（生产环境是 stderr，由 systemd 转发到 journal），
// 采用单行文本（logfmt 风格）格式，便于用
// `journalctl -u tunnelctl | grep '<name>'` 还原单条隧道的时间线。
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// New 按 level 创建文本日志器。
func New(level string, w io.Writer) (*slog.Logger, error) {
	lvl, err := ParseLevel(level)
	if err != nil {
		return nil, err
	}
	handler := slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl})
	return slog.New(handler), nil
}

// ParseLevel 把 -log-level 参数值转换为 slog 级别。
func ParseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("unknown log level %q (supported: debug, info, warn, error)", level)
	}
}
