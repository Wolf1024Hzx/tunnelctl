// Command tunnelctl 用一份配置文件守护若干 SSH 本地端口转发隧道，
// 以前台方式运行并由 systemd 管理。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"tunnelctl/internal/config"
	"tunnelctl/internal/logging"
	"tunnelctl/internal/tunnel"
)

// 以下变量通过 -ldflags "-X main.version=..." 注入。
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const (
	exitOK          = 0
	exitConfigError = 1
	exitUsageError  = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tunnelctl", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath   = fs.String("config", config.DefaultPath, "path to the configuration file")
		logLevel     = fs.String("log-level", "info", "log level: debug, info, warn or error")
		showVersion  = fs.Bool("version", false, "print version information and exit")
		validateOnly = fs.Bool("validate", false, "validate the configuration file and exit without opening tunnels")
	)
	fs.Usage = func() { printUsage(stderr, fs) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsageError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tunnelctl: unexpected arguments: %s\n\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return exitUsageError
	}

	if *showVersion {
		fmt.Fprintf(stdout, "tunnelctl %s (commit %s, built %s) %s %s/%s\n",
			version, commit, date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return exitOK
	}

	logger, err := logging.New(*logLevel, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "tunnelctl: %v\n", err)
		return exitUsageError
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "tunnelctl: configuration error: %v\n", err)
		return exitConfigError
	}
	for _, warning := range cfg.Warnings {
		logger.Warn("configuration warning", "detail", warning)
	}
	logger.Info("configuration loaded", "config", cfg.Path, "tunnels", len(cfg.Tunnels))

	if *validateOnly {
		names := make([]string, len(cfg.Tunnels))
		for i, spec := range cfg.Tunnels {
			names[i] = spec.Name
		}
		fmt.Fprintf(stdout, "configuration OK: %s (%d tunnels: %s)\n", cfg.Path, len(cfg.Tunnels), strings.Join(names, ", "))
		return exitOK
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		sig, ok := <-sigCh
		if !ok {
			return
		}
		logger.Info("shutdown signal received", "signal", sig.String())
		cancel()

		// 第二次信号表示操作者不想继续等待优雅停机结束；进程会在管理器的
		// 停机超时内退出，本 goroutine 随之结束。
		sig2, ok := <-sigCh
		if ok {
			logger.Warn("second shutdown signal received, exiting immediately", "signal", sig2.String())
			os.Exit(exitConfigError)
		}
	}()

	logger.Info("starting tunnelctl",
		"version", version,
		"config", cfg.Path,
		"tunnels", len(cfg.Tunnels),
	)

	manager := tunnel.NewManager(cfg, logger, version)
	if err := manager.Run(ctx); err != nil {
		logger.Error("fatal internal error", "err", err.Error())
		return exitConfigError
	}

	logger.Info("stopped")
	return exitOK
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, `Usage: tunnelctl [flags]

tunnelctl keeps SSH local port forwardings alive from one configuration file.
It runs in the foreground, logs to stderr (collected by journald) and is meant
to be managed by a single systemd unit.

Flags:
`)
	fs.PrintDefaults()
	fmt.Fprint(w, "  -h\tprint this help and exit\n")
	fmt.Fprintf(w, `
Exit codes:
  0  clean shutdown (SIGTERM/SIGINT), or a successful -validate/-version run
  1  configuration or startup error
  2  command line usage error

Examples:
  tunnelctl -config /etc/tunnelctl/config.yaml -validate
  tunnelctl -config /etc/tunnelctl/config.yaml -log-level debug
`)
}
