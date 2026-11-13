package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// tunnelNameRE 去掉 parseTunnel 在字段路径后追加的 `(tunnel "...")` 装饰，
// 让断言可以直接使用纯结构路径。
var tunnelNameRE = regexp.MustCompile(` \(tunnel "[^"]*"\)`)

func normalizePaths(s string) string { return tunnelNameRE.ReplaceAllString(s, "") }

// parseWithHome 在把 HOME/USERPROFILE 指向空临时目录后解析配置，
// 使主机密钥相关告警可确定地复现。
func parseWithHome(t *testing.T, body string) (*Config, error) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(t.TempDir(), "config.yaml")
	return Parse([]byte(body), path)
}

func mustParse(t *testing.T, body string) *Config {
	t.Helper()
	cfg, err := parseWithHome(t, body)
	if err != nil {
		t.Fatalf("Parse() error = %v, want success", err)
	}
	return cfg
}

func TestParseDefaults(t *testing.T) {
	cfg := mustParse(t, `
tunnels:
  - name: db
    ssh_host: deploy@10.0.0.5
    local_bind: 127.0.0.1:13306
    remote_target: 127.0.0.1:3306
`)
	if len(cfg.Tunnels) != 1 {
		t.Fatalf("got %d tunnels, want 1", len(cfg.Tunnels))
	}
	s := cfg.Tunnels[0]
	if s.Name != "db" || s.SSHUser != "deploy" || s.SSHHost != "10.0.0.5" {
		t.Errorf("unexpected identity fields: %+v", s)
	}
	if s.SSHPort != DefaultSSHPort {
		t.Errorf("SSHPort = %d, want %d", s.SSHPort, DefaultSSHPort)
	}
	if s.ServerAliveInterval != DefaultServerAliveInterval*time.Second {
		t.Errorf("ServerAliveInterval = %v", s.ServerAliveInterval)
	}
	if s.ServerAliveCountMax != DefaultServerAliveCountMax {
		t.Errorf("ServerAliveCountMax = %d", s.ServerAliveCountMax)
	}
	if s.RestartDelay != DefaultRestartSec*time.Second {
		t.Errorf("RestartDelay = %v", s.RestartDelay)
	}
	if s.MaxRestartDelay != DefaultMaxRestartSec*time.Second {
		t.Errorf("MaxRestartDelay = %v", s.MaxRestartDelay)
	}
	if s.ConnectTimeout != DefaultConnectTimeout {
		t.Errorf("ConnectTimeout = %v", s.ConnectTimeout)
	}
	if !s.StrictHostKeyChecking {
		t.Error("StrictHostKeyChecking = false, want true by default")
	}
	if s.SSHAddr() != "10.0.0.5:22" {
		t.Errorf("SSHAddr() = %q", s.SSHAddr())
	}
	if s.LocalBind != "127.0.0.1:13306" || s.RemoteTarget != "127.0.0.1:3306" {
		t.Errorf("unexpected addresses: %+v", s)
	}
}

func TestParseExplicitValues(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := mustParse(t, `
tunnels:
  - name: "内网数据库"
    ssh_host: "ops@bastion.example.com"
    ssh_port: 2222
    local_bind: "0.0.0.0:18080"
    remote_target: "127.0.0.1:8080"
    identity_file: "/etc/tunnelctl/id_ed25519"
    server_alive_interval: 0
    restart_sec: 3
    strict_host_key_checking: false
    known_hosts_file: `+knownHosts+`
    connect_timeout: 4
    max_restart_sec: 60
`)
	s := cfg.Tunnels[0]
	if s.SSHPort != 2222 || s.SSHAddr() != "bastion.example.com:2222" {
		t.Errorf("ssh address = %q port %d", s.SSHAddr(), s.SSHPort)
	}
	if s.ServerAliveInterval != 0 {
		t.Errorf("ServerAliveInterval = %v, want keepalive disabled", s.ServerAliveInterval)
	}
	if s.RestartDelay != 3*time.Second || s.MaxRestartDelay != 60*time.Second {
		t.Errorf("restart delays = %v / %v", s.RestartDelay, s.MaxRestartDelay)
	}
	if s.ConnectTimeout != 4*time.Second {
		t.Errorf("ConnectTimeout = %v", s.ConnectTimeout)
	}
	if s.StrictHostKeyChecking {
		t.Error("StrictHostKeyChecking = true, want false as configured")
	}
	if s.KnownHostsFile != knownHosts {
		t.Errorf("KnownHostsFile = %q, want %q", s.KnownHostsFile, knownHosts)
	}
	if s.LocalBind != "0.0.0.0:18080" {
		t.Errorf("LocalBind = %q", s.LocalBind)
	}
}

func TestParseRelativeAndTildePaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	dir := t.TempDir()
	body := `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:1000
    remote_target: 127.0.0.1:2000
    identity_file: keys/id_ed25519
  - name: b
    ssh_host: u@h
    local_bind: 127.0.0.1:1001
    remote_target: 127.0.0.1:2001
    identity_file: ~/.ssh/id_ed25519
`
	cfg, err := Parse([]byte(body), filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if want := filepath.Join(dir, "keys", "id_ed25519"); cfg.Tunnels[0].IdentityFile != want {
		t.Errorf("relative identity_file = %q, want %q", cfg.Tunnels[0].IdentityFile, want)
	}
	if want := filepath.Join(home, ".ssh", "id_ed25519"); cfg.Tunnels[1].IdentityFile != want {
		t.Errorf("tilde identity_file = %q, want %q", cfg.Tunnels[1].IdentityFile, want)
	}
}

func TestParseEmptyHostBind(t *testing.T) {
	cfg := mustParse(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: ":8080"
    remote_target: 127.0.0.1:80
`)
	if cfg.Tunnels[0].LocalBind != ":8080" {
		t.Errorf("LocalBind = %q, want \":8080\"", cfg.Tunnels[0].LocalBind)
	}
}

func TestParseIPv6(t *testing.T) {
	cfg := mustParse(t, `
tunnels:
  - name: v6
    ssh_host: "u@[2001:db8::1]"
    local_bind: "[::1]:8080"
    remote_target: "[2001:db8::2]:443"
`)
	s := cfg.Tunnels[0]
	if s.SSHHost != "2001:db8::1" {
		t.Errorf("SSHHost = %q", s.SSHHost)
	}
	if s.SSHAddr() != "[2001:db8::1]:22" {
		t.Errorf("SSHAddr() = %q", s.SSHAddr())
	}
	if s.LocalBind != "[::1]:8080" {
		t.Errorf("LocalBind = %q", s.LocalBind)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string // 错误信息中必须出现的子串
	}{
		{
			name: "missing name",
			body: "tunnels:\n  - ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].name: required field is missing",
		},
		{
			name: "missing ssh_host",
			body: "tunnels:\n  - name: a\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].ssh_host: required field is missing",
		},
		{
			name: "ssh_host without user",
			body: "tunnels:\n  - name: a\n    ssh_host: 10.0.0.5\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: `must be in the form "user@host"`,
		},
		{
			name: "missing local_bind",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].local_bind: required field is missing",
		},
		{
			name: "local_bind without port",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].local_bind: invalid address",
		},
		{
			name: "local_bind port out of range",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:70000\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].local_bind: invalid address",
		},
		{
			name: "remote_target without host",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: ':80'\n",
			want: "tunnels[0].remote_target: invalid address",
		},
		{
			name: "ssh_port out of range",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    ssh_port: 0\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].ssh_port: port 0 is out of range",
		},
		{
			name: "unknown field",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n    bindport: 1\n",
			want: "line 6",
		},
		{
			name: "wrong type for port",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    ssh_port: \"abc\"\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "must be an integer",
		},
		{
			name: "duplicate name",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:3\n    remote_target: 127.0.0.1:4\n",
			want: `duplicate tunnel name "a"`,
		},
		{
			name: "duplicate local_bind",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n  - name: b\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:4\n",
			want: `conflicts with "127.0.0.1:1"`,
		},
		{
			name: "empty tunnels",
			body: "tunnels: []\n",
			want: `no tunnels defined`,
		},
		{
			name: "empty file",
			body: "   \n",
			want: "configuration is empty",
		},
		{
			name: "multiple documents",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n---\ntunnels: []\n",
			want: "multiple YAML documents",
		},
		{
			name: "name with whitespace",
			body: "tunnels:\n  - name: \"my tunnel\"\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].name: may only contain",
		},
		{
			name: "name starting with punctuation",
			body: "tunnels:\n  - name: _hidden\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "tunnels[0].name: may only contain",
		},
		{
			name: "keepalive count max zero",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n    server_alive_count_max: 0\n",
			want: "tunnels[0].server_alive_count_max: 0 must be at least 1",
		},
		{
			name: "keepalive interval out of range",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n    server_alive_interval: 86401\n",
			want: "server_alive_interval: 86401 is out of range",
		},
		{
			name: "restart_sec out of range",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n    restart_sec: 0\n",
			want: "restart_sec: 0 is out of range",
		},
		{
			name: "max_restart_sec below restart_sec",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n    restart_sec: 30\n    max_restart_sec: 10\n",
			want: "must be greater than or equal to restart_sec (30)",
		},
		{
			name: "connect_timeout out of range",
			body: "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n    connect_timeout: 0\n",
			want: "connect_timeout: 0 is out of range",
		},
		{
			name: "top-level unknown key",
			body: "verbosity: debug\ntunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:1\n    remote_target: 127.0.0.1:2\n",
			want: "field verbosity not found",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseWithHome(t, tc.body)
			if err == nil {
				t.Fatalf("Parse() succeeded, want error containing %q", tc.want)
			}
			msg := normalizePaths(err.Error())
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("error = %q, want it to contain %q", msg, tc.want)
			}
		})
	}
}

func TestParseAggregatesAllProblems(t *testing.T) {
	_, err := parseWithHome(t, `
tunnels:
  - name: a
    local_bind: 127.0.0.1:1
    remote_target: 127.0.0.1:2
  - name: b
    ssh_host: u@h
    local_bind: nope
    remote_target: 127.0.0.1:2
`)
	if err == nil {
		t.Fatal("Parse() succeeded, want error")
	}
	msg := normalizePaths(err.Error())
	for _, want := range []string{"tunnels[0].ssh_host", "tunnels[1].local_bind"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error should mention %q, got:\n%s", want, msg)
		}
	}
}

func TestParseWarnings(t *testing.T) {
	t.Run("strict host key checking disabled", func(t *testing.T) {
		cfg := mustParse(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:8080
    remote_target: 127.0.0.1:2
    strict_host_key_checking: false
`)
		assertWarning(t, cfg, "strict_host_key_checking: disabled")
	})

	t.Run("no known_hosts file", func(t *testing.T) {
		cfg := mustParse(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:8080
    remote_target: 127.0.0.1:2
`)
		assertWarning(t, cfg, "no known_hosts file was found")
	})

	t.Run("privileged local port", func(t *testing.T) {
		cfg := mustParse(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:443
    remote_target: 127.0.0.1:2
`)
		assertWarning(t, cfg, "port 443 is below 1024")
	})
}

func assertWarning(t *testing.T, cfg *Config, want string) {
	t.Helper()
	for _, w := range cfg.Warnings {
		if strings.Contains(w, want) {
			return
		}
	}
	t.Fatalf("warnings %q do not contain %q", cfg.Warnings, want)
}

func TestKnownHostsFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	if got := KnownHostsFiles(Spec{}); len(got) != 0 {
		t.Errorf("KnownHostsFiles() = %v, want none", got)
	}

	path := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := KnownHostsFiles(Spec{}); len(got) != 1 || got[0] != path {
		t.Errorf("KnownHostsFiles() = %v, want [%s]", got, path)
	}

	if got := KnownHostsFiles(Spec{KnownHostsFile: filepath.Join(home, "missing")}); len(got) != 0 {
		t.Errorf("KnownHostsFiles(missing) = %v, want none", got)
	}
}

func TestLoadReportsFilePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("tunnels: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() succeeded, want error")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error %q should contain the file path %q", err.Error(), path)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if err == nil {
		t.Fatal("Load() succeeded, want error")
	}
	if !strings.Contains(err.Error(), "read configuration file") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestParseRejectsSemanticallyDuplicateBinds(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "wildcard and 0.0.0.0",
			body: "tunnels:\n" +
				"  - name: a\n    ssh_host: u@h\n    local_bind: \":8080\"\n    remote_target: 127.0.0.1:1\n" +
				"  - name: b\n    ssh_host: u@h\n    local_bind: 0.0.0.0:8080\n    remote_target: 127.0.0.1:2\n",
			want: "port 8080 is already claimed",
		},
		{
			name: "equivalent IPv6 text forms",
			body: "tunnels:\n" +
				"  - name: a\n    ssh_host: u@h\n    local_bind: \"[::1]:8084\"\n    remote_target: 127.0.0.1:1\n" +
				"  - name: b\n    ssh_host: u@h\n    local_bind: \"[0:0:0:0:0:0:0:1]:8084\"\n    remote_target: 127.0.0.1:2\n",
			want: "port 8084 is already claimed",
		},
		{
			name: "wildcard shadows a specific address",
			body: "tunnels:\n" +
				"  - name: a\n    ssh_host: u@h\n    local_bind: 0.0.0.0:8085\n    remote_target: 127.0.0.1:1\n" +
				"  - name: b\n    ssh_host: u@h\n    local_bind: 127.0.0.1:8085\n    remote_target: 127.0.0.1:2\n",
			want: "port 8085 is already claimed",
		},
		{
			name: "hostname case difference",
			body: "tunnels:\n" +
				"  - name: a\n    ssh_host: u@h\n    local_bind: LOCALHOST:8086\n    remote_target: 127.0.0.1:1\n" +
				"  - name: b\n    ssh_host: u@h\n    local_bind: localhost:8086\n    remote_target: 127.0.0.1:2\n",
			want: "port 8086 is already claimed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseWithHome(t, tc.body)
			if err == nil {
				t.Fatalf("Parse() succeeded, want error containing %q", tc.want)
			}
			if !strings.Contains(normalizePaths(err.Error()), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestParseAllowsSamePortOnDifferentAddresses(t *testing.T) {
	cfg := mustParse(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 192.0.2.10:9000
    remote_target: 127.0.0.1:1
  - name: b
    ssh_host: u@h
    local_bind: 192.0.2.11:9000
    remote_target: 127.0.0.1:2
`)
	if len(cfg.Tunnels) != 2 {
		t.Fatalf("got %d tunnels, want 2", len(cfg.Tunnels))
	}
}

func TestParseAcceptsTrailingEmptyDocument(t *testing.T) {
	cfg := mustParse(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:10021
    remote_target: 127.0.0.1:10022
---
`)
	if len(cfg.Tunnels) != 1 {
		t.Fatalf("got %d tunnels, want 1", len(cfg.Tunnels))
	}
}

func TestParseRejectsNonIntegerNumbers(t *testing.T) {
	for _, field := range []string{"ssh_port: 22.5", "restart_sec: 5.5", "connect_timeout: 2.5"} {
		t.Run(field, func(t *testing.T) {
			body := "tunnels:\n  - name: a\n    ssh_host: u@h\n    local_bind: 127.0.0.1:10023\n    remote_target: 127.0.0.1:10024\n    " + field + "\n"
			_, err := parseWithHome(t, body)
			if err == nil {
				t.Fatalf("Parse() accepted %q, want a type error", field)
			}
			if !strings.Contains(err.Error(), "must be an integer") {
				t.Fatalf("error = %q, want it to mention an integer", err.Error())
			}
		})
	}
}

func TestParseRejectsTildeUserPaths(t *testing.T) {
	_, err := parseWithHome(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:10025
    remote_target: 127.0.0.1:10026
    identity_file: ~root/.ssh/id_ed25519
`)
	if err == nil {
		t.Fatal("Parse() accepted a ~user path, want error")
	}
	if !strings.Contains(err.Error(), "no ~user expansion") {
		t.Fatalf("error = %q", err.Error())
	}
}

func TestParseRejectsHostWithPort(t *testing.T) {
	tests := []struct {
		name string
		host string
	}{
		{"plain host:port", "u@10.20.30.40:2222"},
		{"bracketed IPv6 with port", "u@[2001:db8::1]:2222"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseWithHome(t, `
tunnels:
  - name: a
    ssh_host: "`+tc.host+`"
    local_bind: 127.0.0.1:10027
    remote_target: 127.0.0.1:10028
`)
			if err == nil {
				t.Fatalf("Parse() accepted ssh_host %q, want error", tc.host)
			}
			if !strings.Contains(err.Error(), "remove the port from ssh_host") {
				t.Fatalf("error = %q, want a hint about ssh_port", err.Error())
			}
		})
	}
}

func TestParseRejectsRestartSecAboveDefaultMax(t *testing.T) {
	_, err := parseWithHome(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:10029
    remote_target: 127.0.0.1:10030
    restart_sec: 600
`)
	if err == nil {
		t.Fatal("Parse() accepted restart_sec above the default max, want error")
	}
	if !strings.Contains(err.Error(), "default 300 is lower than restart_sec (600)") {
		t.Fatalf("error = %q", err.Error())
	}
}

func TestParseReportsKeepaliveCountOnce(t *testing.T) {
	_, err := parseWithHome(t, `
tunnels:
  - name: a
    ssh_host: u@h
    local_bind: 127.0.0.1:10031
    remote_target: 127.0.0.1:10032
    server_alive_interval: 0
    server_alive_count_max: -1
`)
	if err == nil {
		t.Fatal("Parse() succeeded, want error")
	}
	msg := normalizePaths(err.Error())
	if got := strings.Count(msg, "server_alive_count_max"); got != 1 {
		t.Fatalf("server_alive_count_max is reported %d times, want exactly 1:\n%s", got, msg)
	}
}
