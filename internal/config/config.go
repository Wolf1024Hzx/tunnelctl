// Package config 定义 tunnelctl 的配置文件格式，并做严格、快速失败的校验。
//
// 磁盘格式为 YAML，顶层只有唯一的 "tunnels" 列表；未知字段会被拒绝，
// 拼写错误不会静默回退到默认值。
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultPath 是未提供 -config 时使用的配置文件路径。
	DefaultPath = "/etc/tunnelctl/config.yaml"

	// DefaultSSHPort 是未配置 ssh_port 时使用的 SSH 端口。
	DefaultSSHPort = 22
	// DefaultServerAliveInterval 对齐 sshd_config 中 ServerAliveInterval 的默认值。
	DefaultServerAliveInterval = 30
	// DefaultServerAliveCountMax 对齐 sshd_config 中 ServerAliveCountMax 的默认值。
	DefaultServerAliveCountMax = 3
	// DefaultRestartSec 是首次重连的等待时长。
	DefaultRestartSec = 5
	// DefaultMaxRestartSec 是指数退避的重连上限。
	DefaultMaxRestartSec = 300
	// DefaultConnectTimeout 是 TCP 连接加 SSH 握手的总超时。
	DefaultConnectTimeout = 10 * time.Second

	maxNameRunes = 64
)

// namePattern 允许任意语言的字母与数字（因此中文隧道名可用）以及点、下划线、
// 连字符，便于用 journalctl 的 grep 过滤；空白与 shell 元字符会被拒绝。
var namePattern = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}._-]*$`)

// Int 表示 YAML 整数。与 *int 不同，它会拒绝 "22.5"、带引号的 "22" 等非整数
// 标量，避免拼写错误静默回退到默认值。
type Int int

// UnmarshalYAML 实现 yaml.Unmarshaler。
func (i *Int) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!int" {
		return fmt.Errorf("must be an integer, got %s %q", node.Tag, node.Value)
	}
	var v int
	if err := node.Decode(&v); err != nil {
		return err
	}
	*i = Int(v)
	return nil
}

// File 是 YAML 文档根。
type File struct {
	Tunnels []Tunnel `yaml:"tunnels"`
}

// Tunnel 是配置文件中的一条原始隧道记录。可选的数值与布尔字段用指针表示，
// 以区分“未设置”与有意义的零值（例如 server_alive_interval: 0）。
type Tunnel struct {
	Name                  string `yaml:"name"`
	SSHHost               string `yaml:"ssh_host"`
	SSHPort               *Int   `yaml:"ssh_port"`
	LocalBind             string `yaml:"local_bind"`
	RemoteTarget          string `yaml:"remote_target"`
	IdentityFile          string `yaml:"identity_file"`
	ServerAliveInterval   *Int   `yaml:"server_alive_interval"`
	ServerAliveCountMax   *Int   `yaml:"server_alive_count_max"`
	RestartSec            *Int   `yaml:"restart_sec"`
	StrictHostKeyChecking *bool  `yaml:"strict_host_key_checking"`

	// 可选扩展字段，均有安全默认值。
	KnownHostsFile string `yaml:"known_hosts_file"`
	ConnectTimeout *Int   `yaml:"connect_timeout"`
	MaxRestartSec  *Int   `yaml:"max_restart_sec"`
}

// Spec 是完成默认值填充与校验后的隧道定义。
type Spec struct {
	Name string

	SSHUser string
	SSHHost string
	SSHPort int

	LocalBind    string
	RemoteTarget string

	IdentityFile   string // 绝对路径；为空时自动探测
	KnownHostsFile string // 绝对路径；为空时使用系统默认位置

	ServerAliveInterval time.Duration // 为 0 时关闭保活
	ServerAliveCountMax int
	RestartDelay        time.Duration
	MaxRestartDelay     time.Duration
	ConnectTimeout      time.Duration

	StrictHostKeyChecking bool
}

// SSHAddr 返回可直接拨号的 "host:port" 形式 SSH 端点。
func (s Spec) SSHAddr() string {
	return net.JoinHostPort(s.SSHHost, strconv.Itoa(s.SSHPort))
}

// SSHLogin 返回用于日志的 "user@host:port"。
func (s Spec) SSHLogin() string {
	return s.SSHUser + "@" + s.SSHAddr()
}

// Config 是加载配置文件的结果。
type Config struct {
	Path     string
	Dir      string
	Tunnels  []Spec
	Warnings []string
}

// ValidationError 汇总文件中的全部问题，使一次运行即可报告所有错误，
// 而不是遇到第一个就停下。
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("invalid configuration:")
	for _, p := range e.Problems {
		b.WriteString("\n  - ")
		b.WriteString(p)
	}
	return b.String()
}

// Load 读取、解析并校验 path 指向的配置文件。
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration path %q: %w", path, err)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("read configuration file: %w", err)
	}
	cfg, err := Parse(data, abs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", abs, err)
	}
	return cfg, nil
}

// Parse 解码并校验 data。path 仅用于错误信息与解析相对的
// identity_file/known_hosts_file 路径。
func Parse(data []byte, path string) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("configuration is empty")
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var f File
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("configuration is empty")
		}
		return nil, fmt.Errorf("parse YAML: %w", err)
	}

	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		// 尾随的 "---"（或只含注释的文档）会被解码为空 null 文档；这里选择容忍，
		// 以便手工编辑的文件末尾多一个分隔符也能使用。
		if !isNullDocument(&extra) {
			return nil, errors.New("parse YAML: multiple YAML documents are not supported")
		}
	case !errors.Is(err, io.EOF):
		return nil, fmt.Errorf("parse YAML: %w", err)
	}

	cfg := &Config{Path: path, Dir: filepath.Dir(path)}
	if len(f.Tunnels) == 0 {
		return nil, errors.New(`no tunnels defined: the "tunnels" list must contain at least one entry`)
	}

	var problems []string
	specs := make([]Spec, 0, len(f.Tunnels))
	for i, raw := range f.Tunnels {
		spec, errs, warnings := parseTunnel(i, raw, cfg.Dir)
		problems = append(problems, errs...)
		cfg.Warnings = append(cfg.Warnings, warnings...)
		specs = append(specs, spec)
	}

	problems = append(problems, duplicateProblems(specs)...)
	if len(problems) > 0 {
		return nil, &ValidationError{Problems: problems}
	}

	cfg.Tunnels = specs
	return cfg, nil
}

func duplicateProblems(specs []Spec) []string {
	var problems []string
	names := make(map[string]int, len(specs))

	// 按端口分组并做语义比较："0.0.0.0:8080"、"[::]:8080" 与 ":8080" 都表示
	// “监听所有网卡”，而 "[0:0:0:0:0:0:0:1]:8084" 与 "[::1]:8084" 是同一地址。
	// 通配监听还会遮蔽同端口的特定地址，因此这些组合也会被拒绝。
	binds := make(map[int][]bindRef, len(specs))

	for i, s := range specs {
		if s.Name != "" {
			if prev, ok := names[s.Name]; ok {
				problems = append(problems, fmt.Sprintf(
					"tunnels[%d].name: duplicate tunnel name %q (already used by tunnels[%d])", i, s.Name, prev))
			} else {
				names[s.Name] = i
			}
		}

		host, port, ok := splitBind(s.LocalBind)
		if !ok {
			continue
		}
		for _, prev := range binds[port] {
			if prev.host == host || prev.wildcard || host == "" {
				problems = append(problems, fmt.Sprintf(
					"tunnels[%d].local_bind: %q conflicts with %q on tunnels[%d] (port %d is already claimed: same address, an equivalent IPv6 form, or a wildcard listener)",
					i, s.LocalBind, prev.display, prev.index, port))
				break
			}
		}
		binds[port] = append(binds[port], bindRef{index: i, host: host, wildcard: host == "", display: s.LocalBind})
	}
	return problems
}

type bindRef struct {
	index    int
	host     string
	wildcard bool
	display  string
}

// splitBind 从合法的 local_bind 值中取出规范化主机（空字符串表示通配监听）与端口。
func splitBind(local string) (host string, port int, ok bool) {
	if local == "" {
		return "", 0, false
	}
	h, p, err := net.SplitHostPort(local)
	if err != nil {
		return "", 0, false
	}
	pi, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, false
	}
	return canonicalHost(h), pi, true
}

func canonicalHost(h string) string {
	if h == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	}
	return strings.ToLower(h)
}

func isNullDocument(n *yaml.Node) bool {
	if n == nil || n.Kind == 0 {
		return true
	}
	if n.Kind != yaml.DocumentNode {
		return false
	}
	if len(n.Content) == 0 {
		return true
	}
	content := n.Content[0]
	return content.Kind == yaml.ScalarNode && content.Tag == "!!null"
}

func parseTunnel(index int, raw Tunnel, baseDir string) (Spec, []string, []string) {
	var errs, warnings []string

	spec := Spec{
		SSHPort:               DefaultSSHPort,
		ServerAliveInterval:   DefaultServerAliveInterval * time.Second,
		ServerAliveCountMax:   DefaultServerAliveCountMax,
		RestartDelay:          DefaultRestartSec * time.Second,
		MaxRestartDelay:       DefaultMaxRestartSec * time.Second,
		ConnectTimeout:        DefaultConnectTimeout,
		StrictHostKeyChecking: true,
	}

	prefix := fmt.Sprintf("tunnels[%d]", index)
	spec.Name = strings.TrimSpace(raw.Name)
	switch {
	case spec.Name == "":
		errs = append(errs, prefix+".name: required field is missing")
	case spec.Name != raw.Name:
		errs = append(errs, prefix+".name: must not contain leading or trailing whitespace")
	}
	if spec.Name != "" {
		prefix += fmt.Sprintf(" (tunnel %q)", spec.Name)
		if len([]rune(spec.Name)) > maxNameRunes {
			errs = append(errs, fmt.Sprintf("%s.name: %d characters exceed the maximum of %d", prefix, len([]rune(spec.Name)), maxNameRunes))
		}
		if !namePattern.MatchString(spec.Name) {
			errs = append(errs, prefix+`.name: may only contain letters, digits, '.', '_' and '-', and must not start with a punctuation character`)
		}
	}

	// ssh_host：SSH 登录目标
	if strings.TrimSpace(raw.SSHHost) == "" {
		errs = append(errs, prefix+".ssh_host: required field is missing")
	} else {
		user, host, err := ParseSSHLogin(raw.SSHHost)
		if err != nil {
			errs = append(errs, prefix+".ssh_host: "+err.Error())
		} else {
			spec.SSHUser, spec.SSHHost = user, host
		}
	}

	// ssh_port：SSH 端口
	if raw.SSHPort != nil {
		v := int(*raw.SSHPort)
		if err := validatePort(v); err != nil {
			errs = append(errs, prefix+".ssh_port: "+err.Error())
		} else {
			spec.SSHPort = v
		}
	}

	// local_bind：本地监听地址
	if strings.TrimSpace(raw.LocalBind) == "" {
		errs = append(errs, prefix+".local_bind: required field is missing")
	} else {
		bind, port, err := splitHostPort(raw.LocalBind, true)
		if err != nil {
			errs = append(errs, prefix+".local_bind: "+err.Error())
		} else {
			spec.LocalBind = bind
			if port < 1024 {
				warnings = append(warnings, fmt.Sprintf(
					"%s.local_bind: port %d is below 1024; on Linux this requires root or CAP_NET_BIND_SERVICE",
					prefix, port))
			}
		}
	}

	// remote_target：远端目标
	if strings.TrimSpace(raw.RemoteTarget) == "" {
		errs = append(errs, prefix+".remote_target: required field is missing")
	} else {
		target, _, err := splitHostPort(raw.RemoteTarget, false)
		if err != nil {
			errs = append(errs, prefix+".remote_target: "+err.Error())
		} else {
			spec.RemoteTarget = target
		}
	}

	// 可选文件路径
	if raw.IdentityFile != "" {
		p, err := resolvePath(baseDir, raw.IdentityFile)
		if err != nil {
			errs = append(errs, prefix+".identity_file: "+err.Error())
		} else {
			spec.IdentityFile = p
		}
	}
	if raw.KnownHostsFile != "" {
		p, err := resolvePath(baseDir, raw.KnownHostsFile)
		if err != nil {
			errs = append(errs, prefix+".known_hosts_file: "+err.Error())
		} else {
			spec.KnownHostsFile = p
		}
	}

	// server_alive_interval：保活间隔
	if raw.ServerAliveInterval != nil {
		v := int(*raw.ServerAliveInterval)
		switch {
		case v < 0 || v > 86400:
			errs = append(errs, fmt.Sprintf("%s.server_alive_interval: %d is out of range (0-86400; 0 disables keepalive)", prefix, v))
		case v == 0:
			spec.ServerAliveInterval = 0
		default:
			spec.ServerAliveInterval = time.Duration(v) * time.Second
		}
	}

	// server_alive_count_max：保活失败阈值
	if raw.ServerAliveCountMax != nil {
		v := int(*raw.ServerAliveCountMax)
		switch {
		case v < 0 || v > 100:
			errs = append(errs, fmt.Sprintf("%s.server_alive_count_max: %d is out of range (0-100)", prefix, v))
		case spec.ServerAliveInterval > 0 && v < 1:
			errs = append(errs, fmt.Sprintf("%s.server_alive_count_max: %d must be at least 1 when keepalive is enabled", prefix, v))
		default:
			spec.ServerAliveCountMax = v
		}
	}

	// restart_sec：重连基础间隔
	restartValid := true
	if raw.RestartSec != nil {
		v := int(*raw.RestartSec)
		if v < 1 || v > 3600 {
			errs = append(errs, fmt.Sprintf("%s.restart_sec: %d is out of range (1-3600)", prefix, v))
			restartValid = false
		} else {
			spec.RestartDelay = time.Duration(v) * time.Second
		}
	}

	// max_restart_sec：即使不配置本项（使用默认 300s），也会与生效的
	// restart_sec 比较上限；否则较大的 restart_sec 会在运行时被静默压成固定延迟。
	if raw.MaxRestartSec != nil {
		v := int(*raw.MaxRestartSec)
		switch {
		case v < 1 || v > 86400:
			errs = append(errs, fmt.Sprintf("%s.max_restart_sec: %d is out of range (1-86400)", prefix, v))
		case restartValid && time.Duration(v)*time.Second < spec.RestartDelay:
			errs = append(errs, fmt.Sprintf("%s.max_restart_sec: %d must be greater than or equal to restart_sec (%d)", prefix, v, int(spec.RestartDelay/time.Second)))
		default:
			spec.MaxRestartDelay = time.Duration(v) * time.Second
		}
	} else if restartValid && spec.RestartDelay > spec.MaxRestartDelay {
		errs = append(errs, fmt.Sprintf(
			"%s.max_restart_sec: the default %d is lower than restart_sec (%d); raise max_restart_sec or lower restart_sec",
			prefix, int(spec.MaxRestartDelay/time.Second), int(spec.RestartDelay/time.Second)))
	}

	// connect_timeout：连接超时
	if raw.ConnectTimeout != nil {
		v := int(*raw.ConnectTimeout)
		if v < 1 || v > 300 {
			errs = append(errs, fmt.Sprintf("%s.connect_timeout: %d is out of range (1-300 seconds)", prefix, v))
		} else {
			spec.ConnectTimeout = time.Duration(v) * time.Second
		}
	}

	// strict_host_key_checking：主机密钥校验开关
	if raw.StrictHostKeyChecking != nil {
		spec.StrictHostKeyChecking = *raw.StrictHostKeyChecking
	}
	if !spec.StrictHostKeyChecking {
		warnings = append(warnings, fmt.Sprintf(
			"%s.strict_host_key_checking: disabled; the SSH server's identity will NOT be verified and the connection is vulnerable to man-in-the-middle attacks", prefix))
	} else if len(KnownHostsFiles(spec)) == 0 {
		hint := filepath.Join("~", ".ssh", "known_hosts")
		if spec.KnownHostsFile != "" {
			hint = spec.KnownHostsFile
		}
		warnings = append(warnings, fmt.Sprintf(
			"%s: strict host key checking is enabled but no known_hosts file was found (%s); add the host key with ssh-keyscan before the tunnel can connect",
			prefix, hint))
	}

	return spec, errs, warnings
}

// ParseSSHLogin 把 "user@host"（允许带方括号的 IPv6 字面量）拆分为用户名与主机。
// host 中内嵌的端口会被拒绝并给出针对性提示，因为端口应写在 ssh_port 中。
func ParseSSHLogin(raw string) (user, host string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("must not be empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "", fmt.Errorf("must not contain whitespace, got %q", raw)
	}
	at := strings.LastIndex(s, "@")
	if at < 0 {
		return "", "", fmt.Errorf(`must be in the form "user@host", got %q`, raw)
	}
	user, host = s[:at], s[at+1:]
	if user == "" {
		return "", "", fmt.Errorf("user part is empty in %q", raw)
	}
	if strings.Contains(user, "@") {
		return "", "", fmt.Errorf("user part %q must not contain '@'", user)
	}
	if host == "" {
		return "", "", fmt.Errorf("host part is empty in %q", raw)
	}
	if strings.ContainsAny(host, "/@") {
		return "", "", fmt.Errorf("host part %q must not contain '/' or '@'", host)
	}

	hostPart := host
	switch {
	case strings.HasPrefix(hostPart, "["):
		// 带方括号的 IPv6 字面量："[2001:db8::1]"。
		if strings.HasSuffix(hostPart, "]") {
			host = hostPart[1 : len(hostPart)-1]
			break
		}
		if close := strings.Index(hostPart, "]"); close >= 0 {
			return "", "", fmt.Errorf(`host part %q looks like "host:port"; remove the port from ssh_host and set it in ssh_port`, hostPart)
		}
		return "", "", fmt.Errorf("host part %q has an unmatched '['", hostPart)
	case strings.Contains(hostPart, ":"):
		// 未加方括号的 "host:port" 或未加方括号的 IPv6 字面量。
		if _, parseErr := netip.ParseAddr(hostPart); parseErr != nil {
			return "", "", fmt.Errorf(`host part %q contains ':' but is not an IPv6 address; remove the port from ssh_host and set it in ssh_port`, hostPart)
		}
		host = hostPart
	default:
		host = hostPart
	}

	if host == "" {
		return "", "", fmt.Errorf("host part is empty in %q", raw)
	}
	return user, host, nil
}

// splitHostPort 校验 "host:port"；allowEmptyHost 允许 ":8080"（监听所有网卡），
// 返回规范化地址与端口。
func splitHostPort(raw string, allowEmptyHost bool) (string, int, error) {
	raw = strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, fmt.Errorf(`invalid address %q: expected "host:port" (e.g. "127.0.0.1:8080"): %v`, raw, err)
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return "", 0, fmt.Errorf("invalid address %q: host must not contain whitespace", raw)
	}
	if host == "" && !allowEmptyHost {
		return "", 0, fmt.Errorf(`invalid address %q: host must not be empty`, raw)
	}
	if portStr == "" {
		return "", 0, fmt.Errorf("invalid address %q: port is missing", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid address %q: port %q is not a number", raw, portStr)
	}
	if err := validatePort(port); err != nil {
		return "", 0, fmt.Errorf("invalid address %q: %v", raw, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), port, nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d is out of range (1-65535)", port)
	}
	return nil
}

// resolvePath 展开开头的 "~"，并把相对路径按配置文件所在目录解析，
// 这样 systemd 下工作目录为 "/" 时相对密钥路径依然有效。
func resolvePath(baseDir, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot expand %q: %w", p, err)
		}
		p = filepath.Join(home, strings.TrimLeft(strings.TrimPrefix(p, "~"), `/\`))
	} else if strings.HasPrefix(p, "~") {
		return "", fmt.Errorf("cannot expand %q: only \"~\" and \"~/...\" are supported (no ~user expansion)", p)
	}
	// 绝对路径原样保留。前导斜杠的判断也让 POSIX 风格路径在 Windows 上校验
	// Linux 配置时保持可用（Windows 下 filepath.IsAbs("/etc/...") 为 false）。
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") {
		return p, nil
	}
	return filepath.Join(baseDir, p), nil
}

// KnownHostsFiles 返回 spec 会使用的、实际存在的 known_hosts 文件。
// 设置了 spec.KnownHostsFile 时只使用它，否则使用 OpenSSH 的系统默认位置。
func KnownHostsFiles(spec Spec) []string {
	if spec.KnownHostsFile != "" {
		if info, err := os.Stat(spec.KnownHostsFile); err == nil && !info.IsDir() {
			return []string{spec.KnownHostsFile}
		}
		return nil
	}

	var candidates []string
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".ssh", "known_hosts"))
	}
	candidates = append(candidates, "/etc/ssh/ssh_known_hosts")

	var existing []string
	for _, f := range candidates {
		if info, err := os.Stat(f); err == nil && !info.IsDir() {
			existing = append(existing, f)
		}
	}
	return existing
}
