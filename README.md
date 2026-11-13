# tunnelctl

用一份 YAML 配置管理任意数量 SSH 本地转发（`ssh -L`）隧道的守护进程。它取代“一条隧道一个 systemd unit”的部署方式：**一个二进制、一份配置、一个 unit**，进程内部为每条隧道独立维护 SSH 连接、独立重连，单条隧道故障不影响其他隧道。

行为上等价于若干条这样的命令：

```bash
ssh -N -T -L 127.0.0.1:13306:10.20.5.12:3306 dba@10.20.30.40
ssh -N -T -L 0.0.0.0:18080:127.0.0.1:8080 ops@bastion.example.com
ssh -N -T -L 127.0.0.1:19090:10.99.0.20:443 -p 2222 gw@api-gw.example.net
```

## 目录结构

```
cmd/tunnelctl/main.go      进程入口：参数解析、信号处理、退出码
internal/config            YAML 严格解析、默认值、字段级校验
internal/sshx              SSH 拨号、公钥认证、known_hosts 校验、保活
internal/tunnel            隧道状态机、退避重连、转发、manager 汇总停机
internal/logging           slog 初始化（debug/info/warn/error）
internal/testssh           仅测试用的内嵌 SSH 服务器
config.example.yaml        3 条示例隧道
deploy/tunnelctl.service   示例 systemd unit
Makefile                   构建、交叉编译、测试
```

## 特性

- 单文件、无运行时依赖（`CGO_ENABLED=0` 静态二进制），只需一份配置。
- 任意数量隧道并发运行；每条隧道独立连接、独立重连、独立失败。
- 监听端口常驻：进程存活期间一直占住 `local_bind`，断线时不会被别的进程抢走。
- 指数退避重连 + 抖动，连接稳定运行后自动复位退避。
- SSH 层保活（`server_alive_interval` / `server_alive_count_max`）。
- 默认启用 `known_hosts` 主机密钥校验；显式关闭时打 WARN。
- 严格配置校验：未知字段、类型错误、非法端口、重复名称/端口都会带行号或字段路径报错，`-validate` 可在部署前自检。
- 日志结构化输出到 stderr，每条隧道日志都带 `tunnel=<name>`，便于 `journalctl | grep`。
- `SIGTERM`/`SIGINT` 优雅退出：关闭监听与全部连接，10 秒内退出并释放端口。

## 工作原理

```
进程启动
  └─ 读取并严格校验配置（失败 → 退出码 1，不建立任何连接）
       └─ 每条隧道一个 goroutine：
            ① 绑定 local_bind（常驻；失败按退避重试，不影响其他隧道）
            ② 连接 SSH（TCP + 握手受 connect_timeout 约束）
                 ├─ 成功 → 启动保活探针，开始接受并转发本地连接
                 └─ 失败/断开 → 记录日志 → 指数退避 → 重连（循环 ②）
```

单条隧道的状态机：

```mermaid
stateDiagram-v2
    state "未监听 · 绑定重试" as Unbound
    state "已监听 · 未连接（入站连接立即关闭）" as Listening
    state "转发中（每条连接一条 direct-tcpip 通道）" as Forwarding
    state "退避等待" as Backoff
    state "已退出" as Stopped

    [*] --> Unbound: 进程启动
    Unbound --> Unbound: 绑定失败，退避后重试
    Unbound --> Listening: local_bind 绑定成功
    Listening --> Backoff: SSH 失败（认证 / 主机密钥 / 网络）
    Backoff --> Listening: 退避结束，重新连接
    Listening --> Forwarding: SSH 握手成功，启动保活
    Forwarding --> Backoff: 远端断开 / 保活超时
    Unbound --> Stopped: SIGTERM / SIGINT
    Listening --> Stopped: SIGTERM / SIGINT
    Backoff --> Stopped: SIGTERM / SIGINT
    Forwarding --> Stopped: SIGTERM / SIGINT
    Stopped --> [*]
```

## 快速开始

### 构建

需要 **Go 1.26+**（依赖 `golang.org/x/crypto v0.59.0`，其中包含 2026 年已知 SSH 侧漏洞的修复）。

```bash
# 交叉编译 Linux 静态二进制（amd64 + arm64）
make linux

# 或者手工构建单个平台
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags '-s -w -X main.version=0.1.0 -X main.commit=none -X main.date=unknown' \
  -o tunnelctl ./cmd/tunnelctl
```

产物默认在 `bin/`：`tunnelctl-linux-amd64`、`tunnelctl-linux-arm64`。

Windows/macOS 也能构建出本机可执行文件，用于本地验证（`go build ./cmd/tunnelctl`），但部署目标只有 Linux + systemd。

### 安装与首次启动

```bash
# 0. 创建专用系统用户（unit 里使用 User=tunnel；已有同名用户可跳过）
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tunnel

# 1. 安装二进制与 unit
sudo install -Dm0755 bin/tunnelctl-linux-amd64 /usr/local/bin/tunnelctl
sudo install -Dm0644 deploy/tunnelctl.service /etc/systemd/system/tunnelctl.service

# 2. 配置目录与私钥（示例配置引用三把密钥，按实际情况替换路径）
#    私钥必须 0600，且必须是无口令私钥
sudo install -d -m0750 -o tunnel -g tunnel /etc/tunnelctl /etc/tunnelctl/keys
sudo install -m0600 -o tunnel -g tunnel ~/.ssh/id_ed25519     /etc/tunnelctl/keys/id_ed25519_db
sudo install -m0600 -o tunnel -g tunnel ~/.ssh/id_ed25519_ops /etc/tunnelctl/keys/id_ed25519_ops
sudo install -m0600 -o tunnel -g tunnel ~/.ssh/id_ed25519_gw  /etc/tunnelctl/keys/id_ed25519_gw

# 3. 写配置并自检（不会建立任何连接）
sudo install -m0644 config.example.yaml /etc/tunnelctl/config.yaml
sudo -u tunnel tunnelctl -config /etc/tunnelctl/config.yaml -validate

# 4. 录入主机密钥（首次连接前必须做，tunnelctl 不会自动信任未知主机）
#    示例配置的三条隧道分别登录 10.20.30.40、bastion.example.com、api-gw.example.net:2222
sudo sh -c 'ssh-keyscan -p 22 10.20.30.40 >> /etc/tunnelctl/known_hosts'
sudo sh -c 'ssh-keyscan -p 22 bastion.example.com >> /etc/tunnelctl/known_hosts'
sudo sh -c 'ssh-keyscan -p 2222 api-gw.example.net >> /etc/tunnelctl/known_hosts'
sudo chown tunnel:tunnel /etc/tunnelctl/known_hosts
sudo chmod 0644 /etc/tunnelctl/known_hosts

# 5. 启动并观察日志
sudo systemctl daemon-reload
sudo systemctl enable --now tunnelctl
journalctl -u tunnelctl -f
```

`-validate` 只校验配置语法与语义，不检查私钥是否存在、也不检查主机密钥是否已录入——这两项在运行期按隧道记录 error 并重试（见「认证」「主机密钥校验」）。

`ssh-keyscan` 对非 22 端口会写成 `[host]:port` 形式，`tunnelctl` 直接可识别；`known_hosts` 里被哈希的主机名（OpenSSH 默认 `HashKnownHosts yes`）同样支持。首次录入建议从可信渠道核对主机指纹（例如 `ssh-keyscan -p 22 host | ssh-keygen -lf -`）。

## 命令行

| 参数 | 说明 | 默认 |
|---|---|---|
| `-config <path>` | 配置文件路径 | `/etc/tunnelctl/config.yaml` |
| `-log-level <level>` | `debug` / `info` / `warn` / `error` | `info` |
| `-validate` | 只校验配置并退出，不绑定端口、不建立 SSH 连接 | — |
| `-version` | 输出 `tunnelctl <version> (commit ..., built ...) go...` 并退出 | — |
| `-h` | 打印帮助到 stderr 并退出（退出码 0） | — |

退出码：

| 退出码 | 含义 |
|---|---|
| `0` | 正常停机（收到 `SIGTERM`/`SIGINT`），或 `-validate` / `-version` / `-h` 成功 |
| `1` | 配置错误、配置文件不可读等启动失败；优雅停机过程中第二次收到信号时强制退出也使用 1 |
| `2` | 命令行用法错误（未知参数、非法日志级别、多余位置参数） |

`-validate` 成功时 stdout 输出一行汇总，例如：

```
configuration OK: /etc/tunnelctl/config.yaml (3 tunnels: intranet-db, bastion-web, thirdparty-api)
```

失败时 stderr 输出**全部**问题并返回 1（字段路径带隧道名，重名字段不带）：

```
tunnelctl: configuration error: /etc/tunnelctl/config.yaml: invalid configuration:
  - tunnels[1] (tunnel "db").remote_target: required field is missing
  - tunnels[1].name: duplicate tunnel name "db" (already used by tunnels[0])
```

YAML 语法/类型错误由解析器带着**行号**报出，例如 `line 7: field bindport not found in type config.Tunnel`。

`-validate` 只做配置语义校验（字段、范围、格式、重复项），**不会**去实际绑定端口（否则在已运行的机器上会误报端口占用），也**不检查私钥文件是否存在**——私钥问题在运行期按隧道记录 error 日志并持续重试。

## 配置参考

顶层只有一个 `tunnels` 列表，每项是一条隧道。字段名严格匹配，拼错会直接报错。

### 隧道字段

| 字段 | 必填 | 默认 | 说明 |
|---|---|---|---|
| `name` | 是 | — | 隧道唯一标识，用于日志与排障。支持任意语言字母/数字加 `.` `_` `-`（不加空格），最长 64 字符。 |
| `ssh_host` | 是 | — | SSH 登录目标，必须形如 `user@host`（IPv6 可写 `user@[2001:db8::1]`）。**不要在这里写端口**，端口用 `ssh_port`。 |
| `ssh_port` | 否 | `22` | SSH 端口，1–65535。 |
| `local_bind` | 是 | — | 本机监听地址，形如 `127.0.0.1:13306`；`0.0.0.0:18080` 对外监听；`:8080` 等价于监听所有地址。1–65535。 |
| `remote_target` | 是 | — | 远端目标地址，形如 `127.0.0.1:3306`；由 SSH 服务器侧发起连接（不占用本机 DNS/路由）。 |
| `identity_file` | 否 | 见下 | 私钥路径。未配置时按顺序把 `~/.ssh/id_ed25519`、`~/.ssh/id_rsa`、`~/.ssh/id_ecdsa` 中**存在的密钥都作为候选**逐个尝试（与 OpenSSH 行为一致）。 |
| `server_alive_interval` | 否 | `30` | 保活间隔（秒），0–86400。语义对齐 OpenSSH `ServerAliveInterval`；`0` 表示关闭保活。 |
| `server_alive_count_max` | 否 | `3` | 连续多少次探测无响应判定连接失效，0–100。语义对齐 `ServerAliveCountMax`；保活开启时须 ≥ 1。 |
| `restart_sec` | 否 | `5` | 重连基础间隔（秒），指数退避起点。1–3600。 |
| `strict_host_key_checking` | 否 | `true` | 是否启用 `known_hosts` 主机密钥校验。关闭会在启动时打 WARN。 |

### 可选扩展字段

| 字段 | 默认 | 说明 |
|---|---|---|
| `known_hosts_file` | `~/.ssh/known_hosts` + `/etc/ssh/ssh_known_hosts`（取存在的） | 指定后只用该文件做校验。文件不存在时不报配置错误，但连接会因主机未知而失败并给出提示。 |
| `connect_timeout` | `10` | TCP 连接 + SSH 握手总超时（秒），1–300。 |
| `max_restart_sec` | `300` | 指数退避上限（秒），1–86400。必须 ≥ `restart_sec`；未显式配置时也会用默认 300 参与比较，`restart_sec` 更大时需要显式提高本项。 |

### 路径规则

- 支持 `~` 与 `~/...` 展开；`~user` 形式会被拒绝（不做用户目录展开）。
- 相对路径按**配置文件所在目录**解析，而不是进程工作目录（systemd 下工作目录通常是 `/`）。
- POSIX 绝对路径原样保留。

### 校验规则（拒绝启动的条件）

- 缺少必填字段、`tunnels` 为空、空文件。
- 多个 YAML 文档（尾随的空 `---` 会被忽略）。
- `name` 为空/含空格/含非法字符/超过 64 字符/重复。
- `ssh_host` 不是 `user@host` 形式，或把端口写进了 host（如 `user@host:2222`）。
- 端口不是整数或超出 1–65535。
- `local_bind`/`remote_target` 不是 `host:port` 形式，或 `remote_target` 缺少主机部分。
- 同一配置内 `local_bind` 语义重复：同一地址、等价 IPv6 写法（`[::1]` 与 `[0:0:0:0:0:0:0:1]`），或通配监听（`:8080` / `0.0.0.0:8080`）覆盖同端口的特定地址。
- `restart_sec`、`max_restart_sec`、`connect_timeout`、`server_alive_interval`、`server_alive_count_max` 越界；`max_restart_sec`（含默认 300）小于 `restart_sec`。
- 数值字段不是整数（如 `22.5`）、布尔字段不是布尔、未知字段（含拼写错误）。

## 运行语义

### 监听端口：常驻

**进程启动时就绑定 `local_bind`，并保持到进程退出。** 这是与“断线即释放监听”不同的取舍，原因是：释放后端口可能被其他进程抢走，导致之后每次重连都绑定失败、隧道长期不可用。

由此带来的可观察行为：

- SSH 未连接期间，访问 `local_bind` 的连接会被**接受后立即关闭**（客户端看到连接被重置/关闭，而不是挂起），并记一条 `level=DEBUG` 的 `rejecting inbound connection: ssh connection is down`。
- 端口被占用时，该隧道立即记 `local bind failed` error 并退避重试；**不会**去拨 SSH，也就不会产生无意义的认证失败日志。
- `systemctl stop` / 进程退出后端口立即释放。

### 重连退避

- 首次失败后的等待约为 `restart_sec`（±20% 抖动），之后每次失败翻倍，封顶 `max_restart_sec`，避免多条隧道同时重连造成尖峰。
- 一条连接持续存活 **≥ 60 秒**后断开，退避计数复位（回到 `restart_sec`），避免“连上就断”时退避无限增长；拨号/握手失败不计入存活时间，退避会继续增长。
- 每次失败、每次调度重连、每次连接成功都有日志。
- 端口绑定失败使用同一套退避参数，独立于 SSH 连接退避。

### 保活

- 每 `server_alive_interval` 秒发送一个 `keepalive@openssh.com` 请求（要求回复）。
- 单次探测等待上限为 `min(interval, 10s)`，且不低于 1 秒；连续 `server_alive_count_max` 次无回复/失败即判定连接失效，主动关闭连接并进入重连。
- `server_alive_interval: 0` 关闭保活（对齐 OpenSSH 语义）。
- 服务端不支持该请求但回复了 `false` 也算“存活”。

### 认证

- 支持**公钥认证**，私钥来源：`identity_file`；未配置时把 `~/.ssh/id_ed25519`、`id_rsa`、`id_ecdsa` 中存在的密钥全部作为候选按顺序尝试（与 OpenSSH 一致）。
- 私钥必须**无口令**（`tunnelctl` 以无人值守方式运行，没有地方输入口令）。遇到加密私钥会记录明确的 error 并持续重试：
  `identity_file ... is encrypted with a passphrase; ... use "ssh-keygen -p -f ..." to remove the passphrase`。
- **不支持** ssh-agent、密码认证、键盘交互、FIDO/U2F 密钥，也不读取 `~/.ssh/config`（Host 别名、ProxyJump、ProxyCommand 均不生效）。见“已知限制”。

### 主机密钥校验

- 默认启用（`strict_host_key_checking: true`），使用 `known_hosts` 校验，支持哈希主机名与 `[host]:port` 形式。
- 校验文件查找顺序：`known_hosts_file`（若配置）→ 否则 `~/.ssh/known_hosts` + `/etc/ssh/ssh_known_hosts`（仅使用存在的文件）。
- **只读，不会自动写入**（不做 TOFU 自动信任），首次部署需要 `ssh-keyscan` 录入主机密钥。
- 主机不在 `known_hosts` 时日志会给出可直接复制的 `ssh-keyscan -p <port> <host> >> <file>` 命令；密钥不匹配时提示密钥轮换或中间人攻击，并拒绝连接。
- 显式配置 `strict_host_key_checking: false` 时跳过校验，启动日志会打 WARN。

### 转发

- 每个入站 TCP 连接建立一条独立的 SSH `direct-tcpip` 通道到 `remote_target`，与 `ssh -L` 行为一致，不做连接池。
- 双向拷贝并传递半关闭（half-close），客户端关闭写方向时远端也能感知。
- 没有空闲超时：连接保持到任一端关闭（与 `ssh -L` 一致）。
- SSH 连接断开时，该连接上所有转发中的连接都会被关闭。
- 通道建立（打开 `direct-tcpip`）受 `connect_timeout` 限制：服务端握手成功但迟迟不应答通道请求时，本地连接会在超时后关闭，不会无限占用资源。
- 通道建立失败（远端不可达、超时等）会记录 warn 并关闭本地连接，不影响监听与其他连接。

### 停机与退出码

- `SIGTERM` / `SIGINT`：停止接受新连接、关闭监听、关闭所有 SSH 连接与转发连接，最多等待 **10 秒**后退出。
- 关闭过程中的超时会记 `shutdown timed out`，但仍以 0 退出（监听已在第一步释放）。
- 第二次收到信号立即退出（退出码 1），用于“不想再等”。
- 进程不会自我重启：非 0 退出交给 systemd 的 `Restart=always`。

## 资源与兼容性

- 静态二进制（`CGO_ENABLED=0`），无运行时外部依赖；单个可执行文件即可部署。
- 空闲资源：本机实测 1 条隧道、无流量时工作集约 **10 MB**，6 秒内累计 CPU 时间 0.02 s（接近 0）；Linux 下常驻内存通常为个位数 MB。每条隧道一个守护 goroutine，每条转发连接两个拷贝 goroutine，资源随并发连接数线性增长。
- 部署目标为 Linux；可以用非 root 普通用户运行，监听 <1024 端口时才需要 root 或 `CAP_NET_BIND_SERVICE`。
- 不使用 cgo，`linux/amd64` 与 `linux/arm64` 均已交叉编译验证。

## 日志与排障

日志为单行文本，字段为 `time/level/msg` 加事件相关键；隧道级日志都带 `tunnel=<name>`。默认级别 `info`，`debug` 会额外输出连接级细节（每条转发的建立/关闭、上游断开时拒绝入站连接等）。

日志样例（字段结构为本机实际输出；错误文本措辞随操作系统不同）：

```
time=2026-11-13T13:21:30.895+08:00 level=INFO msg="configuration loaded" config=/etc/tunnelctl/config.yaml tunnels=1
time=2026-11-13T13:21:30.902+08:00 level=INFO msg="starting tunnelctl" version=0.1.0 config=/etc/tunnelctl/config.yaml tunnels=1
time=2026-11-13T13:21:30.902+08:00 level=INFO msg="tunnel starting" tunnel=intranet-db ssh=dba@127.0.0.1:1 local=127.0.0.1:13306 remote=10.20.5.12:3306 keepalive=disabled restart_sec=5s max_restart_sec=1m0s
time=2026-11-13T13:21:30.903+08:00 level=INFO msg="local listener bound" tunnel=intranet-db local=127.0.0.1:13306
time=2026-11-13T13:21:30.904+08:00 level=INFO msg=connecting tunnel=intranet-db ssh=dba@127.0.0.1:1 attempt=1
time=2026-11-13T13:21:30.906+08:00 level=ERROR msg="ssh connection failed" tunnel=intranet-db err="dial 127.0.0.1:1: dial tcp 127.0.0.1:1: connect: connection refused" hint="nothing is accepting connections on 127.0.0.1:1; check ssh_port and the server firewall"
time=2026-11-13T13:21:30.906+08:00 level=WARN msg="connection attempt ended" tunnel=intranet-db err="dial 127.0.0.1:1: ... connection refused" uptime=0s elapsed=2ms attempt=1
time=2026-11-13T13:21:30.906+08:00 level=INFO msg="reconnect scheduled" tunnel=intranet-db in=4.522s attempt=1
```

`uptime` 是 SSH 连接实际存活时长（拨号/握手失败为 `0s`，退避复位只看它），`elapsed` 是本次尝试的总耗时。

端口冲突时的输出：

```
level=ERROR msg="local bind failed" tunnel=bastion-web local=0.0.0.0:18080 err="listen tcp 0.0.0.0:18080: bind: address already in use" retry_in=4.2s attempt=1
level=ERROR msg="local bind hint" tunnel=bastion-web hint="another process is already listening on 0.0.0.0:18080; free the port or change local_bind (on Linux: ss -ltnp 'sport = :18080')"
```

按隧道过滤：

```bash
journalctl -u tunnelctl | grep 'tunnel=intranet-db'
journalctl -u tunnelctl -f | grep -E 'tunnel=(intranet-db|bastion-web)'
```

### 常见错误与处理

| 日志关键字 | 含义 | 处理 |
|---|---|---|
| `ssh authentication failed` | 公钥不被服务端接受 | 确认 `identity_file` 正确、权限 0600、对应公钥在服务端 `authorized_keys`；看 `hint` 字段 |
| `identity_file ... encrypted with a passphrase` | 私钥带口令 | `ssh-keygen -p -f <key>` 去掉口令，或换无口令专用密钥（不支持 agent） |
| `no identity_file configured and no default private key found` | 没有可用私钥 | 配置 `identity_file`，或把密钥放到 `~/.ssh/id_ed25519` 等默认位置 |
| `host key verification failed: host ... is not present in ...` | 主机未录入 `known_hosts` | 执行日志里给出的 `ssh-keyscan -p <port> <host> >> <file>` |
| `host key verification failed: the host key for ... does not match` | 服务端密钥变了或遭遇中间人 | 从可信渠道核对服务端指纹，确认后再更新 `known_hosts` |
| `local bind failed` | 端口被别人占用 / 权限不足 | 释放端口或改 `local_bind`；<1024 端口需 root 或 `CAP_NET_BIND_SERVICE` |
| `cannot open forwarded channel` | 远端目标在 SSH 服务器侧不可达，或通道被服务端拒绝 | 检查 `remote_target` 是否可达；只影响该连接，监听与其他隧道不受影响 |
| `identity_file ...: open ...: no such file or directory` | 私钥路径不存在 | 修正 `identity_file` 或放置密钥；该隧道按退避重试，其他隧道不受影响 |
| `private key is readable by group or others` | 私钥权限过宽 | `chmod 600 <key>`；每个隧道启动时告警一次 |
| `no known_hosts file found` / `cannot load known_hosts file(s)` | 没有可用的 known_hosts，或文件不可读/格式非法 | 用 `ssh-keyscan` 写入主机密钥，或修正 `known_hosts_file`；看 `hint` 字段 |
| `accept failed` | 本地监听异常（通常是资源耗尽） | 查看 `err` 并排查系统资源；监听会继续重试 |
| `ssh connection failed` + `connection refused` | 对端没监听该端口 / 防火墙拒绝 | 检查 `ssh_port` 与服务端 sshd、网络策略 |
| `no such host` | `ssh_host` 无法解析 | 检查 DNS（`ssh_host` 是主机名时） |
| `keepalive probe failed` 后 `keepalive failed, dropping the SSH connection` | 链路黑洞（TCP 未断但无数据） | 检查网络质量；可缩短 `server_alive_interval` 更快发现 |
| `connection attempt ended` | 每次连接结束都会记，属正常重连时间线 | 结合前后行看断连原因 |
| `shutdown timed out` | 10 秒内仍有转发连接没退出 | 检查是否有异常连接；进程仍会退出 |

## systemd 部署

`deploy/tunnelctl.service` 已包含开机自启与故障拉起所需的 `After=network-online.target`、`Wants=network-online.target`、`Restart=always`、`RestartSec=5`、`WantedBy=multi-user.target`，并额外设置 `KillSignal=SIGTERM` 与 `TimeoutStopSec=15`。

```bash
sudo install -Dm0644 deploy/tunnelctl.service /etc/systemd/system/tunnelctl.service
sudo systemctl daemon-reload
sudo systemctl enable --now tunnelctl     # 开机自启 + 立即启动
sudo systemctl status tunnelctl
sudo journalctl -u tunnelctl -f
sudo systemctl stop tunnelctl             # 端口立即释放
sudo systemctl restart tunnelctl          # 改完配置后生效（本期不支持热重载）
```

注意事项：

- unit 默认以 `User=tunnel` 运行，按实际用户修改；该用户只需能读配置、私钥与 `known_hosts`。
- `ProtectSystem=strict` 已让整个文件系统只读，`ProtectHome=read-only` 仍允许读取家目录；把配置/私钥放到其他路径时通常**不需要**调整这两项，只有确实需要写某个目录时才加 `ReadWritePaths=`。
- `Restart=always` 负责进程级异常退出；`RestartPreventExitStatus=1` 让配置错误/启动失败（退出码 1）不会每 5 秒无限重启；`systemctl stop` 是显式停止，systemd 不会再拉起。
- 需要监听 <1024 端口时，取消 unit 里 `AmbientCapabilities=CAP_NET_BIND_SERVICE` 与 `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` 两行注释即可，不必关闭其他加固项。

## 从“多条隧道多个 unit”迁移

1. 安装 `tunnelctl` 二进制与 unit（见上）。
2. 逐个对照旧 unit 的 `ssh -N -T -L ...` 命令行，填入配置：

   | 旧命令 | 新配置 |
   |---|---|
   | `-L 127.0.0.1:13306:10.20.5.12:3306` | `local_bind: 127.0.0.1:13306` + `remote_target: 10.20.5.12:3306` |
   | `dba@10.20.30.40` | `ssh_host: dba@10.20.30.40` |
   | `-p 2222` | `ssh_port: 2222` |
   | `-i /path/id_ed25519` | `identity_file: /path/id_ed25519` |
   | `-o ServerAliveInterval=30` | `server_alive_interval: 30` |
   | `-o ServerAliveCountMax=3` | `server_alive_count_max: 3` |
   | `-o StrictHostKeyChecking=no` | `strict_host_key_checking: false`（不建议，会打 WARN） |
   | `-o UserKnownHostsFile=/path/known_hosts` | `known_hosts_file: /path/known_hosts` |
   | systemd `RestartSec=5` | `restart_sec: 5` + unit 的 `RestartSec=5` |
   | `-o UserKnownHostsFile=/path/kh` | `known_hosts_file: /path/kh` |

3. `sudo -u tunnel tunnelctl -config /etc/tunnelctl/config.yaml -validate`，修到无错误。
4. 先停掉旧 unit（`sudo systemctl disable --now tunnel-a.service ...`），避免同端口冲突，再 `systemctl enable --now tunnelctl`。
5. 逐条访问各 `local_bind` 验证连通性，并在 `journalctl -u tunnelctl` 中确认每条隧道出现 `local listener bound` 与 `ssh connected`。
6. 删除旧 unit 文件并 `sudo systemctl daemon-reload`。

## 安全

- 私钥内容永不写入日志；日志只出现路径与错误原因。
- 私钥应为 0600；group/other 可读时启动会打 WARN（Windows 上跳过该检查）。
- 默认不跳过主机密钥校验；关闭时会明确告警。
- 配置中没有密码类字段；本工具也不支持密码认证，避免把凭据放进配置文件。
- 建议用专用低权限用户运行；unit 已给出 `NoNewPrivileges`、`ProtectSystem=strict` 等加固项。
- 只读 `known_hosts` 且不自动写入，避免静默信任被替换的主机。

## 开发与测试

```bash
make test     # go test ./...
make vet      # go vet ./...
make fmt      # gofmt -l -w .
make linux    # Linux amd64 + arm64 静态二进制
```

代码注释与文档统一使用中文；标识符、日志字段与日志/错误文本保持英文，便于检索与沿用 Go 生态惯例。

测试分三层：

1. `internal/config`：默认值、字段路径错误、类型/语法错误行号、重复项（含通配/等价 IPv6 语义重复）、`host:port` 与 `~user` 拒绝、尾随空文档、非整数数值、路径解析、告警。
2. `internal/sshx`：`connect_timeout` 是 dial+握手的总预算、握手可被 ctx 取消、主机密钥错误分类与错误链、known_hosts 缺失/语法错误的提示路径与归类、SSH 版本串。
3. `internal/tunnel`（单元）：退避序列、上限、抖动、复位。
4. `internal/tunnel`（端到端）：`internal/testssh` 启动一个真实 SSH 服务器（ed25519 主机密钥、公钥认证、`direct-tcpip` 转发、保活应答、可挂起通道请求），验证：
   - 真实流量经 `local_bind` 到达 `remote_target`；
   - 3 条隧道同时运行，断开 SSH 连接后各自重新握手并恢复；
   - 端口被占用时该隧道持续重试、其他隧道正常，端口释放后自动恢复；
   - 认证失败、主机密钥未知/不匹配都只影响对应隧道；
   - 链路黑洞（TCP 未断但无数据流动）由保活发现并重连；
   - SSH 断开期间端口仍被占用（新连接被接受后立即关闭，不会被别的进程抢走）；
   - 服务端挂起通道请求时，本地连接在 `connect_timeout` 后被关闭；
   - 优雅停机释放全部监听端口，且不会被空闲转发连接阻塞；
   - 日志中包含隧道名与重连时间线。
5. `cmd/tunnelctl`：`-version`、`-validate` 成功/失败、退出码、用法错误。

注意：测试环境（本机 Windows）没有 Linux/systemd，`systemctl` 相关行为（信号转 `SIGTERM`、`systemd` 拉起、`journalctl`）需要在目标 Linux 主机上做最终验收；停机逻辑本身已用 context 取消路径覆盖（等价于信号触发后关闭监听与连接）。本机也没有 C 工具链，因此 `go test -race` 未执行，建议在 Linux CI 上补跑一次。

## 验收对照

| 验收项 | 实现 / 验证方式 |
|---|---|
| 1. 访问 `local_bind` 经隧道到达 `remote_target` | 端到端测试用真实 SSH 服务器验证；`config.example.yaml` 可用 `-validate` 自检 |
| 2. 3 条以上隧道，中断一条自动恢复且其余不受影响 | `TestMultipleTunnelsAreIndependent`（3 条隧道，断开后全部自动恢复）；`TestPortConflictIsIsolatedAndRecovers`（单条失败不影响其他） |
| 3. 缺必填/端口非法时非 0 退出并含字段名；`-validate` 同样报错且不建连 | 配置单元测试 + `cmd/tunnelctl` 退出码测试；`-validate` 不 bind、不拨号 |
| 4. `local_bind` 被占用时记录错误并持续重试，其他隧道正常 | `TestPortConflictIsIsolatedAndRecovers`：占用端口 → 日志 `local bind failed` → 释放端口后自动恢复 |
| 5. `systemctl stop` 后在超时内退出且端口释放 | `TestShutdownReleasesListeners`（关闭监听、释放端口、不因空闲连接阻塞）；systemd 时序需目标机确认 |
| 6. `journalctl` 中每条日志带隧道名，可还原时间线 | 所有隧道级日志带 `tunnel=<name>`；`connecting` / `ssh connected` / `connection attempt ended` / `reconnect scheduled` 构成完整时间线 |
| 7. 删除旧 tunnel unit 后仅保留本工具一个 unit | 迁移章节 + 示例 unit；功能等价性由端到端转发测试覆盖 |

## 已知限制

- 只支持本地转发（`-L`），不支持远程转发（`-R`）与动态转发/SOCKS（`-D`）。
- 不支持 `SIGHUP`/IPC 热重载，增删隧道需 `systemctl restart`。
- 不读取 `~/.ssh/config`：Host 别名、`ProxyJump`、`ProxyCommand`、`Match` 都不生效；跨多跳请在 `ssh_host` 指向可直达的主机，或等后续版本支持 `proxy_jump`。
- 认证仅公钥（无口令私钥）：不支持 ssh-agent、密码、键盘交互、FIDO/U2F 安全密钥。
- 未提供隧道级健康检查接口，可观测性依赖日志。
- 主机密钥校验只读，不自动写入 `known_hosts`。
