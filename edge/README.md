# kwikr-edge

`kwikr-edge` 是一个**零第三方依赖的单文件 Go 边缘节点**（`v1.1.0`），专为 OpenWrt 路由器（如 GL-MT5000 / `arm64`）、NAS 或轻量 Linux 主机设计，完整实现 Kwikr `KTP/1`（App `v1.0.0`）信令中继与端到端加密虚拟节点。

A zero-dependency single-binary Go daemon (`v1.1.0`) implementing the Kwikr `KTP/1` (App `v1.0.0`) signaling relay, hardened gateway, and an always-on headless E2EE peer for OpenWrt routers, NAS boxes, and lightweight Linux hosts.

## 功能特性 / Features

- **KTP/1 信令与高速二进制中继 (`/ws`)** — 兼容 `kwikr.pages.dev` 与本地静态托管，支持 `0x12` 信封转发、`deviceId` 顶号去重、心跳清理，以及局域网 / Tailscale / IPv6 统一分组（规避透明代理 / Fake-IP 房间分裂）。
- **24×7 常驻虚拟节点（Headless E2EE Peer）** — 使用 Go 标准库实现 ECDH P-256 + HKDF-SHA-256 + AES-256-GCM（28 字节帧头 AAD + 确定性计数器 Nonce）与 4 位 SAS 校验码：
  - **永久在线共享盘（LAN Drive）**：支持目录浏览、流式下载（支持 `resumeFrom` 断点续传与 0 字节文件）、受控新建目录与上传写入、路径穿越与符号链接越权防护。
  - **远程投递收件箱（Drop-to-Home Inbox）**：随时接收文件落盘（流式写临时文件 + SHA-256 校验后原子重命名，低内存占用）与纯文本笔记。
  - **加密命令**：发送 `/status` 查看节点状态，`/wol <name|mac>` 唤醒局域网主机。
- **安全加固网关**：
  - `/tcp?host=<h>&port=<p>` — WebSocket ↔ TCP 桥接（供 WebSSH / VNC 使用），支持 `authToken` 鉴权、目标 CIDR 白名单与防 DNS 重绑定。
  - `/api/proxy?url=<encoded>` — CORS 代理（供 WebDAV / S3 使用），禁止重定向与回环 / 云元数据 SSRF。
  - `/api/wol` — 受鉴权保护的 Wake-on-LAN HTTP 接口（`GET` 列出主机名，`POST` 发送魔术包）。
  - `/api/health` — 健康检查与能力声明（`edge: true`、`capabilities.{grants,funnel,ssh,turn}`）。
  - `/api/grants` — 脱敏查询分域/可过期访问令牌元数据（绝不回传 `secret`）。
  - `/ktp-funnel/<name>/...` — 受 `funnel` scope 鉴权保护的本地 HTTP/WS 反向代理（剥离前缀与鉴权头）。
  - `/ktp-ssh` — 受 `ssh` scope 鉴权保护的命名目标 E2EE SSH/TCP 隧道（支持 `dir-v1` 双向独立密钥与 grant salt 绑定）。
- **选配内置纯 Go STUN/TURN UDP 服务器（RFC 5389 / RFC 5766）**：
  - 默认关闭（`"turn.enabled": false`），开启后所有 WebRTC 音视频 / DataChannel UDP 流量均可走家宽公网中继穿透。
  - 支持静态长期凭据（`username` + `password`）或 TURN REST 临时 HMAC-SHA1 凭据（`sharedSecret`）。
  - 支持 `publicHost` DDNS 域名每 60 秒自动刷新公网 IP；内置 SSRF 防护（默认禁止转发至回环、链路本地、云元数据及内网 RFC1918 / CGNAT 地址）。

## 快速本地运行 / Quick Start

```bash
cd edge
go run . -listen 127.0.0.1:8787 -public ../public -drive /tmp/kwikr-drive -name "Local Edge"
```

### 常用 CLI 参数 / Flags

| 参数 | 说明 |
| :--- | :--- |
| `-config` | JSON 配置文件路径 |
| `-listen` | 监听地址（默认 `:8787`） |
| `-public` | Kwikr 前端静态资源目录（默认 `../public`） |
| `-drive` | 永久共享盘目录 |
| `-inbox` | 收件箱目录（默认 `<drive>/Inbox`） |
| `-space` | 额外加入的 Personal Space 代码（逗号分隔） |
| `-name` | 虚拟节点显示名称（默认 `Kwikr Edge`） |
| `-token` | 保护 `/tcp`、`/api/proxy`、`/api/wol` 的访问令牌 |
| `-readonly` | 以只读模式挂载共享盘 |
| `-turn` | 启用内置纯 Go STUN/TURN UDP 服务器 |
| `-turn-listen` | TURN UDP 监听地址（默认 `:3478`） |
| `-turn-public-ip` | 显式指定 TURN `XOR-RELAYED-ADDRESS` 公网 IP |
| `-turn-user` | TURN 静态用户名 |
| `-turn-pass` | TURN 静态密码 |
| `-version` | 输出版本信息 |

## 启用内置 STUN/TURN（UDP 走家宽公网）

在 `config.json` 中启用 `turn` 配置项（务必使用强密码或 `sharedSecret`），并在路由器防火墙放行以下 UDP 端口：

- **`3478/udp`**：STUN / TURN 控制与 ChannelData 端口
- **`50000-50100/udp`**：TURN UDP 中继端口池（可在 `relayMinPort` / `relayMaxPort` 调整）

如果是动态公网 IPv4，留空 `publicIp` 并填写你的 DDNS 域名到 `publicHost` 即可自动刷新。然后在 Kwikr 设置 →「自定义 TURN 服务器」填入：

- URL：`turn:<你的域名或公网IP>:3478`
- Username / Credential：与 `config.json` 一致

## 测试 / Verification

```bash
cd edge
go test -v -race ./...
node ./test_js_interop.mjs
```

## 交叉编译与 OpenWrt 部署 / Cross-Compile & OpenWrt

```bash
bash edge/deploy/build.sh
# 产物：
#   edge/dist/kwikr-edge-linux-amd64
#   edge/dist/kwikr-edge-linux-arm64
```

部署到 OpenWrt（以 GL-MT5000 为例）：

1. 复制 `kwikr-edge-linux-arm64` → `/usr/bin/kwikr-edge`（`chmod +x`）。
2. 复制 `deploy/config.example.json` → `/etc/kwikr-edge/config.json`，务必修改 `authToken` 与 `wolHosts`。
3. 复制 `public/` 静态资源 → `/www/kwikr`。
4. 复制 `deploy/kwikr-edge.init` → `/etc/init.d/kwikr-edge`，执行：
   ```sh
   chmod +x /etc/init.d/kwikr-edge
   /etc/init.d/kwikr-edge enable
   /etc/init.d/kwikr-edge start
   ```
5. 参考 `deploy/nginx-kwikr-edge.conf` 将 TLS 反代指向 `http://127.0.0.1:8787`。

## License

SPDX-License-Identifier: GPL-3.0-or-later
