# FerroOS 4.0 内置硬件加速 IPsec（BTTL SEC）分流网关使用指南

> **开箱即用范围**：自 `FerroOS v4.0.1` 起（当前最新 `v4.0.9`），**`G100S/P-17N3 512M`、`G100P-17N3 256M`、`G100P-17N6 512M` 三款官方固件已全部内置** `ferro-ipsec-gw`、`strongSwan 6.0.7`、`xfrm` 及全套 `kmod-ipsec*` / `kmod-nft-xfrm` 模块。
> **默认状态与隐私声明**：出厂默认**关闭不常驻（占 `0 MB` 内存）**，固件内**不含任何服务器地址、账号或密钥**；只需在网页后台填入你自己的 VPS 节点信息即可一键开启硬件加解密分流，保留配置 OTA 升级自动保留 `/etc/ipsec-gw/` 与 `/etc/swanctl/`。

本文涵盖：方案对比与硬件边界、**VPS 服务端部署**、**FerroOS 4.0 网页端 3 分钟配置教程**、实测性能数据与实战避坑记录。

> **适用前提**：你拥有一台**自建且具备 `root` 权限**的双栈 VPS（安装 `strongSwan` 并放行 `UDP 500/4500` 或 `ESP`）。普通第三方机场订阅无法直接使用本方案。

---

## 1. 为什么做这个方案？（与 `mihomo` / 旁路由对比）

在 **双核 Cortex-A53 @ 1.20 GHz（无 ARMv8 `aes`/`pmull` 指令扩展）** 的 ZX279133 上，对比三种常见路径：

| 方案 | 代理加密执行位置 | 转发/路由执行位置 | 国内直连 | 优点 | 局限 |
|---|---|---|---|---|---|
| **`mihomo` / `Nikki`（TUN + Fake-IP）** | 用户态 CPU（Go `crypto/tls`） | 有线走 `kmod-npu-tun` 直注；无线走内核软路径 | 走 `zfp-woe-mtk` + `fnoffload` NPU 卸载 | 抗封锁强（VLESS/Reality/Hysteria2），支持普通订阅 | 无 AES-CE 时 `AES-GCM` 较吃 CPU（建议 `ChaCha20-Poly1305`）；常驻内存 ~48–67 MB |
| **本方案：内置内核 IPsec ESP（`xfrm0` + BTTL SEC）** | **BTTL SEC 硬件引擎**（`rfc4106(gcm(aes))`） | **CPU**（内核路由/策略/XFRM；`ethtool -k pon` 显示 `esp-hw-offload: off [fixed]`） | 走 `zfp-woe-mtk` + `fnoffload` NPU 卸载 | **三板固件全内置、网页一键开关**；加解密零用户态拷贝、**0 软件回退**；`v4.0.2+` 精简域名模式 `dnsmasq` 仅 **`2.7 MiB`**、`charon` 仅 **`3.0 MiB`**；原生单隧道承载 IPv4 + IPv6 | 需自建 VPS；**IPsec / UDP 4500 特征明显，在跨境公网长时间高并发大流量下易被运营商/防火墙限速或入向阻断** |
| **旁路由（N100 / R5S 等）** | 旁路由 CPU（带 AES-NI/CE） | 旁路由 | G100 专心做 NPU + Wi-Fi 7 | 轻松跑满 500M–2.5G 且协议不受限 | 需额外硬件 |

### 诚实的硬件边界
1. **NPU 不能硬解 VLESS / Reality / Trojan / Hysteria2**：PPU 微码与 BTTL SEC 硬件只支持 L2/L3/L4 转发、NAT、PPPoE、IPsec ESP（`AES-GCM` / `AES-CBC+HMAC`）及基础对称算法。
2. **IPsec 是“SEC 硬件算加解密，路由转发仍在 CPU”**：驱动未注册 `NETIF_F_HW_ESP`，但加解密本身由 BTTL SEC 硬件完成（`/proc/crypto` 优先级 `400`，高于软件 `250`，`Fallbacks = 0`），且支持 `esp_rss` 与 `esp_ipv6`。
3. **CPU NEON `ChaCha20` 并不慢**：在 G100S 上 `openssl speed -seconds 1 -bytes 16384`（`OPENSSL_armcap=0x1`）实测 `ChaCha20-Poly1305` 单核 `193.4 MB/s` / 双核 `382.1 MB/s`；若继续用 `mihomo`，优先选 `ChaCha20-Poly1305` 可大幅降低 CPU 占用。

---

## 2. 架构与分流机制（`xfrm0` + `nftables` + `dnsmasq`）

```text
LAN (IPv4/IPv6, Wi-Fi 7 / 有线)
  ├─ TCP/UDP 853 (DoT) ──► reject（强制回落路由器 :53，防 DNS 泄露）
  ├─ UDP/TCP 53        ──► dnsmasq-full (dns_redirect=1, cachesize=2000)
  │                         ├─ 精简高频国内/CDN 域名（965 条，~29 KB，仅占 ~2.7 MiB 内存）──► 223.5.5.5
  │                         └─ 国外 / AI 域名（00-ai-overseas.conf 置顶）──► 1.1.1.1 / 8.8.8.8 / 2606:4700:4700::1111（走 xfrm0 隧道，零污染）
  ├─ 保留段 / 大陆 IP (@china_ip, @china_ip6) ──► main 表 ──► pppoe-wan（NPU 硬件卸载直连）
  └─ 其余海外 IP (IPv4 + IPv6) ──► nft mark 0x42 ──► table 42 ──► xfrm0 (if_id 42, MTU 1360, MSS 1260, MASQUERADE)
                                                                      │
                                                    BTTL SEC rfc4106(gcm(aes)) 硬件加解密
                                                                      ▼
                                                     VPS xfrm0 (NAT44 + NAT66, eth0 出网)
```

### 关键设计说明
- **精简国内域名模式（`dns_mode='compact'`，默认）**：`v4.0.2+` 默认使用精选 965 条高频国内根域/CDN（+ `.cn` 通配）配合完整大陆 `geoip_cn.nft` / `geoip6_cn.nft` 兜底，将 `dnsmasq` 内存从 `28.6 MiB` 压至 **`2.7 MiB`**，同时不影响国内直连与海外 AI/流媒体分流。
- **双层 NAT（NAT44 + NAT66）**：路由器在 `oifname "xfrm0"` 上做 `masquerade`（统一成 `10.250.0.2` / `fd25::2`），VPS 只需对固定 `/30` 与 `/126` 做 `MASQUERADE`，无需感知家宽动态 IPv4 或动态 IPv6 前缀。
- **自动注入 `fw4` IPv6 豁免规则**：内置 `fw-hook.sh` 在每次 `fw4` 重载后自动将 `xfrm0` 的 `established,related` 豁免规则插入 `flow add @ft` 之前，避免 LAN 侧 IPv6 TCP 经 `xfrm0` NAT66 卡死在 TLS 握手，同时保持国内直连流量走 NPU 硬件卸载。

---

## 3. 快速上手：两步完成部署（VPS + FerroOS 网页后台）

### 第一步：VPS 服务端配置（Debian / Ubuntu，使用占位符）

1. **安装依赖**：
   ```bash
   apt update && apt install -y strongswan-swanctl charon-systemd libstrongswan-extra-plugins iproute2 iptables-persistent
   ```
2. **开启双栈转发**（`/etc/sysctl.d/99-ipsec-xfrm.conf`）：
   ```ini
   net.ipv4.ip_forward = 1
   net.ipv6.conf.all.forwarding = 1
   ```
   执行 `sysctl --system` 生效。
3. **创建 `xfrm0` 接口**（建议写入 systemd service 或 `/etc/network/interfaces` 开机持久化）：
   ```bash
   ip link add xfrm0 type xfrm dev eth0 if_id 42
   ip link set xfrm0 mtu 1360 up
   ip addr add 10.250.0.1/30 dev xfrm0
   ip -6 addr add fd25::1/126 dev xfrm0
   ```
   *(若网卡名不是 `eth0`，请替换为实际公网网卡名。)*
4. **禁止 strongSwan 写入路由表**（`/etc/strongswan.d/charon-no-routes.conf`）：
   ```text
   charon {
       install_routes = no
   }
   ```
5. **生成 32 字节强 PSK**（`openssl rand -base64 32`），写入 `/etc/swanctl/conf.d/router.conf`（`chmod 600`）：
   ```text
   connections {
       router {
           version = 2
           encap = yes
           dpd_delay = 30s
           rekey_time = 0s
           proposals = aes128gcm16-prfsha256-x25519,aes128-sha256-modp2048
           local { auth = psk; id = vps-ipsec }
           remote { auth = psk; id = router-ipsec }
           children {
               xfrm0 {
                   local_ts = 0.0.0.0/0, ::/0
                   remote_ts = 0.0.0.0/0, ::/0
                   esp_proposals = aes128gcm16,aes128-sha256
                   if_id_in = 42
                   if_id_out = 42
                   start_action = none
                   dpd_action = clear
                   rekey_time = 3600s
               }
           }
       }
   }
   secrets {
       ike-router {
           id-1 = vps-ipsec
           id-2 = router-ipsec
           secret = "<REPLACE_WITH_STRONG_PSK>"
       }
   }
   ```
   重启并加载配置：`systemctl enable --now strongswan-starter 2>/dev/null || systemctl enable --now strongswan; swanctl --load-all`。
6. **放行防火墙与 NAT（主机防火墙 + 云厂商控制台外层安全组两处均须放行！）**：
   - **入站放行**：`UDP 500`、`UDP 4500`、`ESP (proto 50)`、`INPUT -i xfrm0`（IPv4 & IPv6，放在默认 `DROP` 之前）；
   - **转发与 NAT**（将 `eth0` 换为实际出口网卡）：
     ```bash
     iptables  -A FORWARD -i xfrm0 -o eth0 -j ACCEPT
     iptables  -A FORWARD -i eth0 -o xfrm0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
     iptables  -t nat -A POSTROUTING -s 10.250.0.0/30 -o eth0 -j MASQUERADE
     iptables  -t mangle -A FORWARD -o xfrm0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1300
     iptables  -t mangle -A FORWARD -i xfrm0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1300

     ip6tables -A FORWARD -i xfrm0 -o eth0 -j ACCEPT
     ip6tables -A FORWARD -i eth0 -o xfrm0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
     ip6tables -t nat -A POSTROUTING -s fd25::/126 -o eth0 -j MASQUERADE
     ip6tables -t mangle -A FORWARD -o xfrm0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1300
     ip6tables -t mangle -A FORWARD -i xfrm0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1300
     ```

---

### 第二步：路由器端配置（FerroOS 4.0 网页后台一键完成，无需手改文件！）

1. 登录 FerroOS 管理页，进入左侧菜单 **「安全与 VPN → IPsec / VPN」**；
2. 找到顶部的 **「硬件加速 IPsec 分流网关」** 卡片，点击 **「节点配置」**：
   - **远端服务器 IPv4 / 域名**：填你的 VPS 公网 IPv4 或域名（CGNAT 宽带自动走 `UDP 4500` NAT-T）；
   - **远端服务器 IPv6**（选填）：若宽带支持 IPv6，强烈建议填入 VPS 的 IPv6 地址（外层走 IPv6 更稳）；
   - **本地身份 ID**：`router-ipsec`（与 VPS `remote.id` 一致）；
   - **远端身份 ID**：`vps-ipsec`（与 VPS `local.id` 一致）；
   - **认证方式**：选择 `预共享密钥 (PSK)`，填入上面生成的强 PSK（或选择 `证书 / 公钥认证`）；
   - **隧道内网 IPv4 / IPv6**：保持默认 `10.250.0.2/30` 与 `fd25::2/126` 即可；
   - 点击 **「保存」**。
3. **更新分流规则库（首次建议执行）**：
   - 在卡片中点击 **「更新规则库」**（或 SSH 执行 `ipsec-gw-update`），自动拉取最新大陆 `geoip_cn.nft`、`geoip6_cn.nft` 与精简国内域名表 `10-cn-domains.conf`；
   - 规则就绪后页面会显示 **「GeoIP & 域名规则库 3/3 就绪」**。
4. **一键开启与验证**：
   - 拨开 **「硬件加速 IPsec 分流网关」** 开关，等待 3–5 秒刷新状态：
     - 看到 **`隧道在线 · 硬解中`** 与 **`ZX279133 AES-GCM xx MB (0 回退 · 0 错)`** 即代表硬解隧道已完全跑通！
   - **平时不用如何省内存？** 直接关闭该开关（或在 **「系统设置 → 后台服务管理 → 可选插件按需开关」** 关闭 `IPsec / VPN 网关 (swanctl)`），系统会立刻断开隧道、恢复直连并停止/禁用 `charon`（释放 `~3 MiB` 内存，重启不自启）。

### 进阶 / 命令行与自定义配置说明
- **命令行快捷控制**：
  ```sh
  ipsec-gw-ctl status        # 查看隧道、xfrm0、规则与 SEC 硬解状态
  ipsec-gw-ctl enable        # 启动（等同网页开启）
  ipsec-gw-ctl disable       # 停用并禁启 swanctl，恢复纯直连（等同网页关闭）
  ipsec-gw-update            # 更新 GeoIP 与国内域名列表（默认 compact 精简模式）
  ```
- **自定义 `/etc/swanctl/conf.d/*.conf` 保护**：如果你手工精调了自定义的 `swanctl` 配置（例如 `vps.conf`），`ferro-ipsec-gw` 会自动识别并**原样保留绝不覆盖**，并在网页界面给出提示；升级固件保留配置时 `/etc/ipsec-gw/` 与 `/etc/swanctl/` 均自动保留。

---

## 4. 实测数据（脱敏）

### 4.1 硬件驱动与内存实测（FerroOS `v4.0.4`）
- `/proc/crypto` 中 `seqiv(rfc4106-gcm-aes-zx279133)` 优先级为 **`400`**（软件 `250`），内核 XFRM 自动选中硬件引擎；
- `/sys/kernel/debug/zx279133-ipsec/stats` 显示：`aes_gcm_hw: ENABLED (128/192/256-bit + rfc4106 + kTLS SG ZC)`；
- **开启分流网关后的内存占用（`v4.0.4` 实测）**：`charon` 仅 **`3.0 MiB`**，`dnsmasq`（`compact` 模式）仅 **`2.7 MiB`**，整机 `AnonPages 8.3 MiB`，512M 机型可用内存高达 **`~237 MiB`**。

### 4.2 G100S（CGNAT 家宽 ↔ 海外 VPS，IKEv2 `UDP 4500`，`AES_GCM_16-128`）
- **IPv4 外层（NAT-T `UDP 4500`，10s `iperf3`）**：
  - 单流上行（`-P 1`）：**`47.5 Mbps`**，`CPU busy = 25.1%`（受限于家宽 ~50M 上行）；
  - 硬件 SEC 统计增量：`Enqueued +144,584`、`Completed +144,584`、`Bytes +148.8 MB`、**`Errors = 0`、`Fallbacks = 0`**。
- **IPv6 外层（NAT-T `UDP 4500`）**：
  - `1300 B` 大包 `ping` 0% 丢包；双栈出口均为 VPS；国内直连走 NPU（`zfp-woe-mtk`，`esp_rss: true`，`esp_ipv6: true`，`error: 0`）。

### 4.3 同芯片对照（公网 IPv4，裸 IPv4 ESP，`AES-256-GCM`）
- 单流上行（`-P 1`）：**`114–135 Mbit/s`**，`CPU busy = 26.2%`；SEC 统计 **`Errors = 0`、`Fallbacks = 0`**。

---

## 5. 实战避坑记录（重要）

1. **云厂商外层安全组 vs 主机防火墙**：主机 `INPUT` 与 `charon` 正常时，若 VPS 抓包 `tcpdump -ni eth0 'udp port 500 or 4500'` 仍是 `0` 包，请立即检查云厂商控制台外层安全组是否放行了 `UDP 500/4500` 与 `ESP`。
2. **严禁在 VPS 添加 `0.0.0.0/0` 的裸 `dir in` `xfrm policy`**：缺少 `if_id` 会拦截全部入站明文流量（包括你自己的 SSH！）。
3. **跨境 `UDP 4500` 大流量入向阻断风险**：实测在单条 IPv4 `UDP 4500` 长时间刷满速 `iperf3` 后可能触发运营商/防火墙入向丢包，切换 **IPv6 外层 `UDP 4500`** 后恢复。建议：
   - 优先同时填写 VPS IPv6 地址，避免长时间跑满速测速；
   - 随时可在后台一键关闭（或 SSH 执行 `ipsec-gw-ctl disable`）秒切回纯直连。
4. **`fw4` `flow add @ft` 与 IPv6 NAT66**：`ferro-ipsec-gw` 已内置 `/etc/ipsec-gw/fw-hook.sh` 自动将 `xfrm0` 豁免规则插入 `fw4 forward` 的 `flow add @ft` 之前，无需再手工维护。
