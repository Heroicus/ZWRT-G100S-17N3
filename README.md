# FerroOS v4.2.2（铁核）· 中兴 G100 系列社区固件

[![Release v4.2.2](https://img.shields.io/badge/release-v4.2.2-2563eb)][release] [![OpenWrt 25.12.6](https://img.shields.io/badge/OpenWrt-25.12.6-0f766e)](https://openwrt.org/) [![0 LuCI · Pure Rust](https://img.shields.io/badge/Control%20Plane-Pure%20Rust%20%C2%B7%200%20LuCI-ea580c)][release] [![Linux 7.3.10](https://img.shields.io/badge/Linux-7.3.10-334155)][kmods] ![技术交流 QQ 群 828206147](https://img.shields.io/badge/%E6%8A%80%E6%9C%AF%E4%BA%A4%E6%B5%81%20QQ%20%E7%BE%A4-828206147-0ea5e9)

> [!IMPORTANT]
> **独立非商业声明**：FerroOS（铁核）是完全免费、开源的独立第三方社区固件项目，与中兴通讯股份有限公司（ZTE）、中兴微电子（Sanechips）及任何电信运营商均无任何隶属、授权或合作关系。本项目仅供个人学习研究与自有设备自用，**严禁任何形式的商业预刷、打包售卖、收费下载或有偿代刷**；由此引发的一切法律责任与售后风险均由行为人自行承担。

**FerroOS（铁核）** 是面向中兴 ZX279133 平台 G100 系列光猫的纯 Rust 驱动 Wi-Fi 7 & FTTR 全光路由社区固件（前身为 ZWRT G100 系列）。自 **`v4.0`** 起彻底告别 LuCI / iStoreOS / Lua，由纯 Rust 后台 **`ferro-apid`** 直接托管 Web 界面与原生硬件遥测，统一管理光纤接入、ZFP V4.0 硬件转发、Wi-Fi 7 MLO/MRU/WOE、下联 FTTR 光口、交互式 Mesh 拓扑、全局代理（硬件 IPsec / Mihomo 订阅）、爱快风格流控认证与 DDNSTO。

> **发布状态：`v4.2.2` 正式版** · OTA 稳定频道序号 `422` · 内核 **`Linux 7.3.10 r28`**（**全系三板解锁开源下联 FTTR——正式补齐 `G100P-17N6` 下行 `UX3326S` / `fttr0` / `mini-olt` 完整链路**；全面解决 Issue #36 实机复测反馈的 8 项无线与 Mesh 问题：修复主 Wi-Fi 卡片绑定停用段、消除 EasyMesh 节点瞬时顶替主路由抖动、统一 MLO/802.11r 与分频 RSSI 门限口径、修复以太网回程误标 FTTR、新增 2.4G/5G 分频 Mesh 同步与 Smart Connect、升级 `zmesh r8` 降级正常 WSC 握手日志）。
> **技术交流 QQ 群：`828206147`**（仅限固件技术探讨、使用反馈与排障交流，谢绝商业广告与预刷倒卖）。禾扬 256M（`01,25`）仍仅开放内存识别与只读备份。

**[下载 v4.2.2][release]** · **[常见问题与排障速查（提问前必看！）](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [SHA-256 校验清单][sums] · [安装与迁移指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · [OTA 清单][ota] · [v3.3.1 LuCI 传统版][v331]

---

## 新用户 & 升级必看（30 秒避坑）

1. **后台地址与默认密码（别再输 `password` 或点 `/cgi-bin/luci`！）**：
   - **Web 入口**：直接访问 **`http://<管理IP>/`**（自动跳转 `/ferro/`，旧版 `/cgi-bin/luci` 书签在 4.0 已移除，遇缓存异常请 `Ctrl+F5`）。
   - **全新刷机默认 IP**：`G100S/P-17N3 512M` 为 **`192.168.100.1`**；`G100P-17N3 256M` 与 `G100P-17N6` 为 **`192.168.1.1`**（保留配置升级沿用你原设定的 LAN IP）。
   - **默认密码**：全新刷机 / 恢复出厂后 **`root` 为空密码**，登录页留空直接登录，进后台自动弹窗设密码；保留配置升级沿用原系统 `root` 密码。
2. **4.2.x 与 3.3.1 怎么选？**
   - **`v4.2.2`（推荐主力版）**：纯 Rust 零 LuCI + **`Linux 7.3.10 r28`** + `zmesh r8` + 软件内核隧道流表卸载 + **全系三板（含 `G100P-17N6`）完整开源下联 FTTR 光口** + **交互式 Mesh 多级 SVG 拓扑与 2.4G/5G 分频同步** + **全局代理（硬件 IPsec 专线 / Mihomo 一键安装与 Clash 订阅导入）** + 全系三板 2.5G SFP / LAN1 光电复用网页切换 + 爱快风格流控/Portal/PPPoE 认证/审计 + 全中文分类软件中心与 Web 一键在线 OTA；
   - **[`v3.3.1`][v331]（LuCI / iStoreOS 传统版）**：若你强依赖 `luci-app-passwall`、`luci-app-daed` 等带 LuCI 网页界面的第三方插件，可继续使用保留在 Release 中的 `v3.3.1`（含完整 LuCI + eBPF/BTF 内核支持）。
3. **遇到登录、光口拨号（`O2/O3/EPON_WAIT_LINK`）、获取不到 IP、装插件等问题**：请先查阅 **[常见问题与排障速查手册](docs/FAQ_TROUBLESHOOTING_ZH.md)**。

---

## 选择固件

**先分 17N3 / 17N6，再用 `cat /proc/mtd` 看闪存。** 原厂看 `whole flash`：`20000000` 为 512M，`10000000` 为 256M；已迁移看 `ubi`：`1d000000` 选 512M，`0d500000` 选 256M。原厂双系统、有 `rescue` 分区或布局不符的设备不要直接升级。

**256M 还要核对闪存型号**：Winbond W25N02GV（`ef,aa,22`）继续使用下表流程。禾扬 HYF2GQ4UTACAE（`01,25,01,25`）仅限[只读备份和临时内存启动](docs/G100P_256M_PORT_ZH.md)，请勿写入过渡包、启动环境或正式固件。

### 适用机型与布局

| 版本 | 适用机型与布局 | 同布局升级 | 首次迁移 |
| --- | --- | --- | --- |
| **G100S/P-17N3 512M 版本**<br>`zte,g100s-17n3` | G100S-17N3 及 512M 版 G100P-17N3<br>464M 可用单区 · compat 2.0 · 默认 IP `192.168.100.1` | [G100SP-17N3-512M-sysupgrade.bin][n3-512-bin] | [RAM 过渡包][n3-512-ram] · [指南](docs/INSTALL_GUIDE_ZH.md) |
| **G100S/P-17N3 256M 版本**<br>`zte,g100p-17n3-256m` | 256M 闪存版 G100P-17N3<br>213M 可用单区 · compat 1.0 · 默认 IP `192.168.1.1` | [G100SP-17N3-256M-sysupgrade.bin][n3-256-bin] | [RAM 过渡包][n3-256-ram] · [指南](docs/G100P_256M_PORT_ZH.md) |
| **G100S/P-17N6 512M 版本**<br>`zte,g100p-17n6` | G100P-17N6，`vid=11`，512M 闪存 / 464M 可用单区，compat 2.0，默认 IP `192.168.1.1`。GN28L96 支持 `xgpon` / `xgspon` / `10gepon_sym`。 | [G100SP-17N6-512M-sysupgrade.bin][n6-bin] | [RAM 过渡包][n6-ram] · [指南](docs/INSTALL_GUIDE_ZH.md#n6-transit) |

### 刷机与硬件红线

- **17N6 与 17N3 即使闪存容量相同也绝对不能互刷**；
- **过渡包 `*-transit.itb` 仅用于启动内存系统，严禁上传到日常网页升级页面**，日常升级请用同板型 `*-sysupgrade.bin` 或直接在线 OTA；
- 同一 ZX279133 主控不代表分区、网口和光模块相同，切勿将上表固件刷入其他型号光猫；
- 本固件专注于光路由 / Wi-Fi 7 / 硬件转发与下联光口，**不支持也不计划适配模拟电话口（FXS / VoIP / RJ11）**。

---

## v4.x 系列更新日志

### v4.2.2（当前最新 · `seq=422`）
- **正式解锁 `G100P-17N6` 下联 FTTR 全链路（全系三板支持，默认关光）**：
  - 核对原厂 `G100P-17N6` 备份驱动与 `parameter tags` 5744B `bob_ux3326s.bin`（CRC32 一致）并经 N6 实机 `GPIO6` + `I2C-1 @0x60` 探针确认后，移除 `zx279133-zte-g100p-17n6.dts` 的 `G100_NO_FTTR` 宏及 `zte-npu-ctl` / `zwrt-olt` / `zte-miniolt` / `zwrt-txcfg` / `zte-fttrd` 6 处静态拦截，全系统一按运行态 DTB `zte,companion-fttr` 门控；FTTR 页面在不支持机型上亦保留只读 OLT 诊断摘要。
- **全面修复 Issue #36 无线、MLO 与 Mesh 实机问题（`zmesh r8` + `ferro-apid` + `ferro-web`）**：
  - **主 Wi-Fi 卡片绑定修复**：`radios.js` 严格按活动广播（`!disabled && ap_enabled`，优先 `zmesh_ap_radio*`）选择 2.4G/5G 主网络，隐藏停用 `default_radio*` 占位项并禁止误删活动主网络；
  - **消除 Mesh 外部节点瞬时顶替 `[主路由]` 抖动**：修复 `proto_easymesh.c` 双角色 `SupportedService` TLV 误判、`zmeshd_main.c` 远端节点角色覆写、`zmesh.rs` 原子分区计数与 `mesh.js` 本机 `al_mac` 主控校验；
  - **MLO / `802.11r` 与分频 RSSI 口径统一**：`wifi7/engine.rs` 与 `setup_wizard.rs` 先判多热点结构冲突再判 11r，`roaming` 读取同步核对活动 AP 段，关闭 11r 时全量清理含 `zmesh_*` 在内的全部 AP 段并立即刷新 MLO 缓存；Mesh 与漫游页统一使用分频门限（默认 `-72/-78 dBm`）；
  - **Mesh 2.4G/5G 分频同步 & 误标修正**：前端接入 `Smart Connect`、`ssid_5g`、`encryption_5g`、`passphrase_5g`（留空保密）、`fttr_auto_enroll`、`fttr_cascade`，修复 `sync-local-wifi.uc` 漏读 `passphrase_5g`，修正 `bhOf()` 以太网节点被误标为 `FTTR 光纤`；
  - **日志降噪**：`zmeshd` 正常 WSC M1/M2 握手日志由 `daemon.err` 降级为 `daemon.info`。

### v4.2.1（`seq=421`）
- **内核升级 `Linux 7.3.10 r28` + 上游 `fxfall/ZWRT` 关键修复全量同步**：
  - 同步上游 `Linux 7.3.8 → 7.3.10` 与配套签名的 `kmods/v4.2.1/`（272 个正式签名 APK 包）；
  - 合入 `firewall4 r4`（`007-fw4-tunnel-netdevs-as-flowtable-members`）与 `zx279133` 内核隧道流表软件卸载补丁（支持 `xfrm0`/WireGuard 隧道流表加速并严格排除 `/dev/net/tun`）；
  - 升级 **`zmesh r1 → r7`** 与 **`zmesh-agent r1 → r4`**：修复 `zmeshd` 收到 `TOPO_QUERY` 触发 `SIGTRAP` 崩溃（#407）、修复 QWRT `ifname` 回退（#391）、分频 5G WSC/TPDS 同步防密码泄露（#386）、支持 `SIGHUP` 热重载不掉线、FTTR 从路由纳管加固与 11k/11v/11r `auto` 漫游控制。
- **随上游主干正式恢复完整开源下联 FTTR 支持**：上游 `fxfall/ZWRT` 主干已公开合入 G100S/G100P-17N3 的 `UX3326S` 下联 BOSA 与 `zte-fttrd` 支持；`v4.2.1` 重新合回单轨开源发布，开箱保留下联 `fttr0` / `mini-olt` / `zte-fttrd` / `zwrt-olt`（含 Issue #33 全线速修复与运行时本机 `parameter tags` 标定读取，零闭源 FTTR 二进制）。
- **交互式 Mesh 多级 SVG 拓扑画布**：重构「无线与组网 → Mesh 组网」，还原类似 v3.3.0 的多级树状可视化拓扑（主路由 → 按有线/光纤/无线回程分色的贝塞尔连线与速率/信号胶囊 → 子路由节点 → 右侧挂载终端列表、频段/RSSI 标注与「前 5 台折叠/展开」），支持「拓扑图 / 节点列表」一键切换。
- **「全局代理（梯子）」场景重构 + Mihomo 一键安装 & Clash 订阅导入**：顶部采用清晰二选一场景切换（**自建 VPS 专线 · 硬件加速 IPsec** vs **机场订阅代理 · Mihomo / Sing-box / Xray**），使用硬件 IPsec 时自动收起未安装内核卡片避免困惑；新增 **Mihomo 一键安装**（ELF64 验签）与 **Clash/YAML 订阅一键拉取、SSRF/凭据脱敏防护与即时热加载**。

### v4.2.0（`seq=420`）
- **9 域控制面体验重构 + 爱快 / iStoreOS 核心特性融合**：合并重复设置项（含 Wi-Fi 7 MLO 开启时单入口防冲突设置、自动信道优选无死信修复），新增多线负载/行为管控/门户认证/PPPoE 认证/审计日志等爱快风格核心能力与持久化保留（`/etc/ferro` 写入升级白名单）。

### v4.0.9（`seq=409`）
- **全系三板（含 `G100P/S-17N6`）补齐 2.5G SFP / LAN1 光电复用口网页控制与重启持久化**：
  - **解锁 `G100P-17N6` / `G100S-17N6` SFP Combo 支持**：[zx279133-zte-g100p-17n6.dts](target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100p-17n6.dts) 恢复继承 `sfp-mux` 属性，同时升级 `zx279201` 驱动按实时 `/chosen/bootargs` `VID` 精准区分 4 款机身（`vid=14` G100S-17N3 与 `vid=13` G100S-17N6 走 `P1_2` + 拉低 `P1_1` `SERDES_EN`；`vid=10` G100P-17N3 与 `vid=11` G100P-17N6 走 `P1_1`），开机默认保持 `eth` 零 I2C 写入、绝不触碰 Wi-Fi 电源轨（Port 0 `0x02`）；
  - **新增网页端一键切换 + 开机自动恢复**：首页「交互式物理端口面板」的 `SFP` / `LAN1` 详情弹窗与 **「宽带与光口 → 接口总览」** 顶部均新增 **「2.5G SFP / LAN1 光电复用口」** 模式切换器（支持 `eth` / `auto` / `sfp` / `hsgmii` / `2500x_an` / `sfp1g` / `1000x_an` / `sgmii1g` / `sgmii1g_an` / `usxgmii`），写入 UCI `network.globals.sfp_combo` 并在开机时由 `ferro-apid` 服务自动恢复。
- **内核 ABI 零变动**：沿用 `Linux 7.3.8 r27`，配套发布 `kmods/v4.0.9`（272 个已签名 APK 包）。

### v4.0.8（`seq=408`）
- **固件体积深度瘦身（约 41 MB → ~29 MB）+ 保留页面按需一键下载**：
  - 将大体积可选插件 **`prplMesh`**（`prplmesh` + `prplmesh-helper` + `libstdcpp6`）、**`DDNSTO`**（`ddnsto`）与 **`Btrfs`**（`kmod-fs-btrfs` + `btrfs-progs`）从默认 ROM 移至官方签名软件源 `kmods/v4.0.8`（及 OpenWrt 25.12.6 `base` 源），**完整保留原管理页面**，并在「无线与组网 → Mesh 组网」、「安全与 VPN → DDNSTO 远程控制」、「内网服务 → 磁盘与共享」顶部提供 **「一键下载并安装」** 按钮（未安装时开启前自动提示先点击安装）；
  - 轻量原生 **`ZMesh`**（`zmeshd` + `zmesh-agent`，仅 ~193 KiB）与 **`ttyd` 网页终端** 继续内置在固件中，开箱即用。
- **全新中文软件中心与中英文双语搜索（「系统设置 → 软件包管理」）**：
  - 新增 35 款已实测可用常用插件的中文精选目录，支持 **全部 / 组网远程 / 下载存储 / 网络工具 / 驱动与文件系统 / 代理与安全** 6 栏分类筛选与一键安装；
  - 支持直接输入中文关键词（如 `穿透`、`组网`、`测速`、`磁盘`、`抓包`）或英文包名检索；已安装列表与软件源搜索结果自动补充中文名称与功能说明；首次安装若本地索引为空自动执行 `apk update` 后重试。
- **首页 NPU 硬件加速卡片校准**：进度条直接对应「片上 ZCAM 占用率（如 `0.18% · 9/5120`）」，下方展示 `DDR 硬件流` 与 `活跃连接` 数量，数据与进度条 1:1 严格对齐。
- **内核 ABI 零变动**：沿用 `Linux 7.3.8 r27`，配套发布完整签名软件源 `kmods/v4.0.8`（含内核模块 + `ddnsto` / `prplmesh` / `prplmesh-helper` / `libstdcpp6` / `kmod-fs-btrfs`）。`v4.0.7` 设备可直接在首页弹窗或「系统设置 → 常规与固件」一键在线升级。

### v4.0.7（`seq=407`）
- **补全 Web 端完整在线 OTA 一键升级闭环**：`ferro-apid` 正式接通 `POST /api/system/ota/apply` 的 `download`、`apply`、`cancel` 与 `GET /api/system/ota` 实时下载进度/速度/ETA/验签状态；系统「常规与固件」页检测到新版本时自动展开更新卡片，提供「保留当前配置升级」勾选项、**「一键下载并升级」**按钮、实时下载/验签进度条、取消下载及刷写后 90 秒自动探活刷新。
- **恢复首页更新弹窗与顶栏新版提示徽章**：登录后自动检查签名更新，在首页弹出包含版本对比与更新日志的升级提醒弹窗（支持「立即前往升级 / 稍后提醒 / 忽略此版本」），并在顶栏提供「新版」快捷入口。
- **内核 ABI 零变动**：沿用 `Linux 7.3.8 r27`（与 `v4.0.6` 逐位一致），同步发布 `kmods/v4.0.7`。
  > 提示：当前停留在 `v4.0.0–v4.0.6` 的设备因旧版 Web 页尚未内置「一键下载并升级」按钮，可通过页面下方的「手动上传固件刷写」上传 `v4.0.7` 的 `*-sysupgrade.bin`，或 SSH 执行 `zte-ota check --force && zte-ota download && zte-ota apply --keep-config` 升级至 `v4.0.7`；从 `v4.0.7` 起后续所有版本均可在网页端一键完成在线升级。

### v4.0.6（`seq=406`）
- **彻底修复下联 FTTR 单通与 `BWmap commit failed (-16)`（Issue #33）**：修正 `zx279133-fttr` 写入 `SDT 0x0c` 为正确 Width-1（4 word / 16 B）格式并补充纯二层 `fttr_fdb` 300 秒保活；`zwrt-olt` 为 GPON 从光猫补充下发广播/组播共享 GEM `0x0ffe` / `0x0ffd`（ME 268/281/47）；`zte-fttrd` 补充 `force_bwm` 兜底并清理残留 `act_cyc`，打通光猫直连与 `lan1` 跨口经 `fttr0` 至从光猫的完整双向转发与硬件卸载。
- **原生零 LuCI 多厂商 Mesh 组网上线**：内置 `zmeshd` + `zmeshd-ir` + `zmesh-ctl` + `zmesh-agent` + `prplmesh 6.2.0` + `prplmesh-helper`，并在 Web 后台「无线与组网 → Mesh 组网」提供完整原生管理界面（模式切换、多厂商自动纳管、拓扑与漫游状态、一键配对）。
- **同步上游 ZWRT 稳定性修复（内核 `Linux 7.3.8 r27`）**：合入 `mt76` / `mt7996` SER 复位队列防卡死、EOSP 标记、MMIO 越界修复、`mac80211` 工作队列更新、`hostapd` `ENFILE` 修复、`wifi-scripts` / `zte-iptv` / `zx279051` PHY 与物理 Reset 按键支持；同步发布配套签名的 `kmods/v4.0.6`。
- **合规与升级留底**：清理 G100 无关的 SR1010 二进制，同时保留内核内置 NPU 微码确保老用户一键 OTA 零风险，并在根文件系统自动持久化备份 `mcode_intel.bin` 至 `/etc/firmware/zte/zx279133/` 与升级保留白名单。

### v4.0.5（`seq=405`）
- **全站 9 域 45 路由 ForgeUI 视觉体系升级**：全面引入双边框磨砂容器、动态输入校验与错峰渐入动效、全套重绘图标（明亮浅色默认 + 深色模式），全站 gzip 仅 `253.14 KiB`（首屏 `80.06 KiB`）。
- **哑黑 5 天线企业级真机插画**：按实机 1:1 重绘 `G100S-17N3 / G100P-17N3` 哑黑 5 天线硬件主视觉、全光拓扑中心节点与硬件概览大图。
- **首页「当前活跃应用墙」20 秒真实时增量单排展示**：新增零 fork 内存滑动窗口追踪（`live_apps` / `live_apps_warming`），仅展示当前正在跑流量的应用与归属设备（停跑超过 20 秒自动移出，不残留历史应用），桌面与移动端均严格单排呈现（最多 6 项）。
- **「一键满速优化」4 项真实硬件/瘦身对齐修复**：双核硬件 IRQ 隔离（`packet_steering=0` + NPU 硬解 + `1200 MHz`）判满分且不再改回软件 RPS；DNS 缓存对齐 `4.0.2` 精简 `2000` 并保护 `ipsec-gw` 分流 DNS；尊重 `CN / HK / US / AU / SG / TW` 等高功率地区码；兼容关闭内置 PON、使用物理以太网口作 WAN 的纯路由模式。
- **内核 ABI 零变动**：沿用 `Linux 7.3.8 r26`，`kmods/v4.0.5` 完整签名同步。

### v4.0.4（`seq=404`）
- **修复远程登录报 `403 cross-origin or scheme-downgrade login rejected`**：完整支持通过 **DDNSTO、Lucky、Nginx、Caddy、Cloudflare Tunnel、FRP、Tailscale** 等 HTTPS 反向代理/穿透（含 `:8443` 等非标端口及改写 `Host` 为 `127.0.0.1`/内网 IP 的代理）远程登录与登录后全部保存/开关写操作，同时严格保留跨站 CSRF（`cross-site` / `Referer` 错配）与强制 HTTPS 降级 `403` 拦截。
- **内核 ABI 零变动**：沿用 `Linux 7.3.8 r26`，`kmods/v4.0.4` 完整签名同步。

### v4.0.3（`seq=403`）
- **FTTR `zwrt-olt` 实时态读取修复**（致谢 [mayipashu](https://github.com/mayipashu) PR `#28`）：`ferro-apid` 优先读取 `/var/run/zwrt-olt/state.json`（含 `/proc/<pid>` 进程存活校验与空 `status` 防护），并在 `zwrt-olt` 独占光口时跳过冗余 `ubus` 调用，解决 `zwrt-olt` 带起从光猫时界面误显「已停止 / 0 台」的问题。
- **物理网口 WAN 状态与拓扑修复**（致谢 [568379030](https://github.com/568379030) PR `#30`）：关闭内置 PON、使用 2.5G `lan1` 等以太网口作 WAN 时正确识别物理 WAN 口与默认路由出口，总览拓扑显示绿色「WAN 网口 `LAN1` · 已连接」，不再误报「外网未连接 / 等待光路注册」（内置 PON 拨号机型行为不变）。
- **多机型登录页型号动态识别**（致谢 [yxs123321](https://github.com/yxs123321) Discussion `#29`）：未登录态 `/api/healthz` 到达后原地更新登录页机型显示（`G100P-17N6` / `G100P-17N3-256M`），不重置已输入账密；同步动态化机身 SVG 标识。
- **内核 ABI 零变动**：沿用 `Linux 7.3.8 r26`，`kmods/v4.0.3` 完整签名同步。

### v4.0.2（`seq=402`）
- **全栈 API 路径统一为 `/api/...`**：前后端移除 `/v2` 前缀（后端保留 `/api/v2/*` 透明兼容）。
- **三项零内核风险深度内存瘦身**（不砍内置功能、不动 DTS/CMA）：
  1. `ferro-ipsec-gw` 切换精简国内域名列表（`3.7 MB → 28.7 KB`，附旧版 overlay 脚本自愈与原列表备份），`dnsmasq` RSS 从 `28.0 MiB` 降至 `2.7 MiB`；
  2. `ferro-apid` 原生双栈 `[::]:80` 托管静态 `.gz` 资源与单连接 SSE，HTTP 态停用 `uhttpd` 与无用 `rpcd`；
  3. 统一 `nf_conntrack_max=32768`，实机 `AnonPages` 降幅 **-77.8%**（`37.6 → 8.3 MiB`），`MemAvailable` 升至 **`~238 MiB`**。
- **全新「可选插件按需开关」面板**：在「系统设置 → 后台服务管理」顶部集中控制 10 项非核心插件（DDNSTO、IPsec/VPN、`ttyd`、SMB、UPnP、DDNS、`usteer`、`zte-fttrd`、`sqm-npu`、`g100s-lowlat`），实时展示运行态与内存占用（MB），`ddnsto` 与 `ttyd` 等默认关闭零常驻。

### v4.0.0 / v4.0.1（`seq=400–401`）
- **纯 Rust 零 LuCI 全栈控制面**：彻底移除 LuCI / iStoreOS / Lua / taskd，采用 Apple 风格轻量原生前端 + 单连接 SSE 推送 + 进程内零 fork 遥测 + 纯事件驱动 `zte-lowlat`，空闲 CPU 压至 `~3%`。
- **完整日常与进阶能力**：
  - 首刷空密码免密直登 + 首次设密弹窗；
  - 完整 23 项 PON 认证配置（含 17N6 `10G-EPON 对称`、LOID、OMCC `0xa0`、ME 332、EPON OAM）、上下行光口激光双开关、一键「路由拨号 ↔ 光猫桥接」切换、PPPoE 真重拨与拨号日志；
  - 顶部「一键满速优化」向导、应用墙按设备归属、Wi-Fi 7 MLO 单卡聚合与 MRU 开关、无头 DDNSTO 4.2.9、硬件加速 strongSwan IPsec 网关、USB/SMB/SMART/文件传输、网页端 APK 软件包管理、手动上传固件刷写与处理器调频；
  - 同步上游 `fxfall/ZWRT` `zte-fttrd r15`（含 `UX3326.ini` 兜底与 ME 257 修复）、`zte-iptv-omcproxy r6` 及 Wi-Fi BA Reorder 对齐补丁。

<details>
<summary>历史 v3.x 更新摘要（v3.0.3 – v3.3.1）</summary>

- **v3.3.1（LuCI 传统版最终归档）**：修复 3.3.0 下联 FTTR sysfs 路径、激光句柄保持与 `fttr_enable` 门控；新增 CO-RE eBPF/BTF/kprobes 与 `kmod-sched-bpf` / `kmod-netlink-diag` / `kmod-xdp-sockets-diag`；同步上游 Wi-Fi WOE 控制面原地无断流更新。
- **v3.3.0**：修复下联 FTTR 光口（`fttr0`）硬件转发解标与 GEM 通道偏移。
- **v3.2.2**：缩短下联 GPON 从猫离线识别时间；规范网桥与光口默认 MAC / 克隆 MAC；256M 过渡镜像增加禾扬只读识别。
- **v3.2.1 / v3.2.0**：保留配置升级时钟保护；下联从猫热接入发现；IPTV 组播规则与 IPv6 恢复优化。
- **v3.1.10 – v3.1.0**：修复 `zte-fttrd` UX3326S 5744B 标定；修复 G100S SFP/RJ45 `P1_2`/`P1_1` 通道与 1G/2.5G 主机模式；镜像内置 strongSwan + jq；内置 `zte-meshd`；升级自动保留并重装用户 overlay APK 包；修复 `jffs2reset` 恢复出厂。
- **v3.0.5 – v3.0.3**：移除已证伪 `se-ddr` 回收 32 MiB 物理内存；三板 `transit.itb` 内置 OTA 公钥；迁移脚本新增 `--auto` 模式；`ota.heroicus.cn` 镜像加速。

</details>

### 同布局升级

已是单 UBI 分区布局的 `v2.2.x` / `v3.x` / `v4.x` 设备可直接在线 OTA 升级至 **`v4.2.2`**（`4.0.7+` 在首页更新弹窗或 **「系统设置 → 常规与固件」** 一键在线升级；`4.0.0–4.0.6` 可在该页「手动上传固件刷写」上传对应板型 `.bin` 或 SSH 执行 `zte-ota check --force && zte-ota download && zte-ota apply --keep-config`；`3.x` 在 LuCI 首页 OTA 或固件升级页上传 `.bin`）。升级前建议先导出配置备份，并核对同板型 `.bin` 的 [SHA-256][sums]。

---

## 开源源码核心目录与文档索引

| 主题 | 源码与文档 |
| --- | --- |
| 新手与排障 | **[常见问题与排障速查](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [512M 安装与升级指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · **[内置硬件加速 IPsec 网关教程](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md)** |
| 平台与硬件 | [设备树与内核](target/linux/zte/) · [硬件档案](docs/HARDWARE_ROADMAP_ZH.md) · [01 NPU、流控与调频](docs/architecture/01-zx279133-npu-sqm-cpufreq.md) · [IPsec SEC 硬件加速指南](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md) |
| 无线与漫游 | [mt76 驱动](package/kernel/mt76/) · [Wi-Fi 7 开关](docs/WIFI7_SWITCHES_ZH.md) · [MLO 与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md) · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [02 无线卸载](docs/architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) · [04 FTTR 漫游](docs/architecture/04-fttr-roaming.md) |
| 光口与控制面 | [Rust 核心 (`ferro-apid` / `zte-core`)](package/zte/zte-rs/) · [原生前端 (`ferro-web`)](package/zte/ferro-web/) · [光猫功能验证](docs/PON_VALIDATION_ZH.md) · [03 Mini-OLT 与 10G-EPON](docs/architecture/03-zx279201-miniolt-and-10gepon.md) · [05 历史 LuCI 入口](docs/architecture/05-luci-single-entry-and-quickstart-card.md) · [09 多拨与页面审计](docs/architecture/09-multidial-and-ui-audit-zh.md) · [10 FTTR 发布报告](docs/architecture/10-fttr-zx279201-gm232-release-zh.md) · [11 上行 BWmap 授权](docs/architecture/11-upstream-bwmap-grant-and-rc-verification-zh.md) · [12 历史前端/rpcd Review](docs/architecture/12-frontend-rpcd-release-review-zh.md) |
| 升级与架构 | [07 OTA 接口](docs/architecture/07-zte-ota-api.md) · [08 升级、签名与遥测](docs/architecture/08-upgrade-and-telemetry-contracts.md) · [升级保留用户插件](docs/architecture/15-user-packages-preserve-zh.md) · [补丁与软件包索引](docs/architecture/PATCH-INDEX.md) |
| 开发与验证 | [构建与迁移工具](tools/g100s-17n3/) · [自动化测试](tests/) · [3.1.0 独立审计报告](docs/architecture/13-3.1.0-audit-zh.md) · [社区技术文章](docs/COMMUNITY-POST.md) |

<details>
<summary>历史发版 Runbook 归档（v3.1.0 – v3.1.10）</summary>

- [FerroOS 3.1.10](docs/RELEASE_3.1.10_RUNBOOK_ZH.md) · [3.1.9](docs/RELEASE_3.1.9_RUNBOOK_ZH.md) · [3.1.8](docs/RELEASE_3.1.8_RUNBOOK_ZH.md) · [3.1.7](docs/RELEASE_3.1.7_RUNBOOK_ZH.md) · [3.1.6](docs/RELEASE_3.1.6_RUNBOOK_ZH.md) · [3.1.5](docs/RELEASE_3.1.5_RUNBOOK_ZH.md) · [3.1.4](docs/RELEASE_3.1.4_RUNBOOK_ZH.md) · [3.1.3](docs/RELEASE_3.1.3_RUNBOOK_ZH.md) · [3.1.2](docs/RELEASE_3.1.2_RUNBOOK_ZH.md) · [3.1.1](docs/RELEASE_3.1.1_RUNBOOK_ZH.md) · [3.1.0](docs/RELEASE_3.1.0_RUNBOOK_ZH.md)

</details>

## 软件源与构建

- **内核模块与可选官方插件源**：[v4.2.2 签名软件源][kmods] 仅用于匹配的固件构建（`Linux 7.3.10 r28`，内置签名 `kmod-*`、`ddnsto`、`prplmesh`、`prplmesh-helper`、`libstdcpp6`、`kmod-fs-btrfs` 等）。旧版设备请保留原软件源，不要混装内核模块。
- **OTA**：[更新清单][ota]与[签名][ota-sig]沿用固定地址（同时提供 `ota.heroicus.cn` 镜像加速）。三种板型共用[构建流程](.github/workflows/build-istoreos-g100s.yml)，分别提供软件包清单：[17N3 512M][n3-512-pkgs] · [17N3 256M][n3-256-pkgs] · [17N6 512M][n6-pkgs]。
- **技术交流**：QQ 群 **`828206147`**（纯技术交流、配置分享与问题反馈，非商业社区）。

项目基于 [OpenWrt](https://openwrt.org/)、[iStoreOS](https://github.com/istoreos/istoreos) 和 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002)、[mayipashu](https://github.com/mayipashu)、[568379030](https://github.com/568379030) 等社区贡献者对平台、FTTR、物理 WAN 与 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循各自许可。

[release]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v4.2.2
[v331]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v3.3.1
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/SHA256SUMS.txt
[n3-512-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N3-512M-sysupgrade.bin
[n3-512-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N3-512M-transit.itb
[n3-512-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N3-512M.manifest
[n3-256-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N3-256M-sysupgrade.bin
[n3-256-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N3-256M-transit.itb
[n3-256-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N3-256M.manifest
[n6-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N6-512M-transit.itb
[n6-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N6-512M-sysupgrade.bin
[n6-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.2/G100SP-17N6-512M.manifest
[kmods]: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.2.2/packages.adb
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
