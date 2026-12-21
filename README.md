# FerroOS v4.2.0（铁核 · 无下联 PON 公开正式版）· 中兴 G100 系列社区固件

[![Release v4.2.0](https://img.shields.io/badge/release-v4.2.0-2563eb)][release] [![OpenWrt 25.12.6](https://img.shields.io/badge/OpenWrt-25.12.6-0f766e)](https://openwrt.org/) [![0 LuCI · Pure Rust](https://img.shields.io/badge/Control%20Plane-Pure%20Rust%20%C2%B7%200%20LuCI-ea580c)][release] [![Linux 7.3.8](https://img.shields.io/badge/Linux-7.3.8-334155)][kmods] ![技术交流 QQ 群 828206147](https://img.shields.io/badge/%E6%8A%80%E6%9C%AF%E4%BA%A4%E6%B5%81%20QQ%20%E7%BE%A4-828206147-0ea5e9)

> [!IMPORTANT]
> **独立非商业声明**：FerroOS（铁核）是完全免费的独立第三方社区固件项目（本仓库开源除下联 PON（FTTR / Mini-OLT）以外的全部 FerroOS 源码，当前公开源码版本：`v4.2.0`），与中兴通讯股份有限公司（ZTE）、中兴微电子（Sanechips）及任何电信运营商均无任何隶属、授权或合作关系。本项目仅供个人学习研究与自有设备自用，**严禁任何形式的商业预刷、打包售卖、收费下载或有偿代刷**；由此引发的一切法律责任与售后风险均由行为人自行承担。

**FerroOS（铁核）** 是面向中兴 ZX279133 平台 G100 系列光猫的纯 Rust 驱动 Wi-Fi 7 光路由社区固件。自 `v4.0` 起彻底告别 LuCI / iStoreOS / Lua，由纯 Rust 后台 `ferro-apid` 直接托管 Web 界面与原生硬件遥测，统一管理上行光纤接入、ZFP V4.0 硬件转发、2.5G SFP/LAN1 光电复用、Wi-Fi 7 MLO/MRU/WOE、爱快级流控与多线分流、全局代理网关、中文应用商店与硬件加速 IPsec 网关。

> **发布状态：`v4.2.0` 公开正式版（OTA 序号 `420` · 无下联 PON · 支持正常在线 OTA）** · 内核 `Linux 7.3.8 r27`（已从内核设备树、固件软件包与网页界面三层彻底移除下联 PON / FTTR / Mini-OLT 组件；**完整保留三板 2.5G LAN1 与 2.5G SFP 光电复用切换**、~31 MiB 轻量固件与官方正常签名 OTA 推送）。
> **技术交流 QQ 群：`828206147`**（仅限固件技术探讨、使用反馈与排障交流，谢绝商业广告与预刷倒卖）。禾扬 256M（`01,25`）仍仅开放内存识别与只读备份。

**[下载 v4.2.0 固件][release]** · **[常见问题与排障速查（提问前必看！）](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [SHA-256 校验清单][sums] · [安装与迁移指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · [内置 IPsec 硬件加速教程](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md)

---

## 新用户 & 升级必看（30 秒避坑）

1. **后台地址与默认密码（不要访问旧版 `/cgi-bin/luci` 或输入 `password`！）**：
   - **Web 入口**：直接访问 **`http://<管理IP>/`**（自动跳转 `/ferro/`，升级后遇浏览器缓存请 `Ctrl+F5` 强刷）。
   - **全新刷机默认 IP**：`G100S/P-17N3 512M` 为 **`192.168.100.1`**；`G100P-17N3 256M` 与 `G100P-17N6` 为 **`192.168.1.1`**（保留配置升级沿用原设定的 LAN IP）。
   - **默认密码**：全新刷机 / 恢复出厂后 **`root` 为空密码**，登录页留空直接登录，进后台后自动弹窗设置密码；保留配置升级沿用原系统 `root` 密码。
2. **关于 `v4.2.0` 公开正式版与在线 OTA**：
   - 已开放官方签名正常在线 OTA（`stable` 频道，序号 `420`），已安装 FerroOS `v4.x` 的用户可直接在首页右上角或 **「系统设置 → 常规与固件 → 检查系统更新」** 一键在线更新；
   - 本公开正式版与公开源码仓库**均不含下联 PON（FTTR / Mini-OLT）**，但**完整保留上行 XG-PON / GPON / XGS-PON / 10G-EPON 接入、三板 2.5G SFP/LAN1 光电复用切换、ZFP V4.0 硬件加速、Wi-Fi 7 MLO/MRU/WOE、原生 ZMesh、爱快级流控、全局代理网关、中文应用商店与硬件加速 IPsec 网关**。
3. **遇到登录、光口拨号（`O2/O3/EPON_WAIT_LINK`）、获取不到 IP、装插件等问题**：请先查阅 **[常见问题与排障速查手册](docs/FAQ_TROUBLESHOOTING_ZH.md)**。

---

## 选择固件

**先分 17N3 / 17N6，再用 `cat /proc/mtd` 看闪存。** 原厂看 `whole flash`：`20000000` 为 512M，`10000000` 为 256M；已迁移看 `ubi`：`1d000000` 选 512M，`0d500000` 选 256M。原厂双系统、有 `rescue` 分区或布局不符的设备不要直接升级。

**256M 还要核对闪存型号**：Winbond W25N02GV（`ef,aa,22`）继续使用下表流程。禾扬 HYF2GQ4UTACAE（`01,25,01,25`）仅限[只读备份和临时内存启动](docs/G100P_256M_PORT_ZH.md)，请勿写入过渡包、启动环境或正式固件。

### 适用机型与布局

| 版本 | 适用机型与布局 | 同布局升级 / OTA | 首次迁移 |
| --- | --- | --- | --- |
| **G100S/P-17N3 512M 版本**<br>`zte,g100s-17n3` | G100S-17N3 及 512M 版 G100P-17N3<br>464M 可用单区 · compat 2.0 · 默认 IP `192.168.100.1` | [G100SP-17N3-512M-sysupgrade.bin][n3-512-bin] | [RAM 过渡包][n3-512-ram] · [指南](docs/INSTALL_GUIDE_ZH.md) |
| **G100S/P-17N3 256M 版本**<br>`zte,g100p-17n3-256m` | 256M 闪存版 G100P-17N3<br>213M 可用单区 · compat 1.0 · 默认 IP `192.168.1.1` | [G100SP-17N3-256M-sysupgrade.bin][n3-256-bin] | [RAM 过渡包][n3-256-ram] · [指南](docs/G100P_256M_PORT_ZH.md) |
| **G100S/P-17N6 512M 版本**<br>`zte,g100p-17n6` | G100P-17N6，`vid=11`，512M 闪存 / 464M 可用单区，compat 2.0，默认 IP `192.168.1.1`。GN28L96 支持 `xgpon` / `xgspon` / `10gepon_sym`。 | [G100SP-17N6-512M-sysupgrade.bin][n6-bin] | [RAM 过渡包][n6-ram] · [指南](docs/INSTALL_GUIDE_ZH.md#n6-transit) |

### 刷机与硬件红线

- **17N6 与 17N3 即使闪存容量相同也绝对不能互刷**；
- **过渡包 `*-transit.itb` 仅用于启动内存系统，严禁上传到日常网页升级页面**，日常升级请用在线 OTA 或同板型 `*-sysupgrade.bin`；
- 同一 ZX279133 主控不代表分区、网口和光模块相同，切勿将上表固件刷入其他型号光猫；
- 本固件专注于光路由 / Wi-Fi 7 / 硬件转发，**不含下联 PON（FTTR / Mini-OLT）**，且**不支持也不计划适配模拟电话口（FXS / VoIP / RJ11）**。

---

## v4.2.0 核心更新摘要

- **融合爱快级流控、全局代理与中文应用商店**：
  - **爱快流控与业务全套**：新增设备分组管理、持久化硬件限速（支持小数 Mbps）、连接数限制（内置 `nft_connlimit`）、应用行为管控与黑名单拦截、定时上网策略、多线负载均衡与运营商分流、局域网认证（Captive Portal）与 PPPoE 服务端、持久化 24h/7d 流量与终端排行统计；
  - **全局代理网关**：新增原生全局透明代理与分流网关配置页，支持与 ZX279133 BTTL SEC 硬件加速 IPsec 分流无缝共存；
  - **中文分类应用商店与零 SSH 原生弹窗**：提供中文分类目录与一键安装/卸载，内置 Tailscale、FRPC、DDNSTO、prplMesh 等原生可视化配置弹窗，常用插件零命令行即装即用。
- **全 9 域界面重构与交互体验升级**：
  - 全站统一克制的高清细线卡片与 540px 宽侧滑详情抽屉，彻底去重重复导航入口；
  - 侧边栏与顶栏改为就地增量刷新，彻底消除 3 秒一次的整栏重载闪烁与输入框焦点丢失问题；`⌘K` 命令面板支持完整键盘上下选择与回车跳转。
- **Wi-Fi 7 MLO 单一设置入口与无线稳定性修复**：
  - 开启 Wi-Fi 7 MLO 后，2.4G / 5G 共享参数（SSID、密码、加密、隐藏网络、802.11v/r、国家码等）收口为单一统一配置入口，仅将不冲突的射频参数（信道、频宽、功率）双列并排独立调节；
  - 禁用 MT7993 不兼容的 `auto` 信道选项（根治改自动优选后整机 Wi-Fi 消失的问题），修复 `NL80211_ATTR_SURVEY_INFO` 真实底噪/信道占用采集与多品牌 Mesh 纳管房间设置。
- **彻底剥离下联 PON（无下联 PON 纯净公开版）**：
  - 三板设备树统一禁用下联 FTTR / Mini-OLT 节点，移除 `zte-fttrd`、`zte-miniolt` 与 `zwrt-olt`，保留完整上行光口与全系三板 **2.5G SFP / LAN1 光电复用直控**。

---

## 同布局升级与文档索引

已是单 UBI 分区布局的设备推荐直接在后台 **「系统设置 → 常规与固件 → 检查系统更新」** 一键在线 OTA 升级；也可手动下载对应机型的 `*-sysupgrade.bin` 并核对 [SHA-256][sums] 后在同页手动上传升级（升级前建议先导出配置备份）。

- **[常见问题与排障速查手册](docs/FAQ_TROUBLESHOOTING_ZH.md)**
- **[512M（17N3 / 17N6）安装与迁移指南](docs/INSTALL_GUIDE_ZH.md)**
- **[256M（G100P-17N3）移植与迁移指南](docs/G100P_256M_PORT_ZH.md)**
- **[内置硬件加速 IPsec（BTTL SEC）分流网关使用指南](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md)**

## 软件源与交流

- **配套签名软件源**：[v4.2.0 签名软件源][kmods] 仅用于匹配的 `v4.2.0` 固件（`Linux 7.3.8 r27`，含 272 个官方签名包，包括 `kmod-*`、`ddnsto`、`prplmesh`、`prplmesh-helper`、`libstdcpp6`、`kmod-fs-btrfs` 等）。请勿与其他版本混装内核模块。
- **软件包清单**：[17N3 512M][n3-512-pkgs] · [17N3 256M][n3-256-pkgs] · [17N6 512M][n6-pkgs]。
- **技术交流**：QQ 群 **`828206147`**（纯技术交流、配置分享与问题反馈，非商业社区）。

[release]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v4.2.0
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/SHA256SUMS.txt
[n3-512-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N3-512M-sysupgrade.bin
[n3-512-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N3-512M-transit.itb
[n3-512-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N3-512M.manifest
[n3-256-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N3-256M-sysupgrade.bin
[n3-256-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N3-256M-transit.itb
[n3-256-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N3-256M.manifest
[n6-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N6-512M-transit.itb
[n6-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N6-512M-sysupgrade.bin
[n6-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v4.2.0/G100SP-17N6-512M.manifest
[kmods]: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.2.0/packages.adb
