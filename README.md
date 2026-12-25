# FerroOS v5.0.10（铁核）· 中兴 G100 系列社区固件

[![Release v5.0.10](https://img.shields.io/badge/release-v5.0.10-2563eb)][release] [![OpenWrt 25.12.6](https://img.shields.io/badge/OpenWrt-25.12.6-0f766e)](https://openwrt.org/) [![0 LuCI · Pure Rust](https://img.shields.io/badge/Control%20Plane-Pure%20Rust%20%C2%B7%200%20LuCI-ea580c)][release] [![Linux 7.3.10](https://img.shields.io/badge/Linux-7.3.10-334155)][kmods] ![技术交流 QQ 群 828206147](https://img.shields.io/badge/%E6%8A%80%E6%9C%AF%E4%BA%A4%E6%B5%81%20QQ%20%E7%BE%A4-828206147-0ea5e9)

> [!IMPORTANT]
> **独立非商业声明**：FerroOS（铁核）是完全免费、开源的独立第三方社区固件项目，与中兴通讯股份有限公司（ZTE）、中兴微电子（Sanechips）及任何电信运营商均无任何隶属、授权或合作关系。本项目仅供个人学习研究与自有设备自用，**严禁任何形式的商业预刷、打包售卖、收费下载或有偿代刷**；由此引发的一切法律责任与售后风险均由行为人自行承担。

**FerroOS（铁核）** 是面向中兴 ZX279133 平台 G100 系列光猫的纯 Rust 驱动 Wi-Fi 7 & FTTR 全光路由社区固件（前身为 ZWRT G100 系列）。自 **`v4.0`** 起彻底告别 LuCI / iStoreOS / Lua，由纯 Rust 后台 **`ferro-apid`** 直接托管 Web 界面与原生硬件遥测，统一管理光纤接入、ZFP V4.0 硬件转发、Wi-Fi 7 MLO/MRU/WOE、下联 FTTR 光口与从光猫全量控制、交互式 Mesh 拓扑、全局代理（硬件 IPsec / Mihomo 订阅）、爱快风格流控认证与 DDNSTO。

> **FerroOS `v5.0.10`** · OTA 稳定频道序号 `510` · 内核 **`Linux 7.3.10 r31`** · 修复 `mt7996e`（r28）AP-initiated Neg-TTLM Request 走 `MT_LMAC_ALTX0` 导致微休眠终端空口无 ACK 的问题；`hostapd`（r16）兼容 Android / Linux <6.15 1 字节 `status_code` 的 T2LM Response 并精简补充 `TTLM:` INFO 状态日志。详见下方更新日志。
> **技术交流 QQ 群：`828206147`**（仅限固件技术探讨、使用反馈与排障交流，谢绝商业广告与预刷倒卖）。禾扬 256M（`01,25`）仍仅开放内存识别与只读备份。

**[下载 v5.0.10][release]** · **[常见问题与排障速查（提问前必看！）](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [SHA-256 校验清单][sums] · [安装与迁移指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · [OTA 清单][ota] · [v3.3.1 LuCI 传统版][v331]

---

## 新用户 & 升级必看（30 秒避坑）

1. **后台地址与默认密码（别再输 `password` 或点 `/cgi-bin/luci`！）**：
   - **Web 入口**：直接访问 **`http://<管理IP>/`**（自动跳转 `/ferro/`，旧版 `/cgi-bin/luci` 书签在 4.0 已移除，遇缓存异常请 `Ctrl+F5`）。
   - **全新刷机默认 IP**：`G100S/P-17N3` 为 **`192.168.100.1`**；`G100P-17N6` 为 **`192.168.1.1`**（保留配置升级沿用你原设定的 LAN IP）。
   - **默认密码**：全新刷机 / 恢复出厂后 **`root` 为空密码**，登录页留空直接登录，进后台自动弹窗设密码；保留配置升级沿用原系统 `root` 密码。
2. **5.0.10 与 3.3.1 怎么选？**
   - **`v5.0.10`（推荐主力版）**：纯 Rust 零 LuCI 原生 UCI 架构 + **`Linux 7.3.10 r31`** + **Wi-Fi 7 原生 AP-MLD 单终端 Negotiated TTLM（`mac80211 r14` / `mt76 r28` / `hostapd r16`：`MCU_UNI_CMD_PEER_MLD 0x83 / Tag 0`、AP 主动协商/Teardown/状态查询、2s 租约失联自恢复与安全超时保护）+ 通用智能信号稳定锁 5G 控制器（`zte-core 5.0.10-r1`，`wireless.zte_wifi7_mlo.smart_5g_ttlm` 默认开启）** + **MT7993 Wi-Fi 7 MLO 统一对称选链与硬件 WOE 双成员省电门控重构（无论 5G/2.4G 建链顺序一律优先 5G 发射、双成员休眠切回 Host 统一选链、修复 QoS 地址提前改写与跨链失败 PID 错链回收、回溯上游 `074472e615` 禁 iTWT、新增 `data_txs`/`data_eht`/`data_6m` 速率采样）** + **iPhone Wi-Fi 7 MLO 防错链 & iPad / 非 MLO 苹果 5G 低延迟优化（恢复 `uapsd=1`、非 MLO WOE `UNI_PS_SYNC` 清陈旧省电、`zte_woe` 唤醒保持 `40ms→8ms`）** + **上游 ZWRT 核心增强（共享 wiphy 独立 txpower / SEC 满环排队 / MT76 TX 加固 / WOE SER `BIT(16)` 修复 / NPU·CCI·NPPT 调频 sysfs / FTTR 单 ONU 计数与 DBA 自恢复 / ZMesh 无线回程 / IPTV 非对称双 VLAN）** + **Mihomo 与全量应用商店保留配置升级无损保留（Mihomo/Lucky 裸二进制实机升级离线直保且不影响 Web 8 MiB 备份限制、旧版 `v5.0.4→v5.0.5` 异步非阻塞兜底拉回、`keep.d/ferroos` 全量覆盖 Mihomo/Nikki/Sing-box/Xray/FRPC/Tailscale/ZeroTier/Aria2/Lucky/DDNSTO 配置与凭据状态目录、`restore-user-packages` 装回 APK 后自动触发 `ferro-apid` 拉起代理与 NPU 加速、前端未装内核态完整保留展示历史配置/订阅与一键恢复入口）** + **保留配置升级/备份恢复 P0 根治（`tar.sh` 零块修正 + `--ignore-zeros` 无损拯救 `v4.6.3–v5.0.3` 升级与历史备份 + `uci-defaults` 幂等与 `keep.d` 补齐）** + **Wi-Fi 7 MLO 一键智能调配（自动调优双频射频/信道/RSN Override 2 兼容加密、关闭无损还原）** + **双栈宽带 `wan_6_4` DS-Lite 3 秒重连死循环根治** + **全 9 域 / 全 35 页按需 38-Topic SSE 无感全自动实时推送（FNV-1a 去重、0 冗余轮询、切后台零唤醒休眠、`system/ota` 原地局部遥测与全页 `_sseBusy` 防打断守卫）** + **5 层内网/Mesh 终端识别（mDNS/SSDP/NetBIOS/DHCP 指纹/OUI）+ 有线 FDB 真实链路核验** + **FTTR/EasyMesh 从光猫 5 标签居中大弹窗全控台（`zte-fttrd r23` + `zmesh r17`：OMCI 软重启/MIB 复位与全量浏览/单口 UNI 锁定·速率·VLAN/单从猫限速/EasyMesh `0x8003/0x8004/0x8006/0x8016` 射频与漫游拒连/1905.1 报文诊断）** + **华为/中兴 OLT OMCI ME `425/292/344/345/350/373` 零 `Get miss` 兼容** + **全站 `?v=` + `ETag`/`304` 零缓存错乱** + **`firewall4 r6`（`zte-mld0` NPU 硬件流表卸载 + 零噪音日志）** + **Wi-Fi 7 MLO 硬件 WOE 吞吐优化（`mt76 r28` + `mac80211 r14` + 补丁 `760/761/762` + EHT Beamforming + MLO `ACK_SIGNAL` 信号显示）** + **`hostapd r16` / `wifi-scripts r8`（WDS 4addr 桥接与 RSNXE 兼容）** + **17N6 专用用户态 JFFS2 `preinit` 校准** + **`nftables-json 1.1.6-r4` 零开销 `nftset` 缓存过滤** + **G100P PON/`pon.<VLAN>` 网页 `macvlan` 多拨** + **通用软件商店自装扩展托管** + **IPTV IPoE 全协议认证拨号** + **ZFP4 NPU TUN/TPROXY 硬件卸载 + BTTL SEC 0-IRQ/`spin_us=150`** + **17N3/17N6 双统一固件动态识别任意闪存与扩容内存** + Web 一键在线 OTA；
   - **[`v3.3.1`][v331]（LuCI / iStoreOS 传统版）**：若你强依赖 `luci-app-passwall`、`luci-app-daed` 等带 LuCI 网页界面的第三方插件，可继续使用保留在 Release 中的 `v3.3.1`（含完整 LuCI + eBPF/BTF 内核支持）。
3. **遇到登录、光口拨号（`O2/O3/EPON_WAIT_LINK`）、获取不到 IP、装插件等问题**：请先查阅 **[常见问题与排障速查手册](docs/FAQ_TROUBLESHOOTING_ZH.md)**。

---

## 选择固件（v4.3 起仅 2 个正式固件）

**只需区分 `17N3` 还是 `17N6`，不再区分 256M / 512M / 1G / 2G 闪存或 512M / 1G / 2G / 4G 扩容内存！** 内核在启动时自动识别 SPI-NAND 闪存实际容量与擦除块大小（`128K / 256K / 512K` PEB），自动按硬件布局扩展 `ubi` 分区；同时动态识别物理内存容量并在 DRAM 顶端安全预留 EL3 `secmon` 窗口，自动缩放 `conntrack` 与 `zram`。原厂双系统或带有 `rescue` 分区的设备仍需先走首次迁移。

**256M 还要核对闪存型号**：Winbond W25N02GV（`ef,aa,22`）可直接刷入统一 `17N3` 固件。禾扬 HYF2GQ4UTACAE（`01,25,01,25`）仍受内核只读保护，仅限[只读备份和临时内存启动](docs/G100P_256M_PORT_ZH.md)，请勿写入过渡包、启动环境或正式固件。

### 正式固件（日常升级 / 刷机只看下表 2 个 `.bin`）

| 正式固件 | 适用机型与动态硬件支持 | 日常升级 / 刷机 | 首次从原厂迁移（老用户勿下） |
| --- | --- | --- | --- |
| **FerroOS-G100-17N3-5.0.10.bin**<br>`zte,g100s-17n3` | **G100S-17N3 / G100P-17N3（256M / 512M / 1G / 2G+ 闪存，512M / 1G / 2G / 4G+ 内存全动态识别）**<br>默认 IP `192.168.100.1` | [FerroOS-G100-17N3-5.0.10.bin][n3-bin] | [17N3 RAM 过渡包（仅首次迁移/救砖）][n3-ram] · [512M 指南](docs/INSTALL_GUIDE_ZH.md) · [256M 指南](docs/G100P_256M_PORT_ZH.md) |
| **FerroOS-G100-17N6-5.0.10.bin**<br>`zte,g100p-17n6` | **G100P-17N6 / G100S-17N6（512M / 1G / 2G+ 闪存，512M / 1G / 2G / 4G+ 内存全动态识别）**<br>`vid=11/13`，GN28L96 支持 `xgpon`/`xgspon`/`10gepon_sym`，默认 IP `192.168.1.1` | [FerroOS-G100-17N6-5.0.10.bin][n6-bin] | [17N6 RAM 过渡包（仅首次迁移/救砖）][n6-ram] · [17N6 指南](docs/INSTALL_GUIDE_ZH.md#n6-transit) |

> **旧版 256M 设备升级提示**：仍停留在 `v4.0.7–v4.2.2`（`zte,g100p-17n3-256m`）的 256M 设备在网页端直接点「一键在线升级」即可，OTA 清单仍保留桥接过渡包 `FerroOS-G100-17N3-5.0.10-256M-ota-bridge.bin`（内核与根文件系统与 `FerroOS-G100-17N3-5.0.10.bin` 保持一致），重启后自动切入统一 `17N3` 架构；已是 `v4.3+` 统一架构的设备直接使用 `FerroOS-G100-17N3-5.0.10.bin`。

### 刷机与硬件红线

- **17N6 与 17N3 即使闪存容量相同也绝对不能互刷**；
- **`*-transit.itb` 仅用于从原厂系统首次迁移或救砖时引导内存系统，老用户日常升级切勿下载，严禁上传到网页升级页面**；日常升级请直接在线 OTA 或上传对应机型的 `FerroOS-G100-17N3-5.0.10.bin` / `FerroOS-G100-17N6-5.0.10.bin`；
- 同一 ZX279133 主控不代表分区、网口和光模块相同，切勿将上表固件刷入其他型号光猫；
- 本固件专注于光路由 / Wi-Fi 7 / 硬件转发与下联光口，**不支持也不计划适配模拟电话口（FXS / VoIP / RJ11）**。

---

## v5.0 / v4.x 系列更新日志

### v5.0.10（当前最新 · `seq=510`）

- **`mt7996e` r28 修复 Neg-TTLM Request 丢包**：移除补丁 `252` 中将 AP-initiated Neg-TTLM Request 强制送往 `MT_LMAC_ALTX0` 队列的逻辑，修复微休眠终端空口无 ACK 导致协商失败的问题；
- **`hostapd` r16 兼容与日志增强**：兼容 Android / Linux <6.15 仅携带 1 字节 `status_code` 的 T2LM Response 解析，并精简补充 `TTLM:` INFO 状态日志。

### v5.0.9（`seq=509`）

- **Wi-Fi 7 原生 AP-MLD 单终端 Negotiated TTLM（`mac80211` r14 / `mt76` r27 / `hostapd` r15）**：基于联发科官方协议补齐 `MCU_UNI_CMD_PEER_MLD (0x83 / Tag 0)` 与完整 AP 主动协商 / Teardown / 状态查询，内置 2 秒控制器租约失联自恢复与安全超时保护；
- **通用智能信号稳定锁 5G 控制器（`zte-core` 5.0.9-r1）**：零厂商硬编码，面向所有双链 Wi-Fi 7 MLO 终端（苹果 / 安卓 / PC 通用）；5G `RSSI ≥ -60 dBm` 持续稳定 25s（峰谷 ≤ 6 dB）时零断连切为仅 5G 承接全量 TID `0..7`，穿墙 `< -70 dBm`（10 dB 迟滞）或连续丢包 / 掉速时毫秒级自动解除放回 2.4G 兜底，对端不支持自动按单次关联静默降级绝不骚扰；支持 `wireless.zte_wifi7_mlo.smart_5g_ttlm` 开关（默认开启）。

### v5.0.8（`seq=508`）

- **MT7993 Wi-Fi 7 MLO 统一对称选链与硬件 WOE 双成员省电门控重构（`mt7996e` r26）**：彻底解耦建链顺序与发射链，无论终端先连 5G 还是先连 2.4G 建链，双链清醒或 5G 清醒时一律固定 5G 发射（`MT_TXD5_FL + APPLY_TXD`），消除 2.4G 建链下固件将 5G 流量劫持回 2.4G 导致刷视频/游戏跌速的问题；
- **硬件 WOE 双成员省电同步门控（`zte_woe.c`）**：任一 MLO 成员休眠即切回 Host 统一选链、双链均清醒并排空后自动恢复硬件直发，同步修复直发 QoS 地址提前改写与跨链失败 PID 错链回收；
- **回溯上游 `mt76` `074472e615`**：禁止 MLD 建立不支持的 iTWT，并新增逐链真实 ACK 数据帧 TXS 速率采样（`data_txs` / `data_eht` / `data_6m`）。

### v5.0.7（`seq=507`）

- **iPhone Wi-Fi 7 MLO 非对称省电防错链与速率/空口修复**：`mt7996e.ko`（r25）修复 5G/2.4G 非对称省电场景的 MLO 错链（`mlo_fl`）并保持 `woe_ps bad_hdr=0`；`mac80211`（r13，补丁 `701-`）修正 `cfg80211` MLO 速率与空口时间上报口径。
- **iPad / 非 MLO 苹果 5G 终端游戏延迟与语音卡顿根治**：恢复 WMM `uapsd=1` 并通过一次性幂等升级迁移 `g100s_wifi_uapsd_v507` 自动平滑修正旧配置（尊重显式自定义）；非 MLO WOE 固件补丁 `244-` 在 `UNI_PS_SYNC` 唤醒时清除陈旧省电标志；`zte_woe` 将非 MLO 唤醒保持时间从 `40ms` 降至 `8ms`。
- **合入上游 ZWRT 核心增强**：
  - `#542`（`wifi-scripts r8` / `hostapd r14`）：共享 wiphy 支持按射频独立设置 `txpower`；
  - `#533`（内核补丁 `261-`）：ZX279133 硬件 SEC 满环排队防丢包；
  - `#468/#469`（`mt76 r25` 补丁 `245–251`）：MT76/MT7996 token 释放后解除 TX 阻塞、休眠 STA TXQ 保留、卸载/复位流程加固；
  - 内核补丁 `762-`：ZX279133 WOE SER `IDM_WOE_BP_RPTR_RST BIT(16)` 修复；
  - 内核补丁 `761-`：NPU/CCI/NPPT 调频 sysfs 与 QoS/WDT 重校准（默认保持原厂频率）；
  - `#531/#535`（`zte-fttrd r23`）：FTTR 单 ONU 计数与 DBA 自恢复；
  - `#523`（`zmesh r17` / `zmesh-agent r8` / 可选 `zmesh-backhaul`）：ZMesh 无线回程支持（默认关闭）；
  - `#443/#293`（`zte-iptv-omcproxy r7` / `zte-iptv`）：IPTV 非对称双 VLAN 控制上行与 VLAN MTU 1500。
- **诊断与 Web 应用商店修复（Issue #48）**：修复 `zte-diag` `[UNREPLIED]` UDP 统计口径；`ferro-web` 应用商店「打开面板 / 打开管理台 / 打开授权页」改为原生 `<a>` 链接并修正 Mihomo 默认面板路径为 `/ui/`。

### v5.0.6（`seq=506`）

- **Wi-Fi 7 MLO 无线 NPU 卸载、重载与诊断（Issue #46）**：`mt7996e.ko`（r24）修复 `mt7996_mld5_vport()` 误拒非 HE 单链路 2.4 GHz IoT 设备的问题，并修正 `mt7996_get_txpower()` 逐链路功率读数。`wifi-scripts`（r7）补齐 `radio_macaddr` schema；`hostapd`（r13）消除 `/var/run/hostapd` 权限告警，修正 MLO 拆链与重载顺序。`zte-diag` 修正 MLO 频段识别和 `local_wifi_2g` 误判；`zte-pond` 将常规 `ANI-G Test(0x07)` 日志降为 `info`；`/etc/banner` 同步为 `FerroOS 5.0`。
- **Mihomo 国内恢复、Geo 离线保留与订阅联动（Issue #47）**：一键恢复与后台兜底共用 OTA 镜像配置，避免代理未启动时下载陷入死锁。Web 支持流式分片上传 Mihomo 二进制（含 `.gz`）离线恢复，峰值内存约 6 MiB。
  - 实机 `sysupgrade` 可离线保留 `country.mmdb` 等 10 个代理 Geo 数据库，单文件上限提高到 80 MiB。按实际 gzip 压缩体积核算空间，跳过文件时将告警写入磁盘；Web 配置备份（`-b`）独立处理，不包含这些大文件。
  - Tailscale 默认不接管 DNS（`--accept-dns=false`），可通过开关启用。TPROXY 模式下拉取 Clash 订阅时，自动校验并补齐 `tproxy-port` 和 `routing-mark: 255`。
- **离线终端接入识别**：后端区分无线、有线和未知三种状态，按 MAC 缓存最近 512 条在线接入记录。离线无线设备不再因 `br-lan` 被归为「有线网口」，有线统计和筛选也不再计入这些设备。

### v5.0.5（`seq=505`）
- **Mihomo / Lucky 裸二进制实机升级离线直保（不影响 Web 8 MiB 配置备份限制）**：
  - `/sbin/sysupgrade` 新增 `append_upgrade_preserved_binaries`，仅在实际保留配置刷机阶段将自装的 Mihomo / Lucky 裸二进制离线直保带入升级归档（`sysupgrade -b` Web 配置备份严格隔离不受影响，保持轻量不触碰 8 MiB 备份限制）；同步强化 `/lib/upgrade/zte-g100-upgrade.sh` 二进制路径过滤预检，确保持久化路径安全可控。
- **旧版 `v5.0.4 → v5.0.5` 异步非阻塞兜底拉回**：
  - 针对由旧版（如 `v5.0.4`）首次升级至 `v5.0.5` 时升级包尚未携带 `/usr/bin/mihomo` 裸二进制的场景，`ferro-apid` 开机自动检测已保留的 Mihomo 订阅元数据或配置，通过独立异步非阻塞任务自动拉回匹配架构二进制并无缝拉起服务，全程不阻塞启动、不覆盖用户已保存配置。
- **`keep.d/ferroos` 全量覆盖应用商店配置与凭据状态目录**：
  - 补齐 `/lib/upgrade/keep.d/ferroos` 全量持久化清单，覆盖 **Mihomo（含 `proxy-providers` / `rule-providers`）、Nikki、Sing-box、Xray、FRPC、Tailscale（`/var/lib/tailscale/`）、ZeroTier（`/var/lib/zerotier-one/`）、Aria2、Lucky、DDNSTO** 等全部应用配置、规则集与登录凭据状态目录，升级后免重新扫码/免重新配对/免重新导入订阅。
- **`restore-user-packages` 装回 APK 后自动触发 `ferro-apid` 拉起代理与 NPU 加速**：
  - `/usr/sbin/restore-user-packages` 在开机自动恢复用户自装 APK 软件包后，写入 `reconcile-apps.trigger` 唤醒 `ferro-apid` 自动对账并拉起对应代理引擎、隧道服务与 ZFP4 NPU 硬件加速，彻底消除升级后“包已装回但服务未自动启动”的断点。
- **前端未装内核态完整保留展示历史配置/订阅与一键恢复入口**：
  - `/api/system/app-config` 新增 `has_saved_config` 状态识别；当历史配置或订阅已保留但内核二进制尚未就位时，前端不再清空或隐藏配置表单，而是完整展示已保存配置/订阅并提供醒目的「一键恢复内核」入口。

### v5.0.4（`seq=504`）
- **根治 `v4.6.3–v5.0.3` 保留配置升级 / 备份恢复静默掉配置（P0）并无损拯救现网升级**：
  - 修复 `/lib/upgrade/tar.sh` 生成 512 字节整数倍（含 0 字节文件）条目时额外填充 512 字节孤立零块导致 GNU tar / 备份恢复在 `/etc/config/*` 之前提前截断的 P0 缺陷；
  - 新固件在 `/lib/preinit/80_mount_root` 与 `ferro-apid` 备份校验/恢复中启用 GNU tar `--ignore-zeros` 兼容解包，**现网 `v4.6.3–v5.0.3` 直接保留配置升级至 `v5.0.4` 或恢复历史备份均可完整无损保留全部配置**；同步加固 Web OTA `error/idle` 态默认勾选 `keep_config=true` 防误清空；
  - P1 全面加固 `uci-defaults`（`09_istoreos`、`41_upnp_force`、`95-ferro-mem-slim`、`96-ferro-apid`、`96_zte-fttr-bridge`、`99-zx279133-wan-ports`）幂等性，尊重用户已设定的接口、服务与关闭偏好，并补齐 `/lib/upgrade/keep.d/ferroos`（含 `customfeeds.list` 等关键持久化清单）。
- **Wi-Fi 7 MLO 一键智能调配**：
  - 移除多余前置硬锁，开启 MLO 时自动协同调优 2.4G / 5G 双频射频参数、信道规划与 RSN Override 2 兼容加密（兼容旧终端与 Wi-Fi 7 终端无缝接入）；关闭 MLO 时按事务快照无损还原原双频配置。
- **根治国内双栈宽带 `wan_6_4` DS-Lite 3 秒无限重连刷屏死循环**：
  - 修复 `odhcp6c` (`dhcpv6.script`) 与 `ds-lite` (`dslite.sh`) 在国内原生 IPv4+IPv6 双栈宽带下收到运营商 DHCPv6 Option 64（AFTR）时错误拉起 `wan_6_4` DS-Lite 隧道并陷入 3 秒无限重连刷屏死循环的问题：检测到原生 IPv4 路由存在时自动跳过 DS-Lite 隧道创建并优雅退出。

### v5.0.3（`seq=503`）
- **无感全自动按需 SSE**：移除顶栏手动「实时 / 已暂停」按钮，全 35 页按需 SSE 全自动无感运行（切页自动切换 Topic，切后台 / 0 查看者自动零唤醒休眠）。
- **「常规与更新」（`system/ota`）原地局部 SSE 刷新**：仅原地更新运行时间 / 内存、CPU 频率与温控负载，绝不重建页面、绝不冲掉「检查更新」结果横幅、OTA 进度、本地 `.bin` 上传或调频草稿。
- **全面加固 Tier-B 防打断守卫**：为 `services`、`backup`、`iptv`、`roaming`、`firewall / nat / access / vpn` 的预设按钮与写操作补齐 `_sseBusy` 防打断守卫。

### v5.0.2（`seq=502`）
- **全 9 域 / 全 35 菜单页面按需 SSE 实时推送架构**：
  - `ferro-apid` 实现 38-Topic Bitmask 按需采样与 FNV-1a 内容哈希去重，仅针对当前打开页面对应的 Topic 执行采样与变更推送，未打开页面严格 **0% CPU、0 字节推送**；
  - 浏览器切至后台标签页或当前为 0 查看者时，后端通过 `Condvar` 进入零唤醒休眠，彻底释放路由器采样开销。
- **顶栏统一「实时 / 已暂停」单键开关**：
  - 顶栏全局集成一键暂停/恢复控件，随时可暂停推送以释放路由器采样资源并即时恢复连接。
- **动态子标签 Topic 切换与无闪烁状态保留**：
  - 支持日志/内核/进程、Portal/PPPoE、应用管控等页面随子标签动态切换订阅 Topic；
  - 实时更新过程自动保留 `<details>` 展开态、滚动位置、子标签与搜索筛选条件，并内置表单编辑、文件上传与诊断运行防打断守卫。
- **全面移除冗余定时轮询**：
  - 全站视图清理旧版重复 `setInterval` 轮询逻辑，SSE 连通期间严格 **0 重复 HTTP 轮询**，大幅降低路由端连接数与前端网络抖动。

### v5.0.1（`seq=501`）
- **纯 Rust 5 层局域网与 Mesh 终端智能识别引擎（零外部依赖、零云端上传）**：
  - `ferro-apid` 新增 `device_id` 模块与后台轻量发现线程（开机延后 8s、120s 轮询，优雅退出），组合 **mDNS / DNS-SD（Bonjour / AirPlay / Google Cast / MiHome）+ UPnP / SSDP（严格 RFC1918 内网防 SSRF）+ NetBIOS NBSTAT（UDP/137）+ DHCP Option 55/60 指纹（`/etc/hotplug.d/dhcp/25-ferro-dhcp-fp` 写入 RAM `/tmp/ferro-dhcp-fp.tsv`）+ 精选厂商 OUI 表与 IEEE 随机隐私 MAC 检测**；
  - 彻底解决内网与 Mesh 子节点下无 DHCP 主机名设备（如仅发送 `*` 的小米/IoT 设备）与随机 MAC 手机/电脑长期显示裸 MAC 的问题，自动向 `/api/clients/list`、`/api/overview` 与 `/api/wireless/mesh`（含从猫全控台终端页）同步补全 `vendor`、`device_model`、`os_hint`、`device_category`、`name_source`、`randomized_mac`，前端按设备类型精准渲染对应图标并展示厂商/型号与随机 MAC 标识。
- **有线直连网桥 FDB 真实链路校验与 `STALE` ARP 幽灵终端过滤**：
  - 采集客户端前过滤 `rtnetlink` 状态为 `STALE`/`FAILED` 的过时 ARP 表项，非 Wi-Fi / 非 Mesh 终端必须命中 `br-lan` 上真实 `carrier=1` 的非无线物理网口 FDB 条目（`lan1..lan5` / `fttr0`）才判定为在线有线直连，彻底消除离家手机被误显示为“在线 · 有线直连”的问题。
- **全监控页统一实时自动刷新（零打断表单输入与弹窗操作）**：
  - 新增统一 `createAutoRefresh` 控制器与可点击 `实时 Xs / 已暂停` 状态胶囊，自动接入 **终端列表（5s）、活跃连接（5s）、系统日志/内核/进程（5s）、光口遥测（6s，仅局部刷新光路 Hero 不碰认证表单）、智能流控 8 队列（6s，仅局部刷新硬件计数不碰表单）、实时应用分布（6s）、逻辑接口与多线状态（8s，自动避开表单页）、Mesh 拓扑（8s，配对倒计时或编辑设置时自动暂停）、FTTR 光网（8s）与流量统计趋势（10s）**；页面切后台、打开弹窗/抽屉或输入框聚焦时自动暂停，切换路由彻底回收零定时器泄漏。

### v5.0（`seq=500`）
- **FTTR / EasyMesh 从光猫 5 标签居中大弹窗全控台（零从猫刷机，原生 G.988 OMCI + IEEE 1905.1 全量硬控）**：
  - 统一打通 **Mesh 拓扑** 与 **FTTR 下联光口** 两个入口，升级为宽屏居中大弹窗（5 标签一字排开、4 列光路 KPI + 双栏资产/限速布局、确认弹窗层级独立防覆盖）；
  - **概览与光路**：实测收发光功率刻度条、硬件/双区固件/OMCC/GEM 资产信息、房间分组标签、单从猫上下行速率限制（OMCI ME 280 + DBA）与实时 OMCI 硬件告警拉取，诚实标示主光口未采样突发回光（不再展示虚假 `-40.00 dBm`）；
  - **射频与无线**：双频并列实时信道/频宽/发射功率/信道利用率监控、EasyMesh 信道偏好查询（`0x8004/0x8005`）、远程信道/频宽/功率下发（`0x8006/0x8007`）、漫游与上报策略下发（`0x8003`），以及 Mesh 页面新增 ZTE ACD 扩展同步（访客/IoT/隐藏 SSID、MAC ACL、Beacon 间隔、最大跳数与分频功率）；
  - **LAN 网口逐口管理**：实机验证逐口 OMCI ME 11 锁定/解锁、速率双工强制、VLAN 绑定与 RX/TX/CRC 计数器；
  - **终端与漫游**：从光猫下挂终端 IP/名称/信号/速率展示、目标 BSSID 漫游引导（`0x8014`）与粘滞终端临时拒连/解禁（`0x8016`）；
  - **协议与 MIB 诊断**：在线全量 OMCI MIB 浏览器（只读 `mib_upload_ro` + 中兴私有 ME 筛选与中文名映射，实机 G2760 完整检视 538 条 ME）与 `zmeshd` 1905.1 / ZTE `0x0B` 实时报文环形抓取（自动限流周期 `0x800e` 防挤出关键协商帧）。
- **底层守护进程与 OLT 兼容性全面升级**：
  - **`zte-fttrd r22`**：补齐 7 项 G.988 OMCI 控制原语（`omci_reboot`、`mib_reset`、`mib_upload_ro`、`uni_admin`、`uni_config`、`onu_rate_limit`、`refresh_alarms`）与 `ubus call zte.fttr mib_dump`，常规信息日志降级为 `daemon.info`（零 `daemon.err` 误报）；
  - **`zmesh r16`**：实现 EasyMesh R1/R2 完整控制编解码、单播 `wireless_sync` Renew、1 跳 `parent_mac` 回填、EHT/Wi-Fi 7 能力识别与 32 槽诊断帧环形缓冲区；
  - **`zte-pond` 上行 OLT OMCI 兼容升级**：修正 ME `425` 与 `426` 类号误映射，补齐 ME `292`、ME `344`/`345` 缺失属性与华为 OLT 单例 ME `350`/`373`，并从 ME `287`/MIB Upload 过滤厂商扩展 ME，实机 `Get miss` 报错由 495 条清零为 **0**。
- **全站静态资源零缓存错乱升级与全页实测打磨**：
  - 构建期为全部 78 处相对 ESM `import` 自动注入内容哈希 `?v=<hash>`，`ferro-apid` 实现弱 `ETag` + `If-None-Match`（`304`）与分级 `Cache-Control`（`no-cache` / `immutable`），升级固件后浏览器无需再手工 `Ctrl+F5`；
  - 补齐 `clients` 实时终端上下行速率计算（`ClientRateTracker`）与从光猫 `FTTR 从光猫` 专属标识；修复 `netports` 空接口 `"-1"` 显示、概览 MLO `0/xxxM` 残留与系统服务页实时 `运行中` 状态标示；修复登录页深浅色对比度。

### v4.6.5（`seq=465`）
- **修复纯 IPv6 远端 IPsec-GW 开机抢跑与多前缀选源问题（`ferro-ipsec-gw r7`）**：
  - `sanitize_stale_local_addrs` 针对纯 IPv6 远端（如中国电信 `pppoe-wan` `/64` + `br-lan` `/60` 并存场景）自动将 `local_addrs` 精准绑定到 `$CFG_WAN_DEV` 当前有效全局单播 IPv6（不再盲改 `%any` 或误选 `br-lan` 地址），双栈过期地址也优先回填 WAN IPv6；
  - `cmd_boot` 在 `wan6` 尚未就绪时暂缓发起 IKE（避免抢跑卡死 `::[500]` 重传 165 秒），`wan6` 就绪后若 `IKE_SA` 未 `ESTABLISHED` 或源地址已过期则先 `terminate` 旧 SA 再重连，已匹配则零干扰跳过。

### v4.6.4（`seq=464`）
- **T0 修复：FTTR 页面开启超时自杀（`zte-fttrd r21`）与恢复插件日志刷屏**：
  - 修复 `zte-fttrd.init` 的 `fttr_pid_is_zte_fttrd()` 匹配自身脚本 `comm=zte-fttrd` 导致 `restart` 等待 25 秒超时自杀的 T0 故障，改用排除 `$$` 并校验 `/proc/$pid/exe`，重启耗时降至 <1 秒，实机验证 ZXEN G2760 秒级完成 `OMCI_SYNCED`；
  - 移除一次性恢复脚本 `restore-user-packages` 上的 `procd respawn`，消除正常退出后 `crash loop` 刷屏。
- **T0 修复：ZMesh 默认 `role=auto` 纳管失效、L2 1905.1 一键纳管与节点 IP / 网口状态展示（`zmesh r15`）**：
  - 修复 `zmeshd` 中 7 处严格判断 `ZMESH_ROLE_CONTROLLER` 导致默认 `role=auto` 禁用 1905.1/WSC M1-M2 与漫游引导的问题，实现 L2 `zte_oem` / `easymesh` 一键入网与 `AP_AUTOCFG_RENEW` 凭据同步（实机 G2760 双频 M1/M2 与无线漫游全通，FTTR 实测 UL 1.14 Gbps / DL 1.07 Gbps）；
  - Mesh 拓扑接口自动通过 `/proc/net/arp` + `/tmp/dhcp.leases` 回填节点管理 IP，并通过 `zte.fttr` OMCI 回填 FTTR 从光猫 UNI 口（含本机主路由 LAN 口）链路与速率状态，详情抽屉以徽章形式直观展示每口速率。
- **Issue #43 全面修复（DHCP / DDNS / Avahi / `firewall4 r6` / 应用识别）**：
  - **终端管理**：修复 `static_bind` 未填名称时写入字面量 `"host"` 污染 12h 租约的 bug，`unbind_static` 同步清理已删静态名或遗留 `"host"`；
  - **DDNS / DDNSTO**：启用前强制校验必填字段（DDNSTO 无 Token 不可保存 `enabled=true`，清空 Token 自动关停；传统 DDNS 启用校验 `service_name` 与 `domain`）；
  - **服务联动**：Web 启用/启动 `avahi-daemon` 时自动联动启用并等待 `dbus` 就绪；
  - **日志降噪（`firewall4 r6`）**：清理未装 Docker 设备的 `docker_nat` 及其不支持的 `extra` 选项，静默 `fw4.uc` 非错误 `Automatically including` stderr 提示；
  - **应用识别**：`GET /api/traffic/apps` 的 `overrides[]` 补齐 `app_name`。

### v4.6.3（`seq=463`）
- **T0 热修：修复 `firewall4` 误杀 `zte-mld0` 导致 Wi-Fi 7 MLO 无法进入 NPU 硬件流表卸载（`firewall4 r5`）**：
  - 修复 `fw4.uc` 的 `is_tun_tap_device()` / `is_tunnel_device()` 中 `/^(tun|tap|zt)/` 正则（原用于过滤 ZeroTier `zt*` TUN 接口）错误匹配 `zte-mld0` 并将其踢出 `flowtable ft` 的严重问题；
  - 豁免 `^zte-`（同时保留内核 `/sys/class/net/<dev>/tun_flags` 真实 TUN 检测），实机验证 `zte-mld0` 自动纳入 `flowtable ft`，MLO 无线流即时进入 NPU 硬件流表与 WOE 卸载（`hw_flows`、`conntrack_hw` 恢复正常增长，稳态 CPU 95% idle）。
- **消除首次打开 Web 后台时的双核 CPU 瞬时打满**：
  - `ferro-apid` 的 `cached_string()` 升级为按缓存槽位真 Singleflight（并发首屏 REST + SSE 共享一次采集，消除 3× 惊群），`npu_status` 内置 `nft`（30s，修改开关时立刻失效）与 `iw`/`hostapd_cli`（15s）进程内缓存；
  - `ferro-web` 合并首屏重复 `/api/overview` 请求并错峰发起 FTTR、客户端补拉、4 路延迟雷达 `ping` 与 OTA 在线探测，大幅降低双核 Cortex-A53 首屏峰值开销。
- **修复保留配置升级后用户自装软件源插件丢失（`sysupgrade` + `restore-user-packages`）**：
  - `sysupgrade` 在备份阶段强制排除旧的 `installed_packages.txt` 与 `restore-user-packages.done`/`.failed`（防止旧清单覆盖新清单或旧 `.done` 导致跳过恢复），改为直接对比 `/lib/apk/db/installed` 与 `/rom/lib/apk/db/installed` 并同步记录 `/etc/apk/world` 顶层用户包（`user_world_packages.txt`）；
  - `restore-user-packages` 跳过已进 ROM 的包、增强多节点连通性探测与 `apk update`/`apk add` 失败重试及日志落盘，并将 `procd` 重试收敛为有限次数防离线 `.apk` 无限循环重试。

### v4.6.2（`seq=462`）
- **控制面大幅减负：彻底移除 `zwrt-txcfg` 双轨中间层与 10 个已退役旧 crate（净删 5.8 万行）**：
  - 移除 `/etc/zwrt/config.toml` 影子配置层，`ferro-apid` 与 `ferro-web` 全面直连 OpenWrt 原生 `/etc/config/*`（UCI）、原生 `.tar.gz` 备份/恢复、内存脱敏只读 UCI 摘要以及原生 `ferro-net-tx` 防断网回滚（彻底解决备份页与真实 UCI 脱节，Issue #41）。
- **Wi-Fi 7 MLO 信号显示与硬件卸载吞吐全面优化（`Linux 7.3.10 r31` + `mt76 r23` + `wifi-scripts r6`）**：
  - 修复 Wi-Fi 7 MLO 终端信号强度缺失（`NL80211_STA_INFO_ACK_SIGNAL_AVG`/`ACK_SIGNAL` 回退链路并消除缺失 RX 速率时的 `0/xxxM` 误显）；
  - 放行仅静态声明 EMLSR/EMLMR 能力的 MLO 终端进入硬件 WOE，并移除非 TCF 机型（17N6/256M）WOE 速率刷新门禁；
  - 新增内核补丁 `760`：合并 IDM egress `wifi_sta_lock`、MLD 动态 vport 扩至 23（2.4G 上限 8）、同 MAC 就地更新 ZCAM（MBB）免全表 NPU `topology_reset`、惰性读取 `CPU_DMAD_RD`；`zte-lowlat` 冷启动等待 `zte-mld0` 入桥再重载 `fw4`，并按硬件能力位启用 EHT Beamforming。
- **ZMesh 拓扑发现、WDS 4addr 桥接与客户端统计对齐（`zmesh r14` + `hostapd r12`）**：
  - 修复 ASCII RUID 频段推断、2.4G HE80 误判、多 BSSID 指标聚合、非发现 CMDU 误建节点与 ghost 节点保护；
  - 新增 `hostapd` 补丁 `808`（压缩超 15 字符 `phy0.0-ap0.staNN` WDS 接口名并在建口失败时清除 `WLAN_STA_WDS`）与 `809`（Wi-Fi 6 中继 RSNXE 兼容且保留 SAE H2E/PK 防降级保护），`multi_ap` 回程自动启用 `wds_sta=1`；统一概览页与终端列表在线数/频段口径。
- **FTTR 状态/控制对齐与 17N6 专用 `preinit` 用户态 JFFS2 校准（`zte-fttrd r20`）**：
  - 区分 FTTR 停止服务与仅关激光、统一 UCI `enabled` 大小写解析与操作后遥测校验；
  - 17N6 切换独立 `g100p-17n6-eeprom.bin` 并在 `preinit` 阶段以用户态 JFFS2 解析器提取 `caldata` + `paramtag` 原厂 Wi-Fi MAC，消除启动期 ENOENT 与内核 JFFS2 CRC 告警。

### v4.6.1（`seq=461`）
- **根治 `dnsmasq` `nftset` × 大型 GeoIP 表高 CPU 飙升（`nftables-json 1.1.6-r4`）**：
  - 修复 `nftables 1.1.6` `src/cache.c` 在 `add/delete element` 时置位 `NFT_CACHE_SETELEM_MAYBE` 却未过滤目标集合/表导致每次写单个 IP 都跨表全量 dump 所有 interval 集合（如 `ipsec_gw` / 代理的 `china_ip`/`china_ip6` 13,512 端点）的问题；
  - 实机对照：`nft -d netlink` 拉取从 `14,217 行` 降至 `34 行`（**-99.76%**），`dnsmasq` 连续解析 10 个高频 SQM `nftset` 域名耗时从约 `10 s` 降至 `140 ms`（提速 **~70×**），稳态 CPU 保持 **97% idle**，区间 `auto-merge` 与局部删段回归 0 问题。

### v4.6（`seq=460`）
- **G100P PON 多拨纯网页支持**：放行 `pon`、`pon.<1..4094>` 与在用以太网 WAN 作为 `macvlan`（`bridge` / `vepa` / `private`）父设备，同时拦截已被 `br-wan-bridge` 接管的 `pon*` 与可能抢断现有 WAN RX 的 `passthru` 模式，并继续保护 `pon` 本体不可删改。
- **通用软件商店自装扩展展示与托管**：解析 OpenWrt 25.12 APK 文件归属与 `/rom` 差集，所有搜源/直装应用自动显示在商店「已安装 / 自装扩展」卡片中；补齐精选包跳转路由，并为带 `init.d` 服务、配置文件或监听端口的任意非核心应用提供统一管理弹窗（启停、开机自启、自动探测 WebUI 端口一键打开、多文件在线编辑保存与日志，含 `provides` 去重及核心服务/凭据/符号链接防护）。
- **IPTV IPoE 全协议拨号与认证网页闭环**：完整开放 `zte-iptv-ctl` 内置的 6 种认证/拨号模式（免认证 IPoE、Option 60 文本/Hex、动态账号密码 Option 60 含 `plain`/`md5`/`tlv_md5` 模板、PPPoE 与静态 IP）、机顶盒 MAC 克隆、桥接同时路由器拨号（`bridge_router_ipoe`）、Option 12/55/61/121 高级 DHCP 选项、实时拨号状态与一键重拨。
- **`dnsmasq` `procd-ujail` 根因修复（`dnsmasq r2`）**：自动向 `ujail` 挂载并加载 `/etc/dnsmasq.d` 与 `/tmp/dnsmasq.d`，彻底打通 SQM 314 条 `nftset` 规则、爱快 L7 应用控制、多线策略路由与 IPsec-GW 分流 DNS 共存。
- **全站 9 域稳定性与安全专项修复（40 项审计 + 多轮独立对抗复审 0 P0）**：
  - **IPsec 硬件网关（`ferro-ipsec-gw r6`）**：默认 `local_addrs = %any` 并在启停锁内清洗全部 `*.conf` 中失效的动态 IPv6，热插拔兼容 `ifup` + `ifupdate`，`ipsec_gw.nft` 去除重叠 CIDR 并将 `reject` 迁移至合法 `forward` 链；
  - **FTTR 与 Mesh 安全（`zte-fttrd r19`、`zte-miniolt r6`、`zmesh r13`）**：修复激光开关/回滚 lease 硬保护、`zte-miniolt` 稳定 `.flock` 防双主竞态、Agent 拒绝 `zmesh.sync` 写操作、仅退出活跃 prplMesh Agent 时恢复 LAN DHCP；
  - **网络、防火墙、QoS 与系统**：修复 FullCone `'2'` 保活、DMZ 排序与 SSH 公钥防锁死、匿名 `@host`/`@route` 索引偏移 `409` 防误删、`client_limits` 硬件优先持久化、`parse_weekdays_mask` 连字符范围、Heyang NAND 统一 fail-safe 守卫、`keep.d/ferroos` 精确配置白名单（排除 20MB+ GeoIP/缓存避免备份超 8 MiB 限制）与 OTA 刷写并发锁。

### v4.5（`seq=450`）
- **Wi-Fi 7 MLO 与 ZMesh 本地共存根因修复（`zmeshd r12` + `10-bridge-fdb.sh`）**：
  - 去重 MLD 链路 socket 并正确解析 `mld_addr`，消除双链路 Wi-Fi 7 终端误判 `reactive_roam` 与 `DEAUTHENTICATE reason=3` 踢人循环，同时保持对中兴原厂 EasyMesh 组网的兼容。
- **上游 ZMesh / FTTR 全量同步（`zmesh-agent r7`、`zte-fttrd r18`）**：
  - 合入 `#426` ZTE OEM ACD + ABI v2、`#454` 原厂 EasyMesh BSSID 修复、`#447` Renew 重试与 `#449` 局部 `refresh_fttr`。
- **上游内核 `Linux 7.3.10 r30`（`7de14a2cae`）与 Rust 控制面联动**：
  - **ZFP4 NPU TUN/TPROXY 硬件卸载**：`ioctl 0x0e` + `SDT 0x4e` 端口位图，并在 `ferro-apid` 中补齐代理/IPsec 互锁（`npu_tun.rs`）；
  - **BTTL SEC 与 NIC SG/GSO 加速**：0-IRQ 共享队列、`spin_us=150` 默认安全加速，以及有线/PON/网桥全端口 NIC SG/GSO。
- **上游 PON `#455`/`#456` 与 Rust EPON CTC `ResetONU` `#451`**：
  - 完善 GPON 禁用序列号处理与残留 GEM 清理防幽灵流，补齐 Rust `epon_oam` CTC `ResetONU`。
- **上游 SQM `#433` Rust 移植（`sqm-npu-policy r31`）**：
  - `zte-sqm-ctl` / `zte-sqm-engine` 补齐 PPPoE 物理 WAN 解析、8 队列 autorate 与迟滞回写。

### v4.4（`seq=440`）
- **零功能裁剪内核内存优化（Phase 1，`Linux 7.3.10 r29`）**：
  - 修复硬件 IPsec 驱动延迟 bounce pool 槽位追踪与空闲回收逻辑（`259-crypto-zx279133-ipsec-lazy-bpool.patch`），防止异常/重复释放导致池位泄漏；
  - 保留内核 `CONFIG_DEBUG_INFO_BTF=y`，关闭冗余 `CONFIG_DEBUG_INFO_BTF_MODULES`（发布门禁校验全部 shipped `kmod-*.apk` 不再携带分离 `.BTF` 段）；
  - 按 ZX279133 实际规格收紧 `CONFIG_NR_CPUS=4`，关闭无关 `CONFIG_NUMA` / `NUMA_BALANCING` / `NUMA_MIGRATION` / `NUMA_MEMBLKS` / `OF_NUMA` / `GENERIC_ARCH_NUMA`；
  - `cifs` / `netfs` / `ntfs3` 改为按需加载模块（`=m` 且在 G100 机型取消开机 `AUTOLOAD`，挂载时由依赖或 `mount.ntfs` 拉起）；
  - 默认 ZRAM 压缩算法切为 `lz4`（保留 `lzo` / `lz4` / `zstd` 全部后端可供切换）。
- **修复 PON 页光模块 DDM 检测显示（Issue #39）**：
  - 修复 `ferro-apid` 的 `parse_ponctl_output` `"Optical "` 分支误匹配 `Optical L2 Bridge` 行导致 `bosa_model` 被覆盖及 `rx_dbm` / `tx_dbm` / `bias_ma` / `temp_c` / `voltage_v` 全量清零的问题；现在仅在冒号后以 `RX=` 开头时更新 DDM 读数，跳过 `Optical L2 Bridge` 行，并补齐多型号、`DDM=` 状态行及非有限数值边界回归单测。
- **设备与端口完整增删改（CRUD）+ 90s 防断网回滚**：
  - 新增网络设备与端口完整 CRUD API 与前端管理交互，配套拓扑安全护栏与管理桥修改 **90 秒未确认自动回滚**（`pending_confirm` / `rollback_timeout_s=90` / `rollback_tx`）。
- **Wi-Fi 7 MLO 稳定化与 `sae-compat`（RSN Override 2）兼容加密全栈支持**：
  - 打通 `ferro-apid`、`wifi7` 引擎、`zmesh` / `zmesh-agent` 与 `ferro-web` 对 MLO **`sae-compat`**（WPA2/WPA3 兼容加密，`ieee80211w=0` / `gcmp256=1` / `sae_ext_key=1`）的全栈支持与校验，强化 MLO 开关原子状态机与回归测试覆盖（含 `test_zmesh_roam_m5.c`）。
- **后端领域模块化重构**：
  - 将 `ferro-apid` 中原单体大文件（`app_store.rs`、`domains_net.rs`、`domains_ops.rs`、`live_hw.rs`、`setup_wizard.rs`、`zmesh.rs`）及 `zte-sqm-helpers/src/wifi7/engine.rs` 按业务域拆分为清晰子模块并抽离 `infra/` 公共层，同步更新 [OpenAPI 文档](docs/ferroos/api/openapi.yaml)。

### v4.3（`seq=430`）
- **统一双固件 + 动态闪存 / 内存无上限自动识别**：
  - 全系收敛为 **`FerroOS-G100-17N3-4.3.bin`** 与 **`FerroOS-G100-17N6-4.3.bin`** 两款固件（移除冗余 `-sysupgrade` 后缀与 256M/512M 独立构建）；
  - **动态 SPI-NAND 闪存扩展**（`192` 补丁）：内核探针自动识别 `256 MiB / 512 MiB / 1 GiB / 2 GiB+` 闪存及 `128K / 256K / 512K` PEB，坏块跳过扫描 FIT 魔数自动区分 256M/512M U-Boot 基址，按 64 位公式动态扩展 `ubi` 容量并保留末尾只读 `reserved` 与禾扬 `HYF2GQ4UTACAE`（`01:25:01:25`）只读保护；
  - **动态 DDR 内存与 EL3 `secmon` 保护**（`211` 补丁）：适配 Linux `7.3.10` `reserved_mem_ops.node_fixup`，在 `paging_init()` 前动态识别 `512 MiB / 1 GiB / 2 GiB / 4 GiB+` 物理内存并精准 `nomap+reserve` 顶端 576 KiB EL3 安全监控窗口；用户态按实际 `MemTotal` 动态缩放 `nf_conntrack_max`、`zram` 与 OTA 内存护栏。
- **光猫桥接模式 NPU 无标签 L2 硬解自动开启与诚实诊断**：
  - 切换为无 VLAN 裸 `pon` 光猫桥接（`wan_mode`）、开机恢复（`ferro-apid` init，支持 `network.wan_bridge.l2br_untagged=0` 退出）及「一键满速优化」时自动开启 `l2br_epon_untagged=Y` 与 `l2br_gpon_untagged=Y`，立即激活 NPU D-13u 无标签硬件直通（解决 10G-EPON 裸桥接退回 CPU 软桥、750M 单核跑满的问题）；
  - `offload_receipt` 与「一键满速优化」体检新增 `/sys/kernel/debug/zx279133-l2br` 解析：纯桥接命中硬件 L2 槽位时按 L2 硬件桥正常判绿，不再因无 NAT 流误报 `Degraded`；命中 `reject reason=pon_omci_unmapped` 时直接给出开启提示；`zte-pon-mgr status` 明确标注 `pon_ppu_armed` / `pon_bridges` 口径。
- **上游 `fxfall/ZWRT` 核心特性合入**：
  - **SQM-NPU v6.1**：补齐 `qos_v6` 硬件队列、`/proc/net/nf_sqm_learn` 交互流学习、SSCH 下行整形与 `balanced` 均衡模式 `strict_mask=0` 对齐；
  - **PON OMCI 远端重启（#427）与 FTTR 增强（#422/#424）**：按会话快照严守 fail-closed 远端重启安全门禁，补齐 FTTR 热插拔事件与 `SDT 0x0c` 硬件路径加固。
- **Issue #36 与 ZMesh 深度加固（6 轮独立对抗审计 0 P0 收口）**：
  - 彻底修复 `ucode` `sync-local-wifi.uc` 锁环境 `fs.last_error` 污染与原子写回校验；严禁空/占位 SSID（`ZMesh`/`ZWRT`）同步覆写无线配置，补齐双频拆频 `passphrase_5g` 原子成对同步与清理；全面收敛 `ferro-apid`、`zmeshd` 与 `zte-ota` 升级凭据边界。

### v4.2.2（`seq=422`）
- **正式解锁 `G100P-17N6` 下联 FTTR 全链路（全系三板支持，默认关光）**：
  - 核对原厂 `G100P-17N6` 备份驱动与 `parameter tags` 5744B `bob_ux3326s.bin`（CRC32 一致）并经 N6 实机 `GPIO6` + `I2C-1 @0x60` 探针确认后，移除 `zx279133-zte-g100p-17n6.dts` 的 `G100_NO_FTTR` 宏及 `zte-npu-ctl` / `zwrt-olt` / `zte-miniolt` / `zte-fttrd` 多处静态拦截，全系统一按运行态 DTB `zte,companion-fttr` 门控；FTTR 页面在不支持机型上亦保留只读 OLT 诊断摘要。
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

已是单 UBI 分区布局的 `v2.2.x` / `v3.x` / `v4.x` 设备均可升级至 **`v5.0`**：
- **`v4.0.7+`（含 `v4.3` – `v4.6.5`）**：直接在首页更新弹窗或 **「系统设置 → 常规与固件」** 点击 **「一键下载并升级」**（256M 旧设备将自动经 OTA 桥接包平滑升入统一 `17N3` 架构）；
- **`v4.0.0–v4.0.6`**：因早期版本 Web 页尚未内置一键在线升级按钮，请在「常规与固件 → 手动上传固件刷写」上传对应板型 `.bin`（旧 256M 设备选 `FerroOS-G100-17N3-5.0-256M-ota-bridge.bin`），或 SSH 执行 `zte-ota check --force && zte-ota download && zte-ota apply --keep-config`；
- **`v3.x`（LuCI 版）**：在 LuCI 首页 OTA 或固件升级页上传对应 `.bin`。

升级前建议先导出配置备份，并核对 [SHA-256][sums]。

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

- **内核模块与可选官方插件源**：[v5.0.10 签名软件源][kmods] 仅用于匹配的固件构建（`Linux 7.3.10 r31`，内置签名 `kmod-*`、`ddnsto`、`prplmesh`、`prplmesh-helper`、`libstdcpp6`、`kmod-fs-btrfs` 等）。旧版设备请保留原软件源，不要混装内核模块。
- **OTA**：[更新清单][ota]与[签名][ota-sig]沿用固定地址（同时提供 `ota.heroicus.cn` 镜像加速）。两款统一固件共用[构建流程](.github/workflows/build-istoreos-g100s.yml)，分别提供软件包清单：[17N3][n3-pkgs] · [17N6][n6-pkgs]。
- **技术交流**：QQ 群 **`828206147`**（纯技术交流、配置分享与问题反馈，非商业社区）。

项目基于 [OpenWrt](https://openwrt.org/)、[iStoreOS](https://github.com/istoreos/istoreos) 和 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002)、[mayipashu](https://github.com/mayipashu)、[568379030](https://github.com/568379030) 等社区贡献者对平台、FTTR、物理 WAN 与 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循各自许可。

[release]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v5.0.10
[v331]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v3.3.1
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/SHA256SUMS.txt
[n3-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/FerroOS-G100-17N3-5.0.10.bin
[n3-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/FerroOS-G100-17N3-5.0.10-transit.itb
[n3-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/FerroOS-G100-17N3-5.0.10.manifest
[n6-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/FerroOS-G100-17N6-5.0.10-transit.itb
[n6-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/FerroOS-G100-17N6-5.0.10.bin
[n6-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v5.0.10/FerroOS-G100-17N6-5.0.10.manifest
[kmods]: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v5.0.10/packages.adb
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
