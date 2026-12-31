# FerroOS 6.1.5 · 铁核旗舰版

[![稳定版 6.1.5](https://img.shields.io/badge/FerroOS-6.1.5-0759c7)][release] ![稳定通道序号 615](https://img.shields.io/badge/OTA-615-087d72) [![Linux 7.3.10](https://img.shields.io/badge/Linux-7.3.10-273b52)][kmods] [![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-007da5)](https://openwrt.org/) [![GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-536175)](COPYING)

面向中兴 ZTE ZXEN **G100S-17N3、G100P-17N3、G100P-17N6** 的开源全栈 **C + Rust** 10G 光猫路由系统，把光纤接入、Wi-Fi 7、FTTR 和硬件转发放进同一个 Web 工作台。

**[下载固件][release]** · [SHA-256 校验][sums] · [安装与迁移](docs/INSTALL_GUIDE_ZH.md) · [256M 专页](docs/G100P_256M_PORT_ZH.md) · [常见问题](docs/FAQ_TROUBLESHOOTING_ZH.md) · [历次发布](https://github.com/Heroicus/ZWRT-G100S-17N3/releases)

> **已有 FerroOS？** 优先在「系统设置 → 常规与固件」检查更新。**仍在原厂系统？** 先看下方机型表和迁移指南，不要把日常升级包写进原厂分区。

## 6.1.5 核心亮点

| 功能 | 本版变化 | 在哪里查看 |
| :-- | :-- | :-- |
| **Wi-Fi 7 双向 WOE RX → NPU 全硬件卸载（`D-16c`）** | 打通 MT7993 HW RRO 3.1 → ZX279133 WOE0 RX → NPU `D-16c` → PON 全双向硬件直通（300 Mbps 无线下载整机 CPU 仅 ~8.6%，直连上传 99.6% 硬件零拷贝卸载）；修复 L1 SER TCF 围栏与 `rmmod` 卸载排空、双链 MLO 断连/重协商竞态、MLO 5G 子口 TUN XDP 旁路、多段 trap 尾丢包、Mesh 漫游误清表与 MLD 信号/流量统计精度。 | 网络总览、流控与加速 |
| **iPhone 16 PM MLO 根治与全协议加密对齐原厂** | 彻底移除强制下发的 `GCMP-256`、`SAE-EXT-KEY` 与非支持硬件的 `beacon_prot=1`（修正 `NL80211_EXT_FEATURE_BEACON_PROTECTION=42`），根治 iOS 18 / iPhone 16 Pro Max 开启 MLO 后 4-way 握手超时拒连；MLO 支持 `sae-mixed`（默认）、`sae`、`sae-compat`、`owe` 四种加密协议并同步 ZMesh/FTTR 从猫；旧版保留配置 OTA 升级自动一键自愈且保持快照备份完整。 | 无线与 Wi-Fi 7、FTTR |
| **开机 Wi-Fi 联网门禁** | 冷启动阶段暂缓广播 Wi-Fi，待全部系统服务就绪且路由 WAN 连通后自动释放；离线或旁路由场景按超时与安全兜底放行，避免终端连上无网热区。 | 系统设置、无线日志 |
| **网络总览分核主频** | CPU 圆环下方直接展示每个核心的实时占用率与运行主频，免点击弹窗即可查看双核/多核调度与调频状态。 | 网络总览 |
| **FTTR 32 从猫与漫游互通** | FTTR 在线管理容量扩容至 32 台从猫；优化 ZMesh 与 `usteer` 跨厂漫游参数，合入上游 ZWRT 光口与 EPON 兼容性更新。 | 光猫与 FTTR、无线漫游 |
| **NPU、直连旁路与环形工作台** | 延续 ZCAM 流表、BTTL IPsec 硬件加速、TPROXY 直连硬件旁路、DNS 极速缓存与液态玻璃环形工作台。 | 流控与加速、安全与代理 |

在 **512 MiB** 机型上，约 **107 MiB** 由 NPU 与 48 MiB WOE 硬件引擎独占，Linux 可见约 **373 MiB**，其余为内核等系统开销。可用内存是可见内存的一部分，随负载变化。各机型按实际检测值显示。

### NPU：从策略分流到显式流表

| 层级 | 接口 | 工作方式 |
| :-- | :-- | :-- |
| L1 · 策略 | TPROXY / `fw4` | `DIRECT` 流量通过 `0x0200` 标记进入 ZCAM 硬件旁路；`flow_offloading_xfrm` 可选，默认关闭。 |
| L2 · 隧道 | TUN / XDP | 挂载 XDP 程序时保留软件回退路径，避免硬件旁路跳过程序处理。 |
| L3 · 流表 | `/dev/zx279133-ctl` | 通过 `0x0f FLOW_OP` 或 `npu-qos flow` 管理双向流、句柄和租期。 |

## 选对镜像

先核对铭牌和系统报告的板型，再看闪存型号。**17N3 与 17N6 不可互刷**，即使容量和兼容版本相同。下表中的容量指闪存，不是运行内存。

| 机型与系统标识 | 日常升级 | 首次迁移与恢复 |
| :-- | :-- | :-- |
| **G100S-17N3**（512 MiB）及已统一布局的 **G100P-17N3**（256 MiB）<br>`zte,g100s-17n3` · 兼容 2.0 | [17N3 固件 .bin][n3-bin] · [软件清单][n3-pkgs] | [17N3 内存启动 .itb][n3-ram] · [512M 指南](docs/INSTALL_GUIDE_ZH.md) · [256M 指南](docs/G100P_256M_PORT_ZH.md) |
| **G100P-17N6**（512 MiB）<br>`zte,g100p-17n6` · 兼容 2.0 | [17N6 固件 .bin][n6-bin] · [软件清单][n6-pkgs] | [17N6 内存启动 .itb][n6-ram] · [17N6 指南](docs/INSTALL_GUIDE_ZH.md#n6-transit) |
| **旧布局 G100P-17N3**（256 MiB）<br>`zte,g100p-17n3-256m` · 兼容 1.0 | 仅用于旧布局过渡：[256M OTA 桥接包][bridge]，优先让 OTA 自动匹配 | 不用于原厂迁移；过渡后按系统报告的统一 17N3 板型升级。 |

> [!WARNING]
> **256M 先确认闪存。** Winbond W25N02GV（`ef,aa,22`）按专用指南操作。禾扬 HYF2GQ4UTACAE（`01,25,01,25`）默认保持只读保护；完成整片原厂备份并校验后，需在电脑端显式设置 `G100P_HYF_WRITE=1` 才允许阶段一/二写入。型号不明或未完成备份校验时先停止迁移。

### 从原厂迁移

1. 按对应指南备份原厂分区和配置，确认串口恢复与有线管理可用。指南中保留了历史文件名，下载以本版机型表为准。
2. 从**同一次发布**取得对应的 `.bin`、`-transit.itb`、迁移工具和校验清单。17N3 的 512M、256M 分别使用 `g100s-migrate-464m.sh`、`g100p-migrate-256m.sh`；17N6 使用 `g100p-17n6-migrate.sh` 和配套 Python 工具。
3. 在电脑上核对 [SHA-256][sums]，用相应脚本的 `--check --dir <发布文件目录>` 离线检查。**过渡 .itb 只用于内存启动，不能上传到升级页面。** 分区或板型检查未通过时不要强刷。

全新安装后，17N3 默认访问 `http://192.168.100.1/`，17N6 默认访问 `http://192.168.1.1/`。保留配置升级沿用原管理地址，根路径自动进入 `/ferro/`。

### 在线升级与软件源

1. 先导出配置，单独备份自装应用数据，确认供电稳定。
2. 在「系统设置 → 常规与固件」检查更新，核对目标版本、板型及保留配置选项，再下载升级。重启后检查版本、网络、无线和应用状态。
3. 本版稳定通道为 **`6.1.5` / `seq=615`**。客户端检查[更新清单][ota]、[清单签名][ota-sig]、镜像签名与防降级序号。离线升级只上传对应板型的 `.bin`。
4. 安装内核模块时使用[本版签名软件源][kmods]。内核版本相同也要核对构建 ABI，勿混装其他版本的模块或强行忽略依赖。

### 常用命令

```sh
cat /tmp/sysinfo/board_name
cat /etc/zwrt_version /etc/zwrt_sequence /etc/zwrt_build
zte-ota status
zte-ota check --force
npu-qos flow --help
```

命令行升级时，确认清单匹配并已备份后执行 `zte-ota download`，再用 `zte-ota verify` 验证；最后执行 `zte-ota apply --keep-config` 会刷写并重启。

## 安全与支持

- 社区独立维护，免费提供；与中兴通讯、中兴微电子及运营商无隶属或合作关系。请勿商业预刷、打包售卖或收费代刷。
- 仅在自有或获授权的设备上操作。管理页面限可信网络访问，首次使用请设置独立的管理凭据。反馈时仅提供脱敏日志，勿公开设备标识、认证信息、备份或原始抓包。
- 本项目聚焦光接入、路由和无线功能，不支持模拟电话口（FXS / VoIP / RJ11）。技术交流 QQ 群：`828206147`。

## 开源源码核心目录与文档索引

| 主题 | 源码与文档 |
| --- | --- |
| 新手与排障 | **[常见问题与排障速查](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [512M 安装与升级指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · **[内置硬件加速 IPsec 网关教程](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md)** |
| 平台与硬件 | [设备树与内核](target/linux/zte/) · [多平台支持矩阵](docs/SUPPORTED_DEVICES.md) · [天邑 TYFZA1 适配](docs/boards/tyfza1.md) · [硬件档案](docs/HARDWARE_ROADMAP_ZH.md) · [01 NPU、流控与调频](docs/architecture/01-zx279133-npu-sqm-cpufreq.md) · [IPsec SEC 硬件加速指南](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md) |
| 无线与漫游 | [mt76 驱动](package/kernel/mt76/) · [Wi-Fi 7 开关](docs/WIFI7_SWITCHES_ZH.md) · [MLO 与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md) · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [02 无线卸载](docs/architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) · [04 FTTR 漫游](docs/architecture/04-fttr-roaming.md) |
| 光口与控制面 | [Rust 核心 (`ferro-apid` / `zte-core`)](package/zte/zte-rs/) · [原生前端 (`ferro-web`)](package/zte/ferro-web/) · [光猫功能验证](docs/PON_VALIDATION_ZH.md) · [03 Mini-OLT 与 10G-EPON](docs/architecture/03-zx279201-miniolt-and-10gepon.md) · [05 历史 LuCI 入口](docs/architecture/05-luci-single-entry-and-quickstart-card.md) · [09 多拨与页面审计](docs/architecture/09-multidial-and-ui-audit-zh.md) · [10 FTTR 发布报告](docs/architecture/10-fttr-zx279201-gm232-release-zh.md) · [11 上行 BWmap 授权](docs/architecture/11-upstream-bwmap-grant-and-rc-verification-zh.md) · [12 历史前端/rpcd Review](docs/architecture/12-frontend-rpcd-release-review-zh.md) |
| 升级与架构 | [07 OTA 接口](docs/architecture/07-zte-ota-api.md) · [08 升级、签名与遥测](docs/architecture/08-upgrade-and-telemetry-contracts.md) · [升级保留用户插件](docs/architecture/15-user-packages-preserve-zh.md) · [补丁与软件包索引](docs/architecture/PATCH-INDEX.md) |
| 开发与验证 | [构建与迁移工具](tools/g100s-17n3/) · [自动化测试](tests/) · [3.1.0 独立审计报告](docs/architecture/13-3.1.0-audit-zh.md) · [社区技术文章](docs/COMMUNITY-POST.md) |

<details>
<summary>历史发版 Runbook 归档（v3.1.0 – v3.1.10）</summary>

- [FerroOS 3.1.10](docs/RELEASE_3.1.10_RUNBOOK_ZH.md) · [3.1.9](docs/RELEASE_3.1.9_RUNBOOK_ZH.md) · [3.1.8](docs/RELEASE_3.1.8_RUNBOOK_ZH.md) · [3.1.7](docs/RELEASE_3.1.7_RUNBOOK_ZH.md) · [3.1.6](docs/RELEASE_3.1.6_RUNBOOK_ZH.md) · [3.1.5](docs/RELEASE_3.1.5_RUNBOOK_ZH.md) · [3.1.4](docs/RELEASE_3.1.4_RUNBOOK_ZH.md) · [3.1.3](docs/RELEASE_3.1.3_RUNBOOK_ZH.md) · [3.1.2](docs/RELEASE_3.1.2_RUNBOOK_ZH.md) · [3.1.1](docs/RELEASE_3.1.1_RUNBOOK_ZH.md) · [3.1.0](docs/RELEASE_3.1.0_RUNBOOK_ZH.md)

</details>

项目基于 [OpenWrt](https://openwrt.org/)、[iStoreOS](https://github.com/istoreos/istoreos) 和 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002)、[mayipashu](https://github.com/mayipashu)、[568379030](https://github.com/568379030) 等社区贡献者对平台、FTTR、物理 WAN 与 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循各自许可。

[release]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v6.1.5
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/SHA256SUMS.txt
[bridge]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N3-6.1.5-256M-ota-bridge.bin
[n3-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N3-6.1.5.bin
[n3-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N3-6.1.5-transit.itb
[n3-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N3-6.1.5.manifest
[n6-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N6-6.1.5-transit.itb
[n6-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N6-6.1.5.bin
[n6-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.5/FerroOS-G100-17N6-6.1.5.manifest
[kmods]: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.1.5/packages.adb
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
