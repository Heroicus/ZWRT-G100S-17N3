# FerroOS 6.1.0 · 铁核旗舰版

[![稳定版 6.1.0](https://img.shields.io/badge/FerroOS-6.1.0-0759c7)][release] ![稳定通道序号 610](https://img.shields.io/badge/OTA-610-087d72) [![Linux 7.3.10](https://img.shields.io/badge/Linux-7.3.10-273b52)][kmods] [![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-007da5)](https://openwrt.org/) [![GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-536175)](COPYING)

面向中兴 ZTE ZXEN **G100S-17N3、G100P-17N3、G100P-17N6** 的开源全栈 **C + Rust** 10G 光猫路由系统，把光纤接入、Wi-Fi 7、FTTR 和硬件转发放进同一个 Web 工作台。

**[下载固件][release]** · [SHA-256 校验][sums] · [安装与迁移](docs/INSTALL_GUIDE_ZH.md) · [256M 专页](docs/G100P_256M_PORT_ZH.md) · [常见问题](docs/FAQ_TROUBLESHOOTING_ZH.md) · [历次发布](https://github.com/Heroicus/ZWRT-G100S-17N3/releases)

> **已有 FerroOS？** 优先在「系统设置 → 常规与固件」检查更新。**仍在原厂系统？** 先看下方机型表和迁移指南，不要把日常升级包写进原厂分区。

## 6.1.0 核心亮点

| 领域 | 本版变化 | 怎么看效果 |
| :-- | :-- | :-- |
| **Wi-Fi 7 MLO** | 回到原生 802.3 数据路径，由固件调度双链路；合入上游 MLD 重关联修复，支持 2.4 GHz 与 5 GHz 动态切链。 | 针对切链丢包，观察持续传输时的失败计数和吞吐。零丢包是具体测试窗口的结果，不是对每条无线链路的承诺。 |
| **ZX279133 加速** | 开放 L1–L3 通用接口，ZCAM 最多容纳 **5,120** 条流表项。WOE/TCF 负责无线硬件转发，BTTL SEC 为 IPsec、kTLS 提供硬件加密。 | 在硬件诊断中对照流表占用和收发计数。表项容量不等于并发用户数，加速是否生效取决于实际路径。 |
| **Web 工作台** | Apple Liquid Glass 风格的网络总览，把终端、频段、速率与资源用量放在一屏。系统设置增加面板指示灯开关，重启后保留选择。 | 在 **512 MiB** 实机上，Linux 可见约 **389 MiB**，硬件引擎独占约 **91 MiB**。其余为内核等系统开销；可用内存是可见内存的一部分。各机按启动时检测值显示。 |
| **冷启动与内存** | UBI Fastmap 缩短闪存扫描；C 驱动配合 Rust 多调用程序 `zte-core`，减少启动时的外部调用。无线采集移出 `ferro-apid` 共享锁。 | 参考设备的 UBI 挂载约 **1.85 秒**，不含完整开机和网络注册时间。慢速无线查询不再占用共享锁等待。 |
| **升级与恢复** | 两款正式镜像、一个旧布局桥接包。OTA 分别验证清单和镜像签名，在线 `kmods` 源与构建匹配。 | **17 分钟**内存黑匣子保留近期状态；支持事务的配置变更可在未确认时回滚。这不代替刷机前备份。 |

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
> **256M 先确认闪存。** Winbond W25N02GV（`ef,aa,22`）按专用指南操作。禾扬 HYF2GQ4UTACAE（`01,25,01,25`）仍受只读保护，仅限备份与临时内存启动。不要擦写闪存、保存启动环境或使用桥接包。型号不明时先停止迁移。

### 从原厂迁移

1. 按对应指南备份原厂分区和配置，确认串口恢复与有线管理可用。指南中保留了历史文件名，下载以本版机型表为准。
2. 从**同一次发布**取得对应的 `.bin`、`-transit.itb`、迁移工具和校验清单。17N3 的 512M、256M 分别使用 `g100s-migrate-464m.sh`、`g100p-migrate-256m.sh`；17N6 使用 `g100p-17n6-migrate.sh` 和配套 Python 工具。
3. 在电脑上核对 [SHA-256][sums]，用相应脚本的 `--check --dir <发布文件目录>` 离线检查。**过渡 .itb 只用于内存启动，不能上传到升级页面。** 分区或板型检查未通过时不要强刷。

全新安装后，17N3 默认访问 `http://192.168.100.1/`，17N6 默认访问 `http://192.168.1.1/`。保留配置升级沿用原管理地址，根路径自动进入 `/ferro/`。

### 在线升级与软件源

1. 先导出配置，单独备份自装应用数据，确认供电稳定。
2. 在「系统设置 → 常规与固件」检查更新，核对目标版本、板型及保留配置选项，再下载升级。重启后检查版本、网络、无线和应用状态。
3. 本版稳定通道为 **`6.1.0` / `seq=610`**。客户端检查[更新清单][ota]、[清单签名][ota-sig]、镜像签名与防降级序号。离线升级只上传对应板型的 `.bin`。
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
| 平台与硬件 | [设备树与内核](target/linux/zte/) · [硬件档案](docs/HARDWARE_ROADMAP_ZH.md) · [01 NPU、流控与调频](docs/architecture/01-zx279133-npu-sqm-cpufreq.md) · [IPsec SEC 硬件加速指南](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md) |
| 无线与漫游 | [mt76 驱动](package/kernel/mt76/) · [Wi-Fi 7 开关](docs/WIFI7_SWITCHES_ZH.md) · [MLO 与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md) · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [02 无线卸载](docs/architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) · [04 FTTR 漫游](docs/architecture/04-fttr-roaming.md) |
| 光口与控制面 | [Rust 核心 (`ferro-apid` / `zte-core`)](package/zte/zte-rs/) · [原生前端 (`ferro-web`)](package/zte/ferro-web/) · [光猫功能验证](docs/PON_VALIDATION_ZH.md) · [03 Mini-OLT 与 10G-EPON](docs/architecture/03-zx279201-miniolt-and-10gepon.md) · [05 历史 LuCI 入口](docs/architecture/05-luci-single-entry-and-quickstart-card.md) · [09 多拨与页面审计](docs/architecture/09-multidial-and-ui-audit-zh.md) · [10 FTTR 发布报告](docs/architecture/10-fttr-zx279201-gm232-release-zh.md) · [11 上行 BWmap 授权](docs/architecture/11-upstream-bwmap-grant-and-rc-verification-zh.md) · [12 历史前端/rpcd Review](docs/architecture/12-frontend-rpcd-release-review-zh.md) |
| 升级与架构 | [07 OTA 接口](docs/architecture/07-zte-ota-api.md) · [08 升级、签名与遥测](docs/architecture/08-upgrade-and-telemetry-contracts.md) · [升级保留用户插件](docs/architecture/15-user-packages-preserve-zh.md) · [补丁与软件包索引](docs/architecture/PATCH-INDEX.md) |
| 开发与验证 | [构建与迁移工具](tools/g100s-17n3/) · [自动化测试](tests/) · [3.1.0 独立审计报告](docs/architecture/13-3.1.0-audit-zh.md) · [社区技术文章](docs/COMMUNITY-POST.md) |

<details>
<summary>历史发版 Runbook 归档（v3.1.0 – v3.1.10）</summary>

- [FerroOS 3.1.10](docs/RELEASE_3.1.10_RUNBOOK_ZH.md) · [3.1.9](docs/RELEASE_3.1.9_RUNBOOK_ZH.md) · [3.1.8](docs/RELEASE_3.1.8_RUNBOOK_ZH.md) · [3.1.7](docs/RELEASE_3.1.7_RUNBOOK_ZH.md) · [3.1.6](docs/RELEASE_3.1.6_RUNBOOK_ZH.md) · [3.1.5](docs/RELEASE_3.1.5_RUNBOOK_ZH.md) · [3.1.4](docs/RELEASE_3.1.4_RUNBOOK_ZH.md) · [3.1.3](docs/RELEASE_3.1.3_RUNBOOK_ZH.md) · [3.1.2](docs/RELEASE_3.1.2_RUNBOOK_ZH.md) · [3.1.1](docs/RELEASE_3.1.1_RUNBOOK_ZH.md) · [3.1.0](docs/RELEASE_3.1.0_RUNBOOK_ZH.md)

</details>

项目基于 [OpenWrt](https://openwrt.org/)、[iStoreOS](https://github.com/istoreos/istoreos) 和 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002)、[mayipashu](https://github.com/mayipashu)、[568379030](https://github.com/568379030) 等社区贡献者对平台、FTTR、物理 WAN 与 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循各自许可。

[release]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v6.1.0
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/SHA256SUMS.txt
[bridge]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N3-6.1.0-256M-ota-bridge.bin
[n3-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N3-6.1.0.bin
[n3-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N3-6.1.0-transit.itb
[n3-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N3-6.1.0.manifest
[n6-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N6-6.1.0-transit.itb
[n6-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N6-6.1.0.bin
[n6-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v6.1.0/FerroOS-G100-17N6-6.1.0.manifest
[kmods]: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.1.0/packages.adb
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
