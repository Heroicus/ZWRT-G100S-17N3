# iStoreOS 25.12.6 for ZTE ZXEN G100S-17N3 / G100P-17N3（`v1.3.0`）

> 基于官方 **[istoreos/istoreos](https://github.com/istoreos/istoreos)**（`25.12.6`）源码构建，平台层随上游 **[fxfall/ZWRT](https://github.com/fxfall/ZWRT)** 演进到 **Linux 7.3.8**，覆盖 **464 MiB（G100S-17N3）** 与 **256 MiB（G100P-17N3）** 两套 NAND 布局。
>
> 关键能力：**ZX279201 伴生 2.5G 口 NPU 硬件卸载**、**Wi-Fi D-16 下行硬件转发和 D-15 回退**、**0x0703 tag 帧 IDM 硬件校验和**、**PON v4 零锁共享内存遥测**、一机一码 **MT7993/MT7996 射频校准**、**802.11r/k/v + `usteer` 漫游**、**FTTR 下行光口遥测**、**按内核版本校验的签名 `kmod` 源**、`ss` 可用的 **INET_DIAG**。

### 快速入口

- 📦 **最新固件**：👉 **[Releases](https://github.com/Heroicus/ZWRT-G100S-17N3/releases)**
- 🧩 **签名 `kmod` 源**：`https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v1.3.0/packages.adb`
- 📖 **刷机 / 上网配置 / 救砖**：[docs/INSTALL_GUIDE_ZH.md](docs/INSTALL_GUIDE_ZH.md)
- 💾 **256M 缩水版专用移植与刷机**：[docs/G100P_256M_PORT_ZH.md](docs/G100P_256M_PORT_ZH.md)
- 📡 **Wi-Fi 7 MLO / 802.11r/k/v / 802.11s Mesh**：[docs/WIFI7_MLO_MESH_GUIDE_ZH.md](docs/WIFI7_MLO_MESH_GUIDE_ZH.md)
- 🔬 **硬件逆向档案与路线图**：[docs/HARDWARE_ROADMAP_ZH.md](docs/HARDWARE_ROADMAP_ZH.md)
- 🛠️ **刷机工具源码**：[`tools/g100s-17n3/`](tools/g100s-17n3/)
- ⚙️ **编译配置**：[464M](configs/g100s-17n3-istoreos-25.12.defconfig) · [256M](configs/g100p-17n3-256m-istoreos-25.12.defconfig)

---

## 机型与布局（**两套固件互不通用，严禁跨布局互刷**）

| 板型 | 设备标识 | 闪存 / 布局 | 关键偏移 | compat |
| --- | --- | --- | --- | --- |
| **G100S-17N3**（HW V3.0 / `vid=14`） | `zte,g100s-17n3` | 512 MiB NAND，464 MiB 单系统 UBI（`/overlay` ≈385 MiB） | 保留前 28 MiB；kernel 16 MiB @ `0x1c00000`；ubi @ `0x2c00000` | `2.0` |
| **G100P-17N3**（`vid=10`） | `zte,g100p-17n3-256m` | 256 MiB SPI-NAND（W25N02GV），213 MiB UBI（`/overlay` ≈170 MiB） | 保留前 23 MiB；kernel 16 MiB @ `0x1700000`；ubi @ `0x2700000`；env @ `0x280000` | `1.0` |

**严禁跨板直刷其它 ZX279133 机型**（`F7715TV3` / `G7615` / `F7005MV3` 等分区表不同）。

## 版本沿革

| 版本 | 要点 |
| --- | --- |
| `v1.3.0` | 双版补齐 ZX279201 驱动，支持 D-16 下行、MRU 与 MLO 两个独立开关。光猫模块分开显示加载配置、运行状态和可用性 |
| `v1.2.3` | **修正 Wi-Fi D-15 STA glue 挂点**：mt7996 用自己的 `mt7996_sta_state()`，原先挂 `mt76_sta_state()` 是死代码；现按 `mt7996_sta_state()` 的 AUTHORIZE / NOTEXIST 写入 deflink wcid |
| `v1.2.2` | 开启 `CONFIG_INET_DIAG`（`=m`）并内置 `kmod-inet-diag`；首次引入 Wi-Fi D-15 STA glue（挂点有误，已由 v1.2.3 修正）；`kmod` 源指向 v1.2.2 |
| `v1.2.0` | 平台升级 **Linux 7.3.8**（并入 fxfall/ZWRT 平台层与 PR #2）：修复 2.5G 伴生口 NPU 卸载被 PPU 微码丢弃（SDT0 行缺 UNI57 → drop reason 31）；带 0x0703 tag 帧改走 IDM 硬件校验和；新增 256M 板型 |

更早版本（PON v4 遥测、首版 464M 布局）见 [Releases](https://github.com/Heroicus/ZWRT-G100S-17N3/releases)。

## 数据面加速

### 2.5G 伴生口（ZX279201 / UNI57）

- **根因**：SDT0 VLAN 行的 VID 0 与 CPU 准入行未列 port 57，PPU 微码 PC 864 对下行帧走 mode-0 丢弃（drop reason 31），硬件流被静默黑洞；上行不经过该检查，所以只有下载被砍。
- **修复**：`736` 补丁把 UNI57 作为 egress 成员写入，`735` 提供 `companion_hw_offload` 开关。
- **实测**（上游 G100P-17N3，2000M PPPoE，2.5G lan1）：软件 flowtable 0.5–1.2 Gbit/s（softirq 78–90%）→ 硬件卸载 **1.9–2.1 Gbit/s**（CPU ≥90% idle）。
- **开关**：`/sys/module/npu/parameters/companion_hw_offload`（默认 `1`，写 `0` 回软件 flowtable）。

### Wi-Fi 硬件转发

G100S 464M 和 G100P 256M 的目标配置加载 `mt7996e zte_woe_en=1`。D-16 让符合条件的下行流量直接进入 Wi-Fi 发送环，主机维护完成事件。单链路 AP 仅在终端授权成功后登记硬件表。MLD 及多链路终端保留常规协议栈，避免把多链路映射到单个 WCID。

新装时，只有板卡报告支持 EHT160、使用兼容主信道且无线配置仍为出厂禁用状态，才为 5 GHz 预设 160 MHz。升级时保留原来的带宽选择。使用 DFS 信道需等待雷达检测。MLO 默认关闭，手动开启时合并原双频热点，沿用同名同口令，要求 WPA3-SAE。仅支持 WPA2 的终端将断开。

- 进入 **光猫模块 → 硬件加速** 查看防火墙流表、硬件连接数、LAN1 实际速率、D-15 / D-16 和两个频段的回收计数。读取失败时页面提示不可用。启用状态、发送完成和客户端收包是不同指标。
- 需要回退时，通过有线连接将 `/etc/modules.d/mt7996e` 中的 `zte_woe_en=1` 改为 `zte_woe_en=0`，保留其他参数并重启。不要混装不同构建的 mt76 模块。
- [Wi-Fi 7 开关说明](docs/WIFI7_SWITCHES_ZH.md) · [实机转发测试](docs/G100_WIFI_VALIDATION_ZH.md) · [光猫模块对照](docs/PON_VALIDATION_ZH.md)

### 其它数据面

- **FullCone NAT + NPU 流表卸载**（nft flowtable offload），8 级硬件队列 SQM；
- **0x0703 tag 帧 IDM 硬件校验和**：先插 tag 再交 IDM，`skb_network_offset()` 自动 +4 指向 tag 后的 IP 头，不再逐包 `skb_checksum_help`；
- **INET_DIAG**：`ss -tanp` / `ss -uanp` 可用（`CONFIG_INET_DIAG=m` + `kmod-inet-diag`）。

## 核心特性

| 模块 | 说明 |
| --- | --- |
| **系统底座** | iStoreOS `25.12.6` + Linux `7.3.8`，简体中文，Argon + QuickStart + iStore 应用商店 |
| **签名 `kmod` 源** | 固件内置 ECDSA P-256 信任公钥（正式构建要求公钥指纹 `56b9ce03…b680f12f2c`），默认接入 `gh-pages/kmods/<版本>/packages.adb`；`apk update && apk add kmod-*` 直接可用，vermagic 与内核严格一致 |
| **一机一码射频校准** | 开机用 `11-mt76-caldata` 只读挂载原厂 `/dev/mtd4`（JFFS2），提取每台独有的 `/caldata` 与 `/paramtag` 出厂 Wi-Fi MAC，失败自动回退内置 ROM 表 |
| **指示灯与按键** | `PCA9535 @ 0x21` 全量映射（`green:wlan` 经 `phy0radio` 联控 2.4G+5G；暴露 `olt`/`vpn`/`usb`/`lan1/2/3/5`），`Reset`/`WLAN` 加 60 ms 防抖；锁死 `PCA9535 @ 0x22`（保护供电轨） |
| **内存固化优化** | `nf_conntrack_max=32768`、`vm.vfs_cache_pressure=120`、`quickstart` `GOGC=35 GOMEMLIMIT=18MiB`、192 MiB `zstd` ZRAM、`schedutil`（500–1000 MHz）；新装未配置时可选停用空闲 NAS/WebTTY |
| **Wi-Fi 7 MLO / 漫游 / Mesh** | 修复 `wifi-scripts` 两处上游缺陷（MLO 建口错误返回 + 扩展特性掩码）；`usteer` + `luci-app-usteer`（中文，默认被动模式）+ `hostapd-utils`；`wpad-openssl` 原生支持 802.11s / Multi-AP / 802.11r/k/v |
| **PON v4 遥测** | C11 SeqLock 零锁共享内存（`/var/run/zte-pon.shm`）、原生 rpcd `zte.pon` 插件、零闪烁 LuCI 状态页、OMCI 分析器；`zte-ponctl` 提供 l2br/diag/fttr 查询 |
| **FTTR 下行光口遥测** | 识别板载 `ZX279201` Mini-OLT 与 `UX3326S @ i2c-1 0x60`；默认锁死 1490 nm 下行激光（`npu.zx279201_fttr_ctrl_en=0`），支持读取 `mtd3/bob_ux3326s.bin` 校准 |
| **原子防砖升级** | `zte_g100s_do_upgrade()`：先写 UBI 根文件系统，确认成功后按坏块安全方式擦 `mtd7`，并逐字节 SHA-256 回读校验 |

### 历史版本真机验收（G100S-17N3）

| 项目 | 结果 |
| --- | --- |
| 光路 | XG-PON `O5` 稳态，RX ≈−11 dBm；PPPoE 双栈，`223.5.5.5` 平均 ≈6 ms、0 丢包 |
| 2.5G / 桥卸载 | `ppu_armed=1`，`fdb_hw=1`；`companion_hw_offload=1` |
| Wi-Fi NPU | `mode=idm-direct-d15`，vport 16/17 绑定，`stas≥1`，`up_ppu` / `dn_xmit` 增长 |
| 射频校准 | `/caldata` 提取成功，`phy0` MAC 为出厂值；2.4G `EHT40` / 5G `EHT160` 正常 |
| 指示灯 | 13 路 LED 注册；`green:wlan` 绑定 `phy0radio`；旧 `system.led_wlan` 自动清理 |
| 内存 | 可用 ≈243 MiB；`nf_conntrack_max`、`vfs_cache_pressure` 生效 |
| 稳定性 | 内核日志无 Oops / Panic / Call Trace |

> 升级提示：从通用 MAC 旧固件保留配置升级后 BSSID 变化，终端重连一次即可；若 `/etc/sysupgrade.conf` 手动保留过 `mt7990_eeprom*.bin`，请删除该行再升级，避免覆盖本机校准。

## `v1.3.0` 发布文件清单

**G100S-17N3（464M，compat 2.0）**

| 文件 | 用途 |
| --- | --- |
| `istoreos-…-zte_g100s-17n3-squashfs-sysupgrade.bin` | 正式固件，Web 升级或首次刷机阶段二 |
| `istoreos-…-zte_g100s-17n3-transit-464m-initramfs.itb` | 内存过渡 / 救砖镜像（≈9.2 MiB） |
| `g100s-migrate-464m.sh` | 阶段一 & 阶段二引导刷机 |
| `istoreos-…-zte_g100s-17n3.manifest` | 内置软件包清单 |
| `SHA256SUMS-464m.txt` | 本组校验值 |

**G100P-17N3（256M，compat 1.0）**

| 文件 | 用途 |
| --- | --- |
| `istoreos-…-zte_g100p-17n3-256m-squashfs-sysupgrade.bin` | 正式固件（213 MiB UBI） |
| `istoreos-…-zte_g100p-17n3-256m-transit-initramfs.itb` | 内存过渡镜像（原厂 Telnet 阶段一） |
| `g100p-migrate-256m.sh` | 256M 专用刷机（整片备份 / 阶段一 / 阶段二 / 校验） |
| `istoreos-…-zte_g100p-17n3-256m.manifest` | 内置软件包清单 |
| `SHA256SUMS-256m.txt` | 本组校验值 |

**共用工具**

| 文件 | 用途 |
| --- | --- |
| `mtd_write_strict` / `mtd_erase_strict` | 静态 ARM64 严格偏移擦写（原厂阶段一，仅允许 env 块） |
| `g100s_mk_env.py` | 生成带 CRC32 校验的单次自撤防 U-Boot 过渡环境 |
| `tftp_recv.py` | 只写 TFTP 服务器（接收原厂整片备份） |
| `SHA256SUMS.tools.txt` | 工具校验值 |

## 刷机后快速上手

1. Web 管理：464M 版 `http://192.168.100.1/`（默认密码 `password`）；256M 版按 [G100P_256M_PORT_ZH.md](docs/G100P_256M_PORT_ZH.md) 流程。
2. `kmod` 源已默认启用：`apk update && apk add kmod-<name>`。
3. 状态速查：

```sh
cat /sys/kernel/debug/zx279133-l2br      # 桥卸载：ppu_armed / active_count / 拒绝原因
cat /sys/kernel/debug/zx279133_wifi      # Wi-Fi：mode / d15 / stas / up_ppu / dn_xmit
cat /sys/module/npu/parameters/companion_hw_offload   # 2.5G 伴生口卸载（默认 1）
cat /sys/module/npu/parameters/wifi_d15_en            # Wi-Fi D-15（默认 1）
ss -tanp                                              # socket 诊断（INET_DIAG）
```

## 从源码复现编译（Ubuntu 24.04 / Debian Linux）

```bash
git clone https://github.com/Heroicus/ZWRT-G100S-17N3.git
cd ZWRT-G100S-17N3
# 只在没有已有密钥时生成自测用密钥。请勿提交私钥。
if [ ! -e private-key.pem ] && [ ! -e public-key.pem ]; then
  umask 077
  openssl ecparam -name prime256v1 -genkey -noout -out private-key.pem && chmod 600 private-key.pem
  openssl ec -in private-key.pem -pubout -out public-key.pem
  chmod 644 public-key.pem
  umask 022
fi

./scripts/feeds update -a
./scripts/feeds install -a
# 仅在专用 G100 构建目录执行。校验上游文件后，给已有调频服务加入频率上限读取。
tools/g100s-17n3/prepare-cpufreq.sh

# 两个目标共用一次内核编译。请先安装与工作流一致的 Go 工具链。
work=$(mktemp -d)
printf 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="%s"\n' "$(go env GOROOT)" > "$work/go.config"
tools/g100s-17n3/prepare-dual-profile.sh "$work/dual.config" "$work/go.config"
cp "$work/dual.config" .config
make defconfig && make download -j4 && make -j4
fingerprint=$(openssl pkey -pubin -in public-key.pem -outform DER | sha256sum | cut -d' ' -f1)
tools/g100s-17n3/stage-dual-release.sh "$work/result" "$fingerprint"
# 本地自签包只供验证，不能替代 GitHub 正式签名源。
```

> **零 ABI 漂移注意**：不要开启 `CONFIG_ALL_KMODS=y`（会改变 `struct net_device` 布局）。改动任何内核/`kmod` 选项后，先清理 `build_dir/target-aarch64_cortex-a53_musl/linux-zte_zx279133` 与旧 `kmod-*.apk`，再做单次完整编译。
>
> **上游同步**：平台层随 `fxfall/ZWRT` 演进，但其历史常被重写，**不要直接 merge**；按 `git fetch fxfall` 后逐个补丁摘取（本项目即如此吸收 7.3.8 平台与后续修复）。

---

## 致谢与许可

- 基于 [iStoreOS](https://github.com/istoreos/istoreos)（`istoreos-25.12`）与 [OpenWrt](https://openwrt.org/) 构建。
- ZX279133 平台适配源自 [fxfall/ZWRT](https://github.com/fxfall/ZWRT)；2.5G 伴生口 NPU 卸载、256M 移植和 D-15 修复由 [Allen-1002](https://github.com/Allen-1002)（PR #2 和 #3）贡献。
- 遵循 `GPL-2.0-only` 及各上游组件许可。
