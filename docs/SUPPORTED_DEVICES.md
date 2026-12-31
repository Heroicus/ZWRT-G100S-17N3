# FerroOS 支持设备与防砖刷机矩阵（5 大 SoC 家族 · 19 款设备）

本文档与 `ferro-apid` 的 `BoardCapabilities`、`zte-ota` 的 `FlashTopology` 防砖状态机以及 `configs/` 下的构建配置严格 1:1 对齐。

> **状态标识说明**
> - **🟢 真机实测正式版**：已在真机完成安装、长稳、OTA 升级及失联回滚验证。
> - **🧪 社区编译尝鲜版（欢迎实机反馈）**：已完成完整 HAL、防砖守卫、defconfig 与自动化单测验证；首次真机刷入请务必先备份原厂分区（Factory / ART / Bootloader / UBI）并通过 GitHub Issue 反馈实机日志。

---

## 一、中兴 `ZX279133` 旗舰光猫（5 款）

| 型号 | `board_id` / Compatible | 状态 | Flash 拓扑 & `compat_version` | 日常 OTA 文件格式 | 防砖红线与说明 |
| --- | --- | --- | --- | --- | --- |
| **G100S-17N3** | `g100s-17n3` / `zte,g100s-17n3` | **🟢 正式版** | `single_ubi_no_rescue` (`2.0`) / Legacy Rescue (`3.0`) | `*-squashfs-sysupgrade.bin` | 禁止刷入 `.itb` / `transit`；内核 FIT 严格 `< 15 MiB`；自动识别 256M/512M/1G/2G NAND |
| **G100P-17N6** | `g100p-17n6` / `zte,g100p-17n6` | **🟢 正式版** | `single_ubi_no_rescue` (`2.0`) | `*-squashfs-sysupgrade.bin` | 对称 10G PON（10G-EPON Sym / XGS-PON），UBI 起始偏移 `0x02c00000` |
| **G100P-17N3 (256M)** | `g100p-17n3-256m` / `zte,g100p-17n3-256m` | **🟢 正式版** | `single_ubi_no_rescue` (`1.0`) | `*-squashfs-sysupgrade.bin` | 禾扬 `HYF2GQ4UTACAE` 默认只读；完成原厂整片备份并校验后需显式设置 `G100P_HYF_WRITE=1` 迁移写入 |
| **ZXHN G7715V5** | `g7715v5` / `zte,g7715v5` | **🧪 尝鲜版** | `single_ubi_no_rescue` (`1.0`) | `*-squashfs-sysupgrade.bin` | 高通 QCN9224 Wi-Fi 7 (`ath12k` + MLO，无 ZTE `zte_mru`)；256M NAND (`217 MiB` UBI) |
| **ZXHN F7015TV3** | `f7015tv3` / `zte,f7015tv3` | **🧪 尝鲜版** | `single_ubi_no_rescue` (`1.0`) | `*-squashfs-sysupgrade.bin` | 纯有线 2.5G 光猫（`has_wifi=false`、`has_fttr=false`、`has_usb=false`）；前端自动隐藏无线与 FTTR 菜单 |

---

## 二、中兴 `ZX279132` 四核光猫（2 款）

| 型号 | `board_id` / Compatible | 状态 | Flash 拓扑 & `compat_version` | 日常 OTA 文件格式 | 防砖红线与说明 |
| --- | --- | --- | --- | --- | --- |
| **ZXHN G7615A (HW V1.5)** | `g7615a` / `zte,g7615a` | **🧪 尝鲜版** | `syzygy_dual_ubi_104m` (`1.0`) | `*-squashfs-sysupgrade.bin` | Syzygy `prod-single-104` 双 UBI（12M `kernel` / 104M `rootfs` / 125M `rootfs_data`）；内核上限 `11.5 MiB`；CPU OPP 上限 `1100 MHz` |
| **ZXHN G7615 (联通/电信)** | `g7615` / `zte,g7615` | **🧪 尝鲜版** | `syzygy_dual_ubi_104m` (`1.0`) | `*-squashfs-sysupgrade.bin` | **强防砖拦截**：绝对禁止向 `zte,g7615-cmcc` 或 `zte,hx5-fm1pro` 刷写，HAL 层面硬拒绝 |

---

## 三、Realtek 螃蟹 `RTL9617C / RTL9607DM` Taurus（4 款 · 免拆机）

| 型号 | `board_id` / Compatible | 状态 | Flash 拓扑 & `compat_version` | 日常 OTA 文件格式 | 防砖红线与说明 |
| --- | --- | --- | --- | --- | --- |
| **天邑 TYFZA1 2.5G (FPGA/ASIC)** | `tyfza1-2p5g` / `tyfza1-2p5g-asic` (`4ge` 变体同理) | **🧪 尝鲜版** | `fitblk_single_ubi` (`1.0`) | `*-squashfs-sysupgrade.itb` | **FPGA 与 ASIC 严禁互刷**（4 变体独立 `board_id`）；`.itb < 48 MiB` 且未压缩 `Image < 16 MiB`；支持 2.5G FTTR |
| **友华 PT1500-H10 / H01** | `pt1500-h10-2p5g` / `pt1500-h01-2p5g` | **🧪 尝鲜版** | `fitblk_single_ubi` (`1.0`) | `*-squashfs-sysupgrade.itb` | 纯有线 2.5G 光猫（无 Wi-Fi）；仅支持 10G-EPON/XG-PON（不含旧 GPON）；`.itb < 48 MiB` |
| **友华 PT1570-H10 / R10** | `pt1570-h10-ct-2p5g` / `pt1570-h10-cu-2p5g` / `pt1570-r10-4ge` | **🧪 尝鲜版** | `fitblk_single_ubi` (`1.0`) | `*-squashfs-sysupgrade.itb` | Wi-Fi 6 `rtw89` + WFO；USB 3.0；救砖请用 1GE LAN 口访问 `rtl9617c-uboot` Web Failsafe |
| **天邑 TYFCA1 2.5G** | `tyfca1-2p5g` / `tianyi,tyfca1-2p5g` | **🧪 尝鲜版** | `fitblk_single_ubi` (`1.0`) | `*-squashfs-sysupgrade.itb` | `RTL9607DM` GPON/EPON 双模；CPU OPP 安全上限 `1050 MHz`；2 口网口（1×2.5G + 1×1G） |

---

## 四、MediaTek Filogic 880 / 860 / 830 硬路由（5 款）

> 全系 Filogic 路由均启用 MTK PPE + WED 硬件卸载，IPsec 优先使用 **ARMv8-CE**（规避上游 Linux 6.12 `safexcel` EIP-197 稳定性问题），且绝不写入 ZTE 专属 `zte_mru=1`。

| 型号 | `board_id` / Compatible | 状态 | Flash 拓扑 & `compat_version` | 日常 OTA 文件格式 | 防砖红线与说明 |
| --- | --- | --- | --- | --- | --- |
| **Banana Pi BPI-R4 / R4 PoE** | `bpi-r4` / `bpi-r4-poe` | **🧪 尝鲜版** | `fit_sysupgrade` (`1.1`) | `*-squashfs-sysupgrade.itb` | MT7988A 4×A73@1.8G · 双 10G SFP+ · MT7996A Wi-Fi 7 MLO；严禁常规 OTA 刷入 `sdcard`/`recovery`/`preloader` |
| **ASUS ZenWiFi BT8 (原厂 / U-Boot mod)** | `zenwifi-bt8` / `zenwifi-bt8-ubootmod` | **🧪 尝鲜版** | 原厂：`single_ubi_no_rescue` (`1.0`)；U-Boot mod：`fit_sysupgrade` (`1.0`) | 原厂 `.bin` / U-Boot mod `.itb` | 原厂 `Bootloader` 与 U-Boot mod `bl2` 分区完全不兼容，`zte-ota` 严格双向防混刷；MT7988D 3×A73@1.8G |
| **GL.iNet GL-MT3600BE** | `gl-mt3600be` / `glinet,gl-mt3600be` | **🧪 尝鲜版** | `single_ubi_no_rescue` (`1.0`) | `*-squashfs-sysupgrade.bin` | MT7987A 4×A53@2.0G · 512M NAND (472M UBI) · 双 2.5G (`eth0` WAN + `eth1` LAN，非 DSA 管道) |
| **GL.iNet GL-MT6000 (Flint 2)** | `gl-mt6000` / `glinet,gl-mt6000` | **🧪 尝鲜版** | `emmc_gpt` (`1.0`) | `*-squashfs-sysupgrade.bin` | MT7986A 4×A53@2.0G · 8G eMMC GPT（无 `/proc/mtd`）· 2×2.5G + 4×1G · Wi-Fi 6 `mt7915e`+WED |
| **Redmi AX6000 (U-Boot Mod)** | `redmi-ax6000-ubootmod` / `xiaomi,redmi-router-ax6000-ubootmod` | **🧪 尝鲜版** | `fit_sysupgrade` (`1.0`) | `*-squashfs-sysupgrade.itb` | **仅限已刷 OpenWrt U-Boot Mod 单 `ubi` 分区布局**；检测到原厂 `ubi1`/`overlay` 分区时强制拒绝刷写 |

---

## 五、Rockchip ARM64 & Universal `x86_64` 软路由（3 款）

| 型号 | `board_id` / Compatible | 状态 | Flash 拓扑 & `compat_version` | 日常 OTA 文件格式 | 防砖红线与说明 |
| --- | --- | --- | --- | --- | --- |
| **NanoPi R6S / R6C** | `nanopi-r6s` / `nanopi-r6c` | **🧪 尝鲜版** | `block_image_sd_emmc` (`1.0`) | `*-squashfs-sysupgrade.img.gz` | RK3588S 8 核大小核（4×A76@2.4G + 4×A55@1.8G）· `soc-thermal` 多温区采集 · 支持热插拔 USB Wi-Fi PHY 自动显现无线菜单 |
| **NanoPi R5S** | `nanopi-r5s` / `friendlyarm,nanopi-r5s` | **🧪 尝鲜版** | `block_image_sd_emmc` (`1.0`) | `*-squashfs-sysupgrade.img.gz` | RK3568 4×A55@2.0G · 2×2.5G + 1×1G · `nf_flowtable` 软件流表 + ARMv8-CE IPsec |
| **Universal `x86_64`** | `x86-64-generic` / `x86,generic` | **🧪 尝鲜版** | `block_image_efi` (`1.0`) | `*-generic-squashfs-combined-efi.img.gz` | 支持 N100/N150/N305/PVE/QEMU/ESXi；自动识别 DMI 机型、`coretemp`/`k10temp` 温度、AES-NI 硬解与全部物理 NIC |

---

## 六、动态 UI 门控与能力自检 API

所有平台均提供统一 `GET /api/capabilities` 与 `GET /api/ops/doctor` 接口：
- `has_pon=false` → 自动隐藏「光模块与 PON」侧边栏与拓扑光路节点，将「光路拓扑」切换为「网络拓扑」。
- `has_fttr=false` → 自动隐藏「FTTR 从光猫」菜单与端口瓦片，跳过 `/api/wireless/fttr` 轮询。
- `has_wifi=false` → 自动隐藏无线领域菜单及拓扑 Wi-Fi 分支（接上 USB Wi-Fi 网卡后在 Rockchip/`x86_64` 上自动感知 `ieee80211/phy*` 恢复显示）。
- `ports[]` → 动态渲染每台设备的真实物理端口（10G SFP+ / 2.5G RJ45 / 1G RJ45 / PON / FTTR / USB 3.0），同时保留 `G100S-17N3` 8 口 Glacier Blue 背板零回归。
