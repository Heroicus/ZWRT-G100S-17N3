# 中兴 G100S / G100P-17N3 & 17N6 464 MiB 版安装与升级指南（FerroOS `v4.0.9`）

> **遇到打不开网页、密码错误、获取不到 IP、光路未上线（`O2/O3/EPON_WAIT_LINK`）或插件安装问题，请先查 [常见问题与排障速查手册](FAQ_TROUBLESHOOTING_ZH.md)。**

- **最新正式版下载**：[Releases / v4.0.9](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v4.0.9)（如需传统 LuCI / iStoreOS 界面，请选 [v3.3.1](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v3.3.1)）
- **签名在线 `kmod` 源**：`https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.9/packages.adb`
- **全新刷机默认后台**：
  - `G100S/P-17N3 512M`：`http://192.168.100.1/`（自动跳转 `/ferro/`，**默认空密码，不是 `password`**，留空登录后按弹窗设密码）
  - `G100P-17N6 512M`：`http://192.168.1.1/`（自动跳转 `/ferro/`，**默认空密码**）
  - `G100P-17N3 256M`：请使用 **[256M 专用移植指南](G100P_256M_PORT_ZH.md)**，严禁套用本页 512M 镜像！
- **分区架构**：**464 MiB 单系统 UBI 布局**（`compat_version = 2.0`，可写 `/overlay` 约 **385 MiB**）

---

<a id="n6-transit"></a>
## G100P-17N6（512M）：首次迁移与日常升级

**G100P-17N6（`vid=11`）已完成实机验收。** 三块板型共用内核，不共用升级包：`17N6` 对应 `zte,g100p-17n6` / `compat 2.0`，**即使同为 2.0 也严禁刷入 17N3 镜像**。

**首次迁移（原厂系统 → 17N6）：**

1. 从同一次 Release 下载到电脑同一目录：`G100SP-17N6-512M-sysupgrade.bin`、`G100SP-17N6-512M-transit.itb`、`g100p-17n6-migrate.sh`、`g100p_17n6_migrate.py`、`SHA256SUMS.txt`，并核对 SHA-256。可用 `./g100p-17n6-migrate.sh --check --dir "$RELEASE"` 做离线自检。
2. 先在**原厂系统**执行 `sh g100p-17n6-migrate.sh --stock-proof > /tmp/n6.proof`，把结果单独保存到电脑。
3. 断开光纤，保留串口控制台和有线管理链路。从外部把 `G100SP-17N6-512M-transit.itb` 启动到 RAM；不写原厂槽、不执行 `saveenv`。确认 `/tmp/sysinfo/board_name` 为 `zte,g100p-17n6`、根在 RAM、未挂载闪存、无 UBI 自动附着。
4. 在电脑上执行 `./g100p-17n6-migrate.sh --backup --host "$IP" --dir "$RELEASE" --proof "$PROOF" --backup-dir "$BACKUP"`，再执行 `--verify-backup --backup-dir "$BACKUP"`；备份目录须在仓库和发布目录之外且尚不存在。
5. 在已核验的 RAM 中转系统内执行 `./g100p-17n6-migrate.sh --auto`（或按提示执行 `--install`），写入 `G100SP-17N6-512M-sysupgrade.bin` 覆盖原厂系统。写入中断时保持供电和 RAM 控制台；此布局没有常驻救援槽。

**17N6 日常升级**：进入 FerroOS 4.0 后台 **「系统设置 → 常规与固件」** 点击在线 OTA，或手动上传 **`G100SP-17N6-512M-sysupgrade.bin`**（**严禁上传 `.itb`**）。全新刷完后访问 `http://192.168.1.1/`（默认空密码，直接登录设密）。

---

## 以下适用于 G100S-17N3 / G100P-17N3（512M 版）

已经是 464 MiB 单系统的用户可直接跳至 **[四、日常版本升级](#四场景-b日常版本升级已是-464m-单系统)**。

---

## 一、适用机型与安全红线（动手前必看）

- 本节仅适用于 **512 MiB 闪存版 ZTE ZXEN G100S-17N3 / G100P-17N3**（464 MiB UBI 目标布局，`compat 2.0`）。
- **严禁跨板刷机**：切勿刷入 `17N6`、`256M` 版或 `F7715TV3`、`G7615`、`F7005MV3` 等其他 ZX279133 光猫。
- **三条安全红线**：
  1. **严禁擦写原厂 `/dev/mtd1` 的 `0x000000 ~ 0x2fffff` 区域**（U-Boot 本体；环境变量位于 `0x300000`，大小 `0x20000`，占单个 `0x40000` 擦除块）。
  2. **全程使用网线直连 LAN 口**，刷写与重启期间**严禁断电**。
  3. 刷入 464 MiB 单系统会合并原厂双系统与插件分区，**务必先将原厂关键分区备份并保存到电脑**（备份含设备凭据，切勿公开上传）。

### 464 MiB 单系统闪存分区表

| 分区 | 偏移 | 大小 | 说明 |
| --- | --- | --- | --- |
| `mtd0` – `mtd6` | `0x0000000` – `0x1bfffff` | `28 MiB` | **完整保留原厂引导、Env、出厂参数/光模块校准（`mtd3`）与 Wi-Fi 校准（`mtd4`）** |
| `mtd7` (`kernel`) | `0x1c00000` | `16 MiB` | Linux `7.3.8` 内核 FIT 槽（限制 `≤ 15 MiB`，留 1 MiB 坏块冗余） |
| `mtd8` (`ubi`) | `0x2c00000` | **`464 MiB`** | 动态 UBI 卷（`rootfs` + 约 **385 MiB** 可写 UBIFS `rootfs_data`） |
| 末尾保留区 | `0x1fc00000` | `4 MiB` | SPI-NAND 原厂坏块表（BBT），全程不触碰 |

---

## 二、准备文件与校验 SHA-256

从 **[v4.0.9 Release](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v4.0.9)** 下载下列文件到电脑同一目录（日常升级只需 `G100SP-17N3-512M-sysupgrade.bin` 与 `SHA256SUMS.txt`）：

- `G100SP-17N3-512M-sysupgrade.bin`（正式版 464M 固件）
- `G100SP-17N3-512M-transit.itb`（轻量内存过渡 / 救砖镜像，**不要用于网页升级**）
- `g100s-migrate-464m.sh`、`g100s_mk_env.py`、`mtd_erase_strict`（原厂直刷辅助工具）
- `SHA256SUMS.txt`

下载完成后务必先核对哈希值：
- **macOS / Linux**：
  ```bash
  image=G100SP-17N3-512M-sysupgrade.bin
  awk -v name="$image" '$2==name {print; n++} END {if(n!=1) exit 1}' SHA256SUMS.txt > image.sha256 &&
    shasum -a 256 -c image.sha256
  ```
- **Windows PowerShell**：
  ```powershell
  Get-FileHash G100SP-17N3-512M-sysupgrade.bin -Algorithm SHA256
  Get-FileHash G100SP-17N3-512M-transit.itb -Algorithm SHA256
  ```

---

## 三、场景 A：原厂中兴系统免拆机直刷（Zero-TTL）

本流程会先引导进入内存过渡系统，确认备份齐全、机型及分区正确后再格式化 464 MiB UBI 并写入正式固件。

### 步骤 1：开启原厂 Telnet 并备份原厂关键分区

1. 开启光猫原厂 Telnet（参考 [Heroicus/G100S-17N3-Telnet-Persistence](https://github.com/Heroicus/G100S-17N3-Telnet-Persistence)），电脑网线直连 LAN 口（假设电脑 IP 为 `192.168.1.100`，按实际替换）。
2. 登录原厂后台提前抄录：**原光猫光制式（XG-PON / GPON / 10G-EPON）**、**12 位 PON SN**、**PON MAC**、**LOID 及密码**、**宽带拨号 VLAN ID**、**PPPoE 账号密码**。
3. Telnet 登录 `192.168.1.1`，运行 `cat /proc/mtd` 核对原厂分区（确认 `whole flash` 为 `20000000`、`mtd1` 为 `u-boot`、`mtd9` 为 `kernel1 @ 0x1c00000`、`mtd10` 为 `kernel2 @ 0x5c00000`），并备份关键分区保存到电脑：

```sh
nanddump --bb skipbad -s 0x300000 -l 0x20000 -f /tmp/env_stock.bin /dev/mtd1
nanddump --bb skipbad -f /tmp/param_tags.bin /dev/mtd3
nanddump --bb skipbad -f /tmp/wlan.bin /dev/mtd4
nanddump --bb skipbad -f /tmp/usercfg.bin /dev/mtd5
```

拷贝回电脑目录后核对原厂 Env CRC32：
```bash
python3 g100s_mk_env.py show env_stock.bin
```
> 提示：若 `cat /proc/cmdline` 显示原厂当前正运行在 `mtd9` 而非 `mtd10`，请把步骤 2/3 中的 `0x1c00000` 与 `/dev/mtd9` 改为空闲槽 `0x5c00000` 与 `/dev/mtd10`。

### 步骤 2：在电脑生成单次自撤防过渡 Env 并开启临时 HTTP

- **macOS / Linux / Windows Git Bash**：
  ```bash
  python3 g100s_mk_env.py make env_stock.bin env_stage1.bin \
    'zwrt_disarm=setenv bootcmd zxboot' \
    'zwrt_save=saveenv' \
    'zwrt_load_k=nand read 0x88000000 0x1c00000 0xf00000' \
    'zwrt_boot=bootm 0x88000000#config-1' \
    'bootcmd=run zwrt_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot'

  python3 -m http.server 8000
  ```
- **Windows PowerShell**：
  ```powershell
  python g100s_mk_env.py make env_stock.bin env_stage1.bin `
    "zwrt_disarm=setenv bootcmd zxboot" `
    "zwrt_save=saveenv" `
    "zwrt_load_k=nand read 0x88000000 0x1c00000 0xf00000" `
    "zwrt_boot=bootm 0x88000000#config-1" `
    "bootcmd=run zwrt_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot"

  python -m http.server 8000
  ```

### 步骤 3：在原厂 Telnet 写入过渡镜像并重启进内存

```sh
cd /tmp
wget -O mtd_erase_strict http://192.168.1.100:8000/mtd_erase_strict && chmod +x mtd_erase_strict
wget -O transit.itb http://192.168.1.100:8000/G100SP-17N3-512M-transit.itb
wget -O env_stage1.bin http://192.168.1.100:8000/env_stage1.bin

# 写入空闲槽 mtd9 并逐字节回读校验
/tmp/mtd_erase_strict /dev/mtd9 0x0 0xf00000
nandwrite -p -s 0x0 /dev/mtd9 /tmp/transit.itb
ITB_SZ=$(wc -c < /tmp/transit.itb)
nanddump --bb skipbad -s 0x0 /dev/mtd9 | head -c "$ITB_SZ" > /tmp/rb_itb.bin
cmp -s /tmp/transit.itb /tmp/rb_itb.bin && echo "ITB_VERIFY_OK"
rm -f /tmp/rb_itb.bin

# 写入单次自撤防过渡 Env 到 mtd1 @ 0x300000 并回读校验
/tmp/mtd_erase_strict /dev/mtd1 0x300000 0x40000
nandwrite -p -s 0x300000 /dev/mtd1 /tmp/env_stage1.bin
nanddump --bb skipbad -s 0x300000 -l 0x20000 -f /tmp/rb_env.bin /dev/mtd1
cmp -s /tmp/env_stage1.bin /tmp/rb_env.bin && echo "ENV_VERIFY_OK"
```

> **安全检查**：必须同时看到 **`ITB_VERIFY_OK`** 和 **`ENV_VERIFY_OK`** 后，再执行 `sync && reboot`。等待约 **35–45 秒**，设备将启动至内存过渡系统（IP **`192.168.1.1`**，免密 SSH `root`）。

### 步骤 4：在内存过渡系统写入 `v4.0.9` 正式固件

#### 方式 1：macOS / Linux / Git Bash（一键脚本，推荐）
```bash
chmod +x g100s-migrate-464m.sh
./g100s-migrate-464m.sh --check --dir .
./g100s-migrate-464m.sh --stage2 --clean --dir .
```

#### 方式 2：Windows PowerShell（等价手工命令）
1. 上传正式版固件到光猫内存 `/tmp/`：
   ```powershell
   scp -O G100SP-17N3-512M-sysupgrade.bin root@192.168.1.1:/tmp/sysupgrade.bin
   ssh root@192.168.1.1
   ```
2. 在光猫 SSH 中依次执行：
   ```sh
   set -e
   grep -q 'zte,g100s-17n3' /proc/device-tree/compatible
   grep -q '^mtd7: 01000000 .* "kernel"' /proc/mtd
   grep -q '^mtd8: 1d000000 .* "ubi"' /proc/mtd
   ! grep -qE ' (/overlay|ubi0:rootfs) ' /proc/mounts
   [ -z "$(ls -d /sys/class/ubi/ubi[0-9]* 2>/dev/null)" ]

   sysupgrade -T -n /tmp/sysupgrade.bin
   ubiformat /dev/mtd8 -y

   /usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config
   fw_setenv -c /tmp/fw_env.config -s - <<'ENVEOF'
   zwrt_load_k nand read 0x88000000 0x1c00000 0xf00000
   zwrt_boot bootm 0x88000000#config-1
   bootcmd run zwrt_load_k zwrt_boot
   zwrt_disarm
   zwrt_mig_disarm
   zwrt_perm
   zwrt_arm1
   zwrt_arm2
   zwrt_try1
   zwrt_try2
   zwrt_rescue
   ENVEOF
   fw_printenv -c /tmp/fw_env.config bootcmd zwrt_load_k zwrt_boot

   sysupgrade -n /tmp/sysupgrade.bin
   ```

等待 **60–90 秒** 首次初始化完成后，进入 **[第五章：首次进入后台与上网配置](#五首次进入后台与上网配置)**。

---

## 四、场景 B：日常版本升级（已是 464M 单系统）

升级前建议先在后台导出配置备份，并使用有线直连管理。此场景无需迁移、格式化或改动引导环境。

- **在线 OTA 一键升级（最推荐）**：
  - **FerroOS 4.0.x**：进入 **「系统设置 → 常规与固件」** 点击 **「检查更新」**，检测到新版后点击一键升级（自动 `usign` 验签 + SHA-256 校验）；
  - **FerroOS 3.x / 2.x**：从旧版 LuCI 首页或 SSH 执行 `zte-ota check --force && zte-ota upgrade`。
- **手动上传固件升级**：
  - **FerroOS 4.0.x**：进入 **「系统设置 → 常规与固件 → 手动上传固件刷写」**，选择对应机型的 `*-sysupgrade.bin`，常规升级勾选「保留配置」后开始刷写；
  - **FerroOS 3.x**：进入 LuCI「系统 → 备份与升级」上传 `*-sysupgrade.bin`。
- **命令行升级（可选）**：
  ```sh
  scp -O G100SP-17N3-512M-sysupgrade.bin root@192.168.100.1:/tmp/sysupgrade.bin
  ssh root@192.168.100.1 'sysupgrade -T /tmp/sysupgrade.bin && sysupgrade /tmp/sysupgrade.bin'
  ```

> **从 3.x 升级到 4.0.3 特别提示**：升级后原 `/cgi-bin/luci` 书签将失效，请直接访问 **`http://<管理IP>/`**（自动跳转 `/ferro/`）；登录密码沿用你原系统的 `root` 密码（若原系统为空密码则留空直登）。

---

## 五、首次进入后台与上网配置

1. 电脑网线直连 LAN 口，网卡设为 **自动获取 IP（DHCP）**。
2. 浏览器访问默认后台：
   - `17N3 512M`：**`http://192.168.100.1/`**
   - `17N6 512M` / `17N3 256M`：**`http://192.168.1.1/`**
3. **首次登录**：全新刷机默认 `root` 为**空密码**，直接点击登录，进后台后按弹窗设置你的管理员密码。
4. **一键满速体检**：点击顶栏 **「⚡ 一键满速优化」**，自动启用 NPU 硬件流表卸载、FullCone NAT、Wi-Fi 7 MLO / MRU、WOE 与 CPU 性能调频。

### 1. 光口认证配置（`宽带与光口 → PON 光口设置`）
- **启用内置光猫**：光猫模式保持开启（若当纯路由器使用 2.5G LAN1 作 WAN，请关闭此开关）。
- **光口接入模式**：严格按原光猫 / 局端 OLT 实际制式选择（**切勿仅凭宽带速率猜测**）。
- **运营商认证与克隆**：填入 **LOID / 密码**（移动常用 Registration ID / Password）、原光猫 **PON SN** 与 **克隆 PON MAC**（电信/联通/移动多数地区建议克隆原猫 MAC 与 SN）。
- **保存并生效** 后，先确认顶部光路状态变为 **`O5`**（GPON/XG-PON/XGS-PON）或 **`EPON_LINK_UP`**（EPON/10G-EPON），再配置拨号！

### 2. 宽带拨号或桥接切换（`宽带与光口 → 接口总览`）
- 顶部 **「上网工作模式」** 卡片支持一键在 **路由拨号** 与 **光猫桥接** 之间切换；
- 路由拨号模式点击 `WAN` 接口的 **「编辑」**，按当地运营商填写底层设备 VLAN（如 `pon.41`，无 VLAN 填 `pon`）、协议选 `PPPoE` 并填入宽带账密保存，支持页面一键 **「重拨」** 与查看 **「拨号日志」**。

### 3. Wi-Fi 7、可选插件与系统维护
- **无线设置（`无线与组网 → Wi-Fi 7 与射频`）**：支持一键开启/关闭 **MLO 双频聚合** 与 **MRU 前导码打孔**；开启 MLO 后自动合并为单一双频热点配置防误触。
- **可选插件按需开关（`系统设置 → 后台服务管理`）**：DDNSTO 远程控制、硬件加速 IPsec/VPN、网页终端 `ttyd`、SMB 共享、UPnP、DDNS、漫游、FTTR、SQM、低延迟加速均支持一键启停并实时查看内存占用。
- **软件包管理（`系统设置 → 软件包管理`）**：可直接搜索、安装与卸载 OpenWrt APK 软件与对应版本签名 `kmods`。

---

## 六、场景 C：USB-TTL 串口应急救砖

若因极端断电或误操作无法进入系统，准备 3.3V USB-TTL 模块（波特率 **`115200 8N1`**，**切勿接 VCC 供电线**，只接 TX / RX / GND）并网线直连 LAN 口：

1. 电脑设置静态 IP **`192.168.1.100`**，在 TFTP 服务器根目录放入对应板型的 `G100SP-17N3-512M-transit.itb`（17N6 请放 `G100SP-17N6-512M-transit.itb`）。
2. 给光猫通电，在串口终端按任意键中断进入 U-Boot `=>` 命令行，依次输入 4 行命令拉起内存系统：

```text
setenv ipaddr 192.168.1.1
setenv serverip 192.168.1.100
tftpboot 0x88000000 G100SP-17N3-512M-transit.itb
bootm 0x88000000#config-1
```

3. 等待约 **35 秒**，系统将从内存启动（IP `192.168.1.1`，SSH 免密 `root`），按 **[步骤 4](#步骤-4在内存过渡系统写入-v404-正式固件)** 重新写入 `*-sysupgrade.bin` 即可完整恢复。

---

## 七、常见问题

完整排障流程（打不开网页、空密码登录、重启拿不到 IP、卡 `O2/O3/EPON_WAIT_LINK`、软件中心与插件安装、NPU 硬件表说明等）请直接查阅 **[常见问题与排障速查手册（FAQ）](FAQ_TROUBLESHOOTING_ZH.md)**。
