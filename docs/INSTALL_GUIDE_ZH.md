# 中兴 ZXEN G100S-17N3 / G100P-17N3 刷入原版 iStoreOS 25.12.6（`v1.0.0`）完整教程

本教程适用于 **Windows / macOS / Linux**，覆盖**原厂中兴系统免拆机直刷**、**日常 Web 一键升级**、**首次联网与全锥型 NAT / 2.5G 配置**、**签名在线 `kmod` 源安装**以及 **USB-TTL 串口救砖**全流程。

- **正式版下载**：[Releases / v1.0.0](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v1.0.0)
- **签名在线 `kmod` 源**：`https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v1.0.0/packages.adb`
- **刷完默认后台**：`http://192.168.100.1/`（默认密码 `password`，默认简体中文）
- **分区架构**：**464 MiB 单系统 UBI 布局**（`compat_version = 2.0`，可写 `/overlay` 约 **385 MiB**）

---

## 一、适用机型与安全红线（动手前必看）

- **已验证支持机型**：**ZTE ZXEN G100S-17N3**（`vid=14`）及硬件分区一致的 **ZTE ZXEN G100P-17N3**（`vid=10`）。
- **严禁跨板刷机**：切勿刷入 `F7715TV3`、`G7615`、`F7005MV3` 等其他 ZX279133 光猫。
- **三条安全红线**：
  1. **严禁擦写原厂 `/dev/mtd1` 的 `0x000000 ~ 0x2fffff` 区域**（该区域为 U-Boot 本体；U-Boot 环境变量位于 `0x300000`，大小 `0x20000`，占单个 `0x40000` 擦除块）。
  2. **全程使用网线直连 LAN 口**，刷写与重启期间**严禁断电**。
  3. 刷入 464 MiB 单系统会 `ubiformat` 覆盖 `0x2c00000 – 0x1fbfffff` 整段，原厂 `kernel2`、`rootfs2`、`framework`、`framework1` 与 **`plugin_data` 288 MiB** 会**永久丢失**且不可恢复。其中 `plugin_data` 是厂商闭源 Wi-Fi 驱动（MT7993/MT7996）与 NPU 卸载代码的唯一存放处，**务必先完整备份并保存到电脑**（见下方「刷机前必须备份的原厂分区」）。

### 464 MiB 单系统闪存分区表

| 分区 | 偏移 | 大小 | 说明 |
| --- | --- | --- | --- |
| `mtd0` – `mtd6` | `0x0000000` – `0x1bfffff` | `28 MiB` | **完整保留原厂引导、Env、出厂参数/光模块校准（`mtd3`）与 Wi-Fi 校准（`mtd4`）** |
| `mtd7` (`kernel`) | `0x1c00000` | `16 MiB` | Linux `7.3.6` 内核 FIT 槽（限制 `≤ 15 MiB`，留 1 MiB 坏块冗余） |
| `mtd8` (`ubi`) | `0x2c00000` | **`464 MiB`** | 动态 UBI 卷（`rootfs` + 约 **385 MiB** 可写 UBIFS `rootfs_data`） |
| 末尾保留区 | `0x1fc00000` | `4 MiB` | SPI-NAND 原厂坏块表（BBT），全程不触碰 |

### ⚠️ 刷机前必须备份的原厂分区（不可再生）

原厂是 14 分区布局（原厂 Telnet 下 `cat /proc/mtd` 可见 `mtd0`–`mtd13`，与刷机后 9 分区的编号**不是一套**，务必按物理偏移操作）。464 MiB 单系统会把 `0x2c00000` 以上的所有原厂分区合并覆盖：

| 原厂分区 | 物理偏移 | 大小 | 内容 | 刷机后 |
| --- | --- | --- | --- | --- |
| `plugin_data` | `0xdc00000` | **288 MiB** | 厂商闭源 Wi-Fi 驱动、应用、NPU/WOE 卸载代码 | **永久丢失** |
| `kernel2` | `0x5c00000` | 64 MiB | 原厂内核 | **永久丢失** |
| `rootfs2` | `0x5700000` | 58 MiB | 原厂根文件系统 | **永久丢失** |
| `framework` / `framework1` | `0x9c00000` / `0xbc00000` | 32 MiB × 2 | 原厂 Web 框架容器 | **永久丢失** |
| `kernel1` | `0x1c00000` | 64 MiB | 原厂备用内核（`0x2c00000` 以上部分） | 部分丢失 |
| `rootfs1` | `0x1700000` | 58 MiB | 原厂备用根文件系统 | 部分丢失 |

> **真实事故**：2026-12 有一台 G100P-17N3 的"原厂备份"只抓了 `mtd0.bin`–`mtd8.bin`（framework 段），漏掉 `plugin_data`，导致该机型原厂 Wi-Fi 驱动**永久失传**，后续无法做任何原厂卸载相关的逆向或比对。请勿重复。

**最稳的做法：刷机前把整片 512 MiB 流式拉回电脑**（设备 `/tmp` 是 tmpfs，只有约 200 MB，装不下大分区，必须流式传输、不在设备落盘）：

```sh
# 设备端（原厂 Telnet）：整片流式打包，直接写到电脑
dd if=/dev/mtd0 bs=1M 2>/dev/null | ssh 电脑用户名@电脑IP 'cat > G100S-stock-whole-512M.bin'
# 电脑端核对
shasum -a 256 G100S-stock-whole-512M.bin   # 或 sha256sum
```

**至少也要按物理偏移备份这五个分区**（`dd` 按字节偏移，不依赖 MTD 编号）：

```sh
# 设备端：逐个分区流式传回电脑（示例，先建好电脑上的 ~/G100S-stock 目录）
dump() {  # $1=偏移 $2=长度 $3=名字
  dd if=/dev/mtd0 bs=4096 skip=$(( $1 / 4096 )) count=$(( $2 / 4096 )) 2>/dev/null \
    | ssh 电脑用户名@电脑IP "cat > ~/G100S-stock/$3.bin"
  ssh 电脑用户名@电脑IP "shasum -a 256 ~/G100S-stock/$3.bin"
}
dump $((0xdc00000)) $((0x12000000)) plugin_data   # 288 MiB，最关键
dump $((0x5c00000)) $((0x4000000))  kernel2       # 64 MiB
dump $((0x5700000)) $((0x3a00000))  rootfs2       # 58 MiB
dump $((0x9c00000)) $((0x2000000))  framework     # 32 MiB
dump $((0xbc00000)) $((0x2000000))  framework1    # 32 MiB
```

> 若设备上 `nanddump` 可用，也可以把上面的 `dd` 换成 `nanddump --bb skipbad -s 偏移 -l 长度 -f - /dev/mtd0`（流式输出到 ssh）；两者备份效果一致，`dd` 更通用。

---

## 二、准备文件与校验 SHA-256

从 **[v1.0.0 Release](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v1.0.0)** 下载以下文件到电脑同一目录（日常 Web 升级只需下载 `squashfs-sysupgrade.bin` 与 `SHA256SUMS.txt`）：

- `istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin`（正式版 464M 固件）
- `istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb`（轻量 XZ 内存过渡/救砖镜像，约 10 MiB）
- `g100s-migrate-464m.sh`、`g100s_mk_env.py`、`mtd_erase_strict`（原厂直刷辅助工具）
- `SHA256SUMS.txt`

下载完成后务必先核对哈希值：
- **macOS / Linux**：
  ```bash
  shasum -a 256 -c SHA256SUMS.txt
  # 或 sha256sum -c SHA256SUMS.txt
  ```
- **Windows PowerShell**：
  ```powershell
  Get-FileHash istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin -Algorithm SHA256
  Get-FileHash istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb -Algorithm SHA256
  ```

---

## 三、场景 A：原厂中兴系统免拆机直刷（Zero-TTL）

本流程通过单次自撤防 U-Boot 过渡环境先启动到纯内存系统（不改写原厂系统槽，万一中断断电会自动回到原厂中兴系统），校验无误后再在内存系统内格式化 464 MiB UBI 并原子写入 `v1.0.0` 正式固件。

### 步骤 1：开启原厂 Telnet 并备份原厂关键分区

1. 开启光猫原厂 Telnet（参考 [Heroicus/G100S-17N3-Telnet-Persistence](https://github.com/Heroicus/G100S-17N3-Telnet-Persistence)），电脑网线直连 LAN 口（假设电脑 IP 为 `192.168.1.100`，按实际替换）。
2. 登录原厂后台提前抄录：**12 位 PON SN**、**PON MAC**、**LOID 及密码**、**宽带拨号 VLAN ID**、**PPPoE 账号密码**。
3. Telnet 登录 `192.168.1.1`，运行 `cat /proc/mtd` 核对原厂分区（确认 `mtd1` 为 `u-boot`、`mtd9` 为 `kernel1 @ 0x1c00000`、`mtd10` 为 `kernel2 @ 0x5c00000`），并备份关键分区到电脑妥善保存：

```sh
nanddump --bb skipbad -s 0x300000 -l 0x20000 -f /tmp/env_stock.bin /dev/mtd1
nanddump --bb skipbad -f /tmp/param_tags.bin /dev/mtd3
nanddump --bb skipbad -f /tmp/wlan.bin /dev/mtd4
nanddump --bb skipbad -f /tmp/usercfg.bin /dev/mtd5
```

> ⚠️ **以上只是"配置类"分区，备份完还必须备份"不可再生"的固件分区**：`plugin_data`（`0xdc00000`，288 MiB）、`kernel2`（`0x5c00000`，64 MiB）、`rootfs2`（`0x5700000`，58 MiB）、`framework`/`framework1`（`0x9c00000`/`0xbc00000`，各 32 MiB）。这些分区一旦被 464 MiB 单系统覆盖就**永久丢失**，`plugin_data` 里就是厂商闭源 Wi-Fi 驱动。具体命令见上文「刷机前必须备份的原厂分区」。

将 `/tmp/env_stock.bin` 等备份文件拷贝回电脑固件目录，并用以下命令核对原厂 Env CRC32 是否合法：
```bash
python3 g100s_mk_env.py show env_stock.bin
```
> 提示：若 `cat /proc/cmdline` 显示原厂当前正运行在 `mtd9` 而非 `mtd10`，请把下方步骤 2/3 中的 `0x1c00000` 与 `/dev/mtd9` 改为空闲槽 `0x5c00000` 与 `/dev/mtd10`。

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
wget -O transit.itb http://192.168.1.100:8000/istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb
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

> **安全检查**：必须同时看到 **`ITB_VERIFY_OK`** 和 **`ENV_VERIFY_OK`** 后，再执行：
> ```sh
> sync && reboot
> ```
> 等待约 **35–45 秒**，设备将启动至内存过渡系统（IP **`192.168.1.1`**，免密 SSH `root`）。

### 步骤 4：在内存过渡系统写入 `v1.0.0` 正式固件

#### 方式 1：macOS / Linux / Git Bash（一键脚本，推荐）
```bash
chmod +x g100s-migrate-464m.sh
./g100s-migrate-464m.sh --check --dir .
./g100s-migrate-464m.sh --stage2 --clean --dir .
```

#### 方式 2：Windows PowerShell（等价手工命令）
1. 上传正式版固件到光猫内存 `/tmp/`：
   ```powershell
   scp -O istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin root@192.168.1.1:/tmp/sysupgrade.bin
   ssh root@192.168.1.1
   ```
2. 在光猫 SSH 中依次执行：
   ```sh
   set -e
   # 1) 确认处于 464M 内存过渡环境且 mtd8 未挂载
   grep -q 'zte,g100s-17n3' /proc/device-tree/compatible
   grep -q '^mtd7: 01000000 .* "kernel"' /proc/mtd
   grep -q '^mtd8: 1d000000 .* "ubi"' /proc/mtd
   ! grep -qE ' (/overlay|ubi0:rootfs) ' /proc/mounts
   [ -z "$(ls -d /sys/class/ubi/ubi[0-9]* 2>/dev/null)" ]

   # 2) 刷前合法性预检
   sysupgrade -T -n /tmp/sysupgrade.bin

   # 3) 格式化 464 MiB UBI 分区
   ubiformat /dev/mtd8 -y

   # 4) 写入 464M 单系统永久启动命令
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

   # 5) 原子刷入 v1.0.0 正式固件并自动重启（约 30~50 秒 SSH 断开属正常）
   sysupgrade -n /tmp/sysupgrade.bin
   ```

等待 **60–90 秒** 系统首次初始化完成后，进入 **[第五章：首次联网与光猫配置](#五首次进入后台与上网配置)**。

---

## 四、场景 B：日常版本升级（已是 464M 单系统）

若设备当前已经是 464 MiB 单系统布局（SSH 查看 `cat /proc/mtd` 显示 `mtd8: 1d000000 ... "ubi"`）：

- **Web 一键升级（推荐）**：
  1. 登录后台 **系统 → 备份与升级 → 刷写新的固件**。
  2. 上传 `istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin`。
  3. 常规同系列升级可勾选「保留配置」，大跨度升级建议先导出配置备份后不保留配置干净刷入。
  4. 点击刷写后耐心等待 **60–90 秒** 自动重启完成即可。
- **命令行升级（可选）**：
  ```sh
  scp -O istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin root@192.168.100.1:/tmp/sysupgrade.bin
  ssh root@192.168.100.1 'sysupgrade -T /tmp/sysupgrade.bin && sysupgrade /tmp/sysupgrade.bin'
  ```

> 内置原子防砖逻辑 `zte_g100s_do_upgrade()` 会先将新 `rootfs` 写入 UBI `mtd8`，确认成功后再擦写 `mtd7` 内核并做 SHA-256 逐字节回读校验，最大限度避免升级中断变砖。

---

## 五、首次进入后台与上网配置

1. 电脑网线直连 LAN 口，网卡设为 **自动获取 IP（DHCP）**。
2. 浏览器访问 **`http://192.168.100.1/`**（默认密码 `password`；建议首次登录后在 **系统 → 管理权** 修改管理员密码）。
3. 点击左侧菜单 **光猫模块** 完成接入配置：

### 1. 光猫配置（`光猫模块 → 光猫配置`）
- **基础接入与认证**：
  - **启用内置光猫**：保持开启。
  - **光猫工作制式**：千兆/万兆宽带通常选 `XG-PON`；旧线路选 `GPON` 或对应 `EPON`。
  - **光猫序列号（PON SN）**：留空会自动读取本机出厂 SN；若替换原运营商光猫，可填入原光猫 12 位 SN。
  - **宽带逻辑标识（LOID） / 密码 / 注册密码**：按运营商工单填写（电信/联通多为 LOID，移动多为 Password / SN）。
- **宽带拨号与全锥型 NAT**：
  - **全锥型 NAT（FullCone NAT）**：推荐选择 **高性能全锥型 NAT**，改善主机/PC 联机游戏 NAT 类型与 P2P 连通性。
  - **NPU 硬件流量卸载**：保持 **NPU 硬件卸载**，千兆/2.5G 跑满时 CPU 占用接近 0%。
  - **WAN 拨号物理接口 / VLAN**：按当地宽带填写（如电信常见 `pon.41`，无 VLAN 标签则直接填 `pon`）。
  - **WAN 接入协议与账密**：选择 `PPPoE 拨号`（或 DHCP），填入宽带账号密码，开启 **WAN 口 MTU 钳制** 与 **IPv6 拨号**。
- 点击底部 **保存并应用**。
  > 仅修改「全锥型 NAT / 防火墙 / NPU 卸载」时，系统只会热重载防火墙，**不会重启光猫或中断光纤**。

### 2. 检查联网与 2.5G 网口（`光猫模块 → 概览状态`）
- **光路与注册状态**：显示 **`正常在线 (O5)`**、`LOID 认证通过`，接收光功率 `RX` 处于 `-27.0 ~ -8.0 dBm` 正常区间。
- **物理网口与 2.5G 桥接**：右上角显示 **`ZX279201 2.5G 桥接就绪 · 10G 骨干已锁定`**；将 2.5G 网卡/交换机接入 **`LAN1`** 即可自动协商 `2.5 Gbps`。
- **NPU 硬件加速与系统**：确认 `NPU 硬件卸载已启用`、`全锥型已生效`、`TCP BBR`。

### 3. 硬件流控与诊断维护
- **`光猫模块 → 硬件加速`**：按需开启 8 级硬件队列 **智能流控（SQM）** 与负载自适应调速（Autorate），防止 BT/P2P 下载拖慢网页与游戏。
- **`光猫模块 → 诊断维护`**：提供一键重注册光猫、执行 BOSA 光模块校准、下载原厂 `mtd3` 参数/校准分区备份、导出脱敏诊断包，以及查看 `zte-pond` 运行事件、OMCI 抓包与底层寄存器。

---

## 六、场景 C：USB-TTL 串口应急救砖

若因极端断电或误操作无法进入系统，准备 3.3V USB-TTL 模块（波特率 **`115200 8N1`**，**切勿接 VCC 供电线**，只接 TX / RX / GND）并网线直连 LAN 口：

1. 电脑设置静态 IP **`192.168.1.100`**，在 TFTP 服务器根目录放入 `istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb`。
2. 给光猫通电，在串口终端按任意键中断进入 U-Boot `=>` 命令行，依次输入 4 行命令拉起内存系统：

```text
setenv ipaddr 192.168.1.1
setenv serverip 192.168.1.100
tftpboot 0x88000000 istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb
bootm 0x88000000#config-1
```

3. 等待约 **35 秒**，系统将从内存启动（IP `192.168.1.1`，SSH 免密 `root`），直接按上文 **[场景 A · 步骤 4](#步骤-4在内存过渡系统写入-v100-正式固件)** 上传并刷入 `squashfs-sysupgrade.bin` 即可完整恢复。

---

## 七、常见问题排查（FAQ）

- **1. 概览页显示 `LOS 告警（无光信号）`？**
  - 检查光纤尾纤是否插紧、接头是否为 SC/APC（绿头）或 SC/UPC（蓝头）匹配、光纤弯折是否过小；确认入户分光器链路正常。
- **2. 一直停在 `O2 / O3 / O4` 或提示 `O7 静默`？**
  - 检查 **光猫配置 → 基础接入与认证** 中的工作制式（XG-PON vs GPON）、SN、LOID、Password 与运营商标识（`CTC` / `CMCC` / `CUCC`）是否与原厂光猫一致；部分地区需在「设备标识与伪装」同步原光猫 MAC 或将 OMCC 版本设为 `0xa0`。
- **3. 如何在线安装 Docker / CAKE / USB 网卡等内核模块（`kmod-*`）？**
  - `v1.0.0` 官方预编译固件已内置 ECDSA P-256 签名公钥并默认启用版本锁定的签名 `kmod` 源（`/etc/apk/repositories.d/g100s-kmods.list` → `https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v1.0.0/packages.adb`），与当前 `Linux 7.3.6` 内核和 `mt7996e` / `ZX279133 NPU` 零 ABI 漂移。直接执行 `apk update && apk add kmod-veth kmod-br-netfilter kmod-sched-cake` 等即可免编译安全安装。（若从源码自行编译，该文件默认注释以避免 ABI 漂移，可在 `make menuconfig` 中同构编译或通过仓库 Actions 模板自建签名源。）
- **4. 需要使用 Samba4 文件共享或网页终端（ttyd）但未自动启动？**
  - 为给 512 MiB 内存机型留足余量，`v1.0.0` 在全新未配置安装时默认关闭空闲的 `samba4`/`wsdd2`/`avahi-daemon`/`dbus`/`ttyd`（保留配置升级且已配置共享的用户不受影响）。如需使用，直接在后台 **系统 → 启动项** 开启 `samba4`（或 **服务 → 终端** 勾选启用 `ttyd`）即可。
- **5. 忘记后台密码或改错网络配置进不去后台？**
  - 通电运行状态下长按机身后部 `Reset` 孔 **10 秒** 等待重启，或接串口进入命令行执行 `firstboot -y && reboot` 恢复出厂默认（`http://192.168.100.1/`，密码 `password`）。
