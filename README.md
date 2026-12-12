# ZWRT · 中兴 G100S-17N3 / G100P-17N3

基于 iStoreOS 25.12.6 和 Linux 7.3.8 的社区固件，面向采用 ZX279133 平台和 MT7993 无线芯片的两款中兴光猫。可以在 LuCI 中管理光纤接入、宽带拨号、Wi-Fi 7、硬件加速和流控。

**[下载 v1.3.0](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v1.3.0)** · [文件校验清单][sums] · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [问题反馈](https://github.com/Heroicus/ZWRT-G100S-17N3/issues)

> [!WARNING]
> **先核对型号和分区。** G100S 的 464M 指 UBI 分区容量，G100P 的 256M 指整片闪存容量。两款设备的内核位置和启动环境不同，不能互刷。其他 ZX279133 机型也不适用。

## 选对固件

| 机身型号 | 闪存 / UBI | 已迁移设备的板型标识 | 兼容版本 | 升级镜像与指南 |
| --- | --- | --- | --- | --- |
| **G100S-17N3** | 512 / 464 MiB | `zte,g100s-17n3` | `2.0` | [下载 G100S .bin][s-bin] · [安装指南](docs/INSTALL_GUIDE_ZH.md) |
| **G100P-17N3** | 256 / 213 MiB | `zte,g100p-17n3-256m` | `1.0` | [下载 G100P .bin][p-bin] · [安装指南](docs/G100P_256M_PORT_ZH.md) |

**验证范围**　G100S 已保留配置升级，回读的内核和根文件系统与下载镜像逐项一致。G100P 已通过构建与离线检查，本次未在 G100P 上刷写。两款机型的过渡镜像均已核对分区、LAN1 驱动及加载顺序，未实机启动过渡环境。

<details>
<summary>查看 v1.3.0 两个升级镜像的 SHA-256</summary>

| 文件 | SHA-256 |
| --- | --- |
| G100S 464M | `b43a82f191f0717096094c9cf763397ab595b5d3ea5035f9fa3b3bd91a75a53a` |
| G100P 256M | `e183a8f59c832f6eeaeb5479a15f5718e90aef27d3da83f1768fb243d49471de` |

镜像中的系统修订号为 `r0-2d4aebd4`。对应的[固件源码](https://github.com/Heroicus/ZWRT-G100S-17N3/commit/2d4aebd4b76e335cf79f1ac1a662dd7056d7dbdf)与发布分支的差异仅涉及文档和软件源。过渡镜像与工具的校验值见[完整清单][sums]。

</details>

已经运行 OpenWrt 或 iStoreOS 的用户，可以在设备上只读核对下列信息。

```sh
cat /tmp/sysinfo/board_name
cat /proc/mtd
uci -q get 'system.@system[0].compat_version'
```

两个目标的 `kernel` 分区大小均为 `01000000`。G100S 的 `ubi` 应为 `1d000000`，G100P 应为 `0d500000`。若有额外的 `rescue` 分区、仍在使用原厂双系统，或型号、容量和兼容版本对不上，请先阅读对应迁移指南，停止常规升级。

### 怎么用发布页里的文件

- **同布局升级**用本机型号的 `*-squashfs-sysupgrade.bin`。下载后对照 [SHA256SUMS.txt][sums] 中的完整文件名和 SHA-256。Linux 使用 `sha256sum 文件名`，macOS 使用 `shasum -a 256 文件名`，Windows 使用 `Get-FileHash 文件名 -Algorithm SHA256`。
- **首次迁移或恢复**按对应型号的指南选择 `*-transit-*-initramfs.itb` 或 `*-transit-initramfs.itb` 和迁移工具。`.itb` 用来启动内存过渡系统，不能上传到日常升级页面。首次迁移会覆盖原厂分区，请先把完整备份保存到电脑并验证可读性。
- **核对软件包**可查看 [G100S 清单][s-packages] 或 [G100P 清单][p-packages]。`SHA256SUMS-464m.txt`、`SHA256SUMS-256m.txt` 和 `SHA256SUMS.tools.txt` 分别对应两组板型文件和共用工具。

## 同布局升级

1. 使用网线直连 LAN 口，先在 **系统 → 备份与升级** 导出配置。电脑同时连接光猫 Wi-Fi 和网线时，确认管理流量走网线。
2. 核对下载文件的校验值。在 **系统 → 备份与升级** 上传 `.bin`，按页面提示核对兼容性。系统拒绝镜像时不要强制刷写。
3. 同布局升级可选择保留配置。开始写入后保持供电。重启会暂时中断有线、无线和宽带连接。
4. 重新获取 DHCP 地址，优先访问实际网关。保留配置时通常沿用原 LAN 地址。全新安装的默认地址由[首次启动配置](package/zte/zte-pon-tools/files/99-zte-onu-network)决定，G100S 为 `192.168.100.1`，G100P 为 `192.168.1.1`。若管理地址与现有路由器冲突，可先单独直连光猫。首次登录后请设置自己的管理密码。

熟悉 SSH 的用户可以将已核对的镜像上传到设备的 `/tmp/sysupgrade.bin`，再**在光猫上**执行下列命令。第一条命令只做预检，成功后第二条才会写入并重启。默认保留配置，`-k` 另存已安装软件包列表。

```sh
sysupgrade -T /tmp/sysupgrade.bin && sysupgrade -k /tmp/sysupgrade.bin
```

## 光猫模块

| LuCI 页面 | 可以核对什么 |
| --- | --- |
| **概览状态** | PON 注册、业务就绪、光功率、温度、端口与流量。LOS 时隐藏无效光功率。LAN1 电口协商速率、内部 2500BASE-X 和 10G 主干分别显示。 |
| **光猫配置** | 按设备能力选择接入制式，配置认证、WAN、VLAN、NAT 与设备标识。出厂标识可以先回填到表单，核对后再应用。 |
| **硬件加速** | 对照已保存设置与当前流表、硬件连接数、WOE 站点、无线信道和带宽。可设置 MRU、MLO、TCP、CPU 调频及八级队列 SQM。 |
| **诊断维护** | 查看运行事件、诊断数据和适用制式的 OMCI 记录，导出备份。重注册、校准和停用光口可能中断业务。 |

接入制式要与运营商线路一致。XG-PON 显示 O5 时还需检查业务就绪和 WAN 地址。FTTR 状态来自驱动和模块遥测，仅凭开关或在线数无法判断实际发光状态。各字段的来源和限制见[光猫模块核对记录](docs/PON_VALIDATION_ZH.md)。

## Wi-Fi 7 与硬件加速

**追求单链路下行性能时，先用普通双频热点和 WOE。** 符合条件的流量由 NPU 直接送入无线发送队列，CPU 仍需处理回收、接收和管理帧。v1.3.0 对这两款机型默认请求启用 WOE。实际状态以运行时读数为准。

| 功能 | 行为与限制 |
| --- | --- |
| **WOE** | `woe-hw-d16` 表示硬件发送路径已启用，`idm-direct-d15` 表示使用主机发送路径。检查单链路站点数和流量期间的回收计数增量。引擎开启、发送完成和终端实收是三个不同指标。 |
| **160 MHz** | 全新未配置且硬件和主信道支持时，5 GHz 可预设 EHT160。已有无线配置保留原选择。DFS 检测期间 5 GHz 可能暂时不可见。终端也必须支持相应带宽。 |
| **MRU** | 独立控制原厂 5 GHz 开关对应的自动前导码打孔策略。界面显示固件确认结果，单帧是否使用仍取决于空口条件。 |
| **MLO** | 默认关闭。开启时原位合并同名、同口令的 2.4 GHz 和 5 GHz 主热点，沿用原名称，不新增 SSID。需要 WPA3-SAE 和强制 PMF，仅支持 WPA2 的设备会断开。多链路接口走常规无线协议栈，关闭后恢复原配置。 |

切换 MLO 请使用有线管理，等待两个频段完成重载。两条接入点链路已启动，也需要终端支持并实际关联才能使用多链路。详见 [MRU 与 MLO 开关](docs/WIFI7_SWITCHES_ZH.md)和[漫游与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md)。

### 实测与适用范围

在 G100S 开发阶段，使用同一版驱动、5 GHz 普通热点、160 MHz 带宽和 `performance` 策略，分别关闭和开启 WOE。LAN1 向无线终端发送 400 Mbps UDP，每轮 250,000 包，每包 1,400 字节，每组 6 轮。

| 指标 | WOE 关 | WOE 开 |
| --- | ---: | ---: |
| 应用层实收速率中位数 | 382.67 Mbps | 399.86 Mbps |
| 整机 CPU 忙碌率中位数 | 40.76% | 6.72% |
| 实收包数 / 发送包数 | 1,228,074 / 1,500,000 | 1,499,922 / 1,500,000 |

测试中双流 HE 终端在 80 MHz 下显示 1200.9 Mbps，切换到 160 MHz 后双向显示 2401.9 Mbps。这些是链路速率。上表测量局域网下行，未测出宽带或 2.5G 电口的吞吐上限。各轮结果和丢包记录见[无线测试报告](docs/G100_WIFI_VALIDATION_ZH.md)。

## 常见问题

**LAN1 显示 1000 Mbps，是否代表 2.5G 没有工作？**

先在光猫上运行 `ethtool lan1`，对照本机和对端的通告能力以及最终 `Speed`。内部 2500BASE-X 已连接时，外部电口仍可与千兆对端协商为 1000 Mbps。拿不到 DHCP 地址时，可从其他 LAN 口进入管理页核对 LAN1 链路状态。

**怎样判断无线下行是否走硬件？**

在有流量时和空闲时各读取一次。`stas` 是登记站点数，`hw_free` 是硬件发送缓冲区回收计数。最终收包情况要在终端测量。

```sh
head -n 1 /sys/kernel/debug/zx279133_wifi
cat /sys/module/mt7996e/parameters/zte_qidx
iw dev | grep -E 'Interface|channel'
```

**怎样退回普通发送路径？**

通过有线登录，先备份 `/etc/modules.d/mt7996e`。把该行的 `zte_woe_en=1` 改为 `zte_woe_en=0`，保留 MRU 等其他参数，重启后核对运行模式。重新开启时改回 `1` 并重启。不要混装不同构建的 `mt76`、`mt7996e` 或 `npu` 模块。

**更新软件包时提示签名或内核依赖不匹配怎么办？**

核对 `/etc/apk/repositories.d/g100s-kmods.list` 与本机固件版本。旧版软件源继续保留，旧设备无需改指向最新版。请勿关闭签名检查或强装不匹配的内核模块。

## 软件源与构建

[软件源目录](https://heroicus.github.io/ZWRT-G100S-17N3/kmods/) · [v1.3.0 签名索引](https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v1.3.0/packages.adb) · [构建工作流](.github/workflows/build-istoreos-g100s.yml)

发布流程为仓库内的 kernel 和 kmod APK 逐包签名，同时签署软件源索引。固件和过渡镜像用下载页的 SHA-256 清单核对。APK 公钥的 DER SHA-256 指纹为 `56b9ce0342b6c975d5223b160d7a9ec4b76953600908d3a165b1a2b680f12f2c`。

<details>
<summary>从源码构建两个板型</summary>

使用独立的 Linux 构建目录。参考工作流安装依赖及 Go 工具链。[G100S 配置](configs/g100s-17n3-istoreos-25.12.defconfig)和 [G100P 配置](configs/g100p-17n3-256m-istoreos-25.12.defconfig)共用一次内核编译。调频准备脚本先核对上游文件指纹，再更新此构建目录里的原生调频服务。

```bash
git clone https://github.com/Heroicus/ZWRT-G100S-17N3.git
cd ZWRT-G100S-17N3
set -euo pipefail
./scripts/feeds update -a
./scripts/feeds install -a
tools/g100s-17n3/prepare-cpufreq.sh
work=$(mktemp -d)
printf 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="%s"\n' "$(go env GOROOT)" > "$work/go.config"
tools/g100s-17n3/prepare-dual-profile.sh "$work/dual.config" "$work/go.config"
cp "$work/dual.config" .config
make defconfig
make -j4 download
make -j4
fingerprint=$(openssl pkey -pubin -in public-key.pem -outform DER | sha256sum | cut -d' ' -f1)
tools/g100s-17n3/stage-dual-release.sh "$work/result" "$fingerprint"
```

首次本地构建会生成本地签名密钥。不要提交或分享私钥。自编译镜像应使用自己签名且与内核匹配的软件源。`$work/result/release` 包含镜像、工具及校验清单，`$work/result/kmods` 包含软件包和索引。

- [无线驱动与补丁](package/kernel/mt76/woe/) · [平台内核补丁](target/linux/zte/patches-7.3/) · [光猫软件包](package/zte/)
- [构建、迁移与验证工具](tools/g100s-17n3/) · [无线测试](tests/woe/) · [LuCI 测试](tests/accel/) · [发布检查](tests/release/)

</details>

## 反馈与许可

提交问题时请注明机型、固件版本、安装方式、复现步骤和对应的运行状态。请遮盖光猫序列号、LOID、拨号账户、无线口令及设备地址。不要公开上传整机备份或原始配置。

基于 [iStoreOS](https://github.com/istoreos/istoreos)、[OpenWrt](https://openwrt.org/) 和 [ZWRT](https://github.com/fxfall/ZWRT) 的工作。感谢 [Allen-1002](https://github.com/Allen-1002) 对平台、G100P 和 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循其适用许可。

[s-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v1.3.0/istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin
[p-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v1.3.0/istoreos-zte-zx279133-zte_g100p-17n3-256m-squashfs-sysupgrade.bin
[s-packages]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v1.3.0/istoreos-zte-zx279133-zte_g100s-17n3.manifest
[p-packages]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v1.3.0/istoreos-zte-zx279133-zte_g100p-17n3-256m.manifest
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v1.3.0/SHA256SUMS.txt
