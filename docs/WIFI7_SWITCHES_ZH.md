# G100S / G100P 的 Wi-Fi 7 开关

在 LuCI 的「光猫模块 → 硬件加速」中查看 Wi-Fi 7 设置。两个开关独立保存。**切换 MLO 会重载无线，请使用有线连接操作。** 正在编辑无线、网络或防火墙时，先应用或撤销暂存变更。

## MRU

原厂 5 GHz 页面中的 MRU 开关控制 MT7993 的自动前导码打孔策略。驱动通过 `PP_EN_CTRL` 请求固件设置策略，适用于运行中的 5 GHz EHT AP。可参阅[驱动实现](../package/kernel/mt76/woe/zte_mru.c)和 [MediaTek 的 PP 命令实现](https://github.com/mediatek/softmac_mt76/blob/f1ea401a7bed712db2d08286f9c6a030fde2fae7/mt7996/mcu.c#L8008-L8054)。

`/usr/sbin/zte-mru status` 查询策略，`set 1` 请求开启，`set 0` 请求关闭。启动设置保存在系统已有的 `/etc/modules.d/mt7996e` 模块参数 `zte_mru` 中。没有指定时沿用固件默认策略。状态接口 `/sys/kernel/debug/ieee80211/phy*/mt76/zte_mru` 的值有以下含义。

| 值 | 含义 |
| --- | --- |
| 0 | 固件最近确认关闭 |
| 1 | 固件最近确认自动策略 |
| 2 | 尚无固件确认 |
| 3 | 没有活跃的 5 GHz EHT AP |

确认策略不代表特定终端或数据帧实际采用打孔，也不能证明空口资源单元的分配结果。

## MLO

原厂开启 MLO 会联动双频合一、射频开关和 802.11be。这里保留用户原有的 2.4 GHz 与 5 GHz 热点，用一个**独立的双频同名 AP** 实现 MLO。原有热点可以不同名。以下条件不满足时，助手会说明原因，保留原配置。

- 同一无线设备上有一对启用的 mac80211 射频，分别使用 2.4 GHz 和 5 GHz 的 EHT 模式，radio 序号为 0 和 1。两频段都要有运行的 AP。
- 有一个明确可选、接入 LAN 且未开启隔离的 5 GHz WPA3-SAE 或 WPA2/WPA3 混合热点。共享口令须为 8–63 字节，不使用外置口令文件。
- 系统提供 hostapd 的 `mld_set` 接口。已有自建 MLD、重名接口、重名 SSID 或其他未应用配置时，不自动创建。

专用配置节为 `wireless.zte_wifi7_mlo`，接口名为 `zte-mld0`。SSID 默认在原 5 GHz 名称后添加 `-MLO`。若超过 32 字节则使用 `ZX-WiFi7-MLO`，避免截断多字节字符。两条链路复用创建时的 5 GHz 口令。以后修改原热点口令时，需关闭再开启专用热点以更新口令。口令不会出现在状态 JSON 或助手日志中。

专用接口使用 WPA3-SAE、强制 PMF、GCMP-256 和 SAE-EXT-KEY，禁用 802.11r。与[手工模板](WIFI7_MLO_MESH_GUIDE_ZH.md)中兼顾旧终端的配置不同，专用接口显式提供 SAE-EXT-KEY，保留普通 SAE。现有 AP 的漫游和认证设置不变。驱动对 MLD 及多链路终端跳过单链路 WOE 绑定，见[驱动补丁](../package/kernel/mt76/woe/patches/211-mt7996-zte-woe-mru.patch)。

### 冷启动地址分配

已有 AP 显式设置地址时，冷启动期间 hostapd 可能先创建 MLD，尚未掌握原有 AP 的地址。默认分配会出现地址冲突，即使动态重载曾经正常，重启后也可能只剩一条链路。

助手为 MLD 及两条链路显式保存三个互不重复的本地单播地址。[wireless.uc](../package/network/config/wifi-scripts/files/lib/netifd/wireless.uc) 先复制 `option macaddr` 给 MLD，再按 `list device` 的顺序应用两条 `list radio_macaddr`。助手以已有 5 GHz AP 的地址为优先种子，无固定值时使用可读的本机 PHY 或网卡地址。分配前排除无线配置、内核网卡、PHY 地址表以及当前无线链路已使用的地址。助手不会在状态与诊断输出中返回这些地址。

早期由本工具创建的专用接口即使没有固定地址，仍可通过本页关闭。等原有 2.4 GHz 和 5 GHz AP 都恢复后再开启，即可生成独立地址。本工具不自动改写旧接口。当前离线验证只覆盖配置和冲突处理，目标机还需重新启动并确认两个原热点及两条 MLO 链路都工作。

### 操作和回读

| 命令 | 行为 |
| --- | --- |
| `/usr/sbin/zte-wifi7 status` | 返回配置、运行链路数、忙碌状态、限制原因和上次操作错误 |
| `/usr/sbin/zte-wifi7 set-mlo 1` | 请求创建专用 AP，已正常启用时不重复写入 |
| `/usr/sbin/zte-wifi7 set-mlo 0` | 只删除名称、归属标记、类型、模式和接口名匹配的专用 AP |

命令返回单个 JSON 对象。`ok=true` 表示当前请求已被接受。若 `mlo.pending=true`，每两秒读取一次 `status`，等待 `pending=false`。不要重复提交。查看 `mlo.last_error` 和以下字段。

- `supported` 与 `reason` 表示当前操作条件及限制。`managed` 表示找到了本工具创建的配置。`configured` 表示此配置已启用。
- `active=true` 需要已启用配置及 `iw dev zte-mld0 info` 报告 AP 类型、MLD、两个不同链路 ID 和两个频段各自的信道。`links` 反映已确认的频段链路数。该验证不能证明客户端已建立多链路连接或吞吐提升。
- 操作前后比较原有 AP 的接口名和工作频段。失败时仅在配置仍与本次写入一致的情况下恢复原文件，再次重载并检查。遇到并发修改时不覆盖其他写入，需通过有线连接检查提示。临时备份只覆盖本次操作，无法代替断电恢复备份。

助手使用独立 UCI 工作目录，不提交系统或 LuCI 中其他会话的变更。无线重载使用固件的 [wifi reload](../package/network/config/wifi-scripts/files/sbin/wifi)，底层执行 netifd 的 network reload。助手不改动 LAN、桥接、防火墙或 DHCP 配置。仍需在目标机确认有线链路持续可用。

## 离线验证

在仓库根目录执行 `python3 tests/wifi7/mlo.py --uci /path/to/uci`。若没有本机 UCI，可使用 `python3 tests/wifi7/mlo.py --build-uci` 下载与仓库版本相同的 OpenWrt UCI，校验 SHA-256 后在临时目录构建 CLI。构建需要 curl、可解压 zstd 的 tar 和 C 编译器。

测试运行实际助手和 UCI 解析器，以临时配置和模拟 iw、ubus、wifi 代替设备。覆盖匿名热点、不同名射频、特殊字符口令、双频链路、三地址稳定性与避让、旧配置移除、重复请求、配置冲突、用户自建 MLD、异步状态、单链路超时、回滚及并发编辑保护。实机仍需分别核对无线服务重载、终端协商、LAN 连通性和重启持久性。
