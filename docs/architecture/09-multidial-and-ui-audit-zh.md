# zte-pon 页面审计与多拨上网实现

本文记录对 `package/zte/luci-app-zte-pon` 及固件实际 LuCI 菜单的审阅结果、降低普通家庭用户操作门槛的改动，以及新增“多拨上网”页面的后端接口、UCI 模型、能力边界和验证方式。

## 1. 页面审计表

实际菜单来自各软件包的 `root/usr/share/luci/menu.d/*.json`。`luci-app-zte-pon` 本身提供以下页面；其他包/原生 LuCI 页面一并列出，避免把路由名称误认为同一个软件包。

| 菜单路由 | 页面与源码 | 用途 | 普通用户容易困惑的控件/术语 | 本轮处理 |
| --- | --- | --- | --- | --- |
| `admin/zwrt-home` 网络总览 | `luci-app-zte-home/.../zte-home/index.js`、`.../zte-home/home.css` | 网络总览、拓扑、流量、硬件状态、物理口、服务入口与全局搜索 | 首屏直接铺开拓扑/CPU 双核负载/内存/芯片指标/物理口，普通用户难以判断“现在能不能上网、哪里异常” | **已实改**：新增首屏“上网概况”卡片（上网状态/在线设备/无线状态/设备健康四块，可点击跳转）；用 `glanceAlert` 给出能照着做的异常提示（光猫未注册、宽带未连接、无线未开、温度/内存偏高）和正常确认；全光链路/硬件/物理口折叠到 `<details class="home-advanced-drawer">`“高级状态与排障”；活跃应用保留在首屏并改名“当前活跃应用”；导航分组改为“上网与光猫 / 无线、接口与安全 / 应用与系统”，新增“多拨上网”入口，文案改直白（加速与流控、全屋漫游、Wi‑Fi 设置等）。**完整保留 sfp 成员 SFP Combo 逻辑与样式（`sfp_combo`、`kind==='sfp'`、`.ports.has-sfp` 未回退）** |
| `admin/ont/config` 光猫配置 | `luci-app-zte-pon/.../config.js` | 上联光猫制式、LOID 注册、WAN 拨号、IPv6、FullCone NAT、NPU 卸载、设备克隆、光模块/OMCI/EPON 调优 | 默认第一页先出现 GEM/SN 等进阶项；LOID 与宽带账号/密码易混淆；`Registration ID`、`OMCC`、`ME 332`、`OMCI tx/ik`、`EPON OUI` 缺少解释；危险项与常用项同级；无推荐值入口 | **已实改**：重排并改写直白中文说明；新增“一键填入家庭推荐值”（只填表单，不保存）；顶部推荐步骤与“多拨上网”入口；危险总开关改写为“关闭会断开宽带”；**保存应用新增真实门槛**：改变光纤接入制式、关闭增强安全握手（ME 332）各弹独立二次确认，写明当前值→新值、风险与如何恢复；关闭总开关仍保留确认与回滚保护 |
| `admin/ont/multidial` 多拨上网 | `luci-app-zte-pon/.../multidial.js`（新增） | 配置多路 PPPoE（账号/密码/VLAN/优先级）、主备或并发模式、启停、每路状态/IP/默认出口/速率与累计流量 | 原固件只有单拨表单，没有多拨界面；系统实际无 mwan3，不能让用户误以为权重/负载均衡一定可用 | 新增整页向导、导入现有宽带账号、推荐值、确认与恢复说明、能力提示、实时状态/流量表；后端新增 rpcd 方法与 UCI 生成器 |
| `admin/ont/olt` 下联光口（Mini-OLT） | `luci-app-zte-pon/.../olt.js` | 下联 ZX279201 全光口启停、制式、从光猫认证/策略、光模块、从光猫状态、告警 | 认证方式/协议（CTC 65530、ONU-G 256、自动）和 GEM/桥接端口字段对普通用户生僻；旧页面摘要缺失，失败原因不直观 | 保留并纳入 t2 已完成改动：真实注册/认证/桥接下发摘要、完整状态列、动态配置引导、真实运行策略与异常横幅；本轮未回退 |
| `admin/ont/diagnostics` 诊断维护 | `luci-app-zte-pon/.../diagnostics.js` | 运行事件、OMCI/OAM 抓包分析、光路注册/校准/停用、分区备份、下联 zwrt-olt 只读摘要 | 旧页面把重新注册/校准/停用/分区备份与抓包同级展示；旧原厂 Mini-OLT 启停/校准/关光按钮与真实 zwrt-olt 混淆；下载分区/诊断包包含敏感身份信息却直接触发 | t2 已移除旧 OEM 操作并改为只读 zwrt-olt 摘要；本轮增加页面说明与折叠区“光路维护与备份（进阶，会短暂影响上网）”；重新注册/重载/校准/停用均有确认并写明当前模式/将发生什么/如何恢复；参数分区、校准分区、诊断包三个下载入口新增隐私确认（说明含账号/SN/MAC/报文等风险与取消方式），确认后才调用原下载逻辑 |
| `admin/ont/npu` 硬件加速 | `luci-app-zte-sqm/.../zte-sqm.js` | NPU 卸载、FullCone、调频、SQM 流控、动态调速、高级参数 | 高级参数/队列权重/DSCP/白名单等术语密集，普通用户只需默认；改错后不知道恢复 | **已实改**：默认简洁模式隐藏“自动调速/高级参数”页签（可用按钮切换高级模式并记忆到 localStorage）；把 TCP 拥塞算法、CPU 调频/最低/最高频率、AQL、队列调度 `profile`、`wan_weights`、`ds_bt_mode` 实际移到 advanced tab；高级 tab 保留全部 `strict_q0`/`q0_cap_percent`/DSCP 清洗/白名单/行为历史等；新增“一键填入家庭安全推荐值”（只改硬件卸载/FullCone/AQL，保留带宽、流控开关、权重、白名单、CPU/动态调速，不自动保存）和“恢复高级项安全默认”（仅恢复严格优先级/DSCP/分类预设，保留自定义权重/白名单/带宽/历史/CPU）；按钮说明与通知写明改了什么、不会覆盖什么、保存后异常如何恢复 |
| `admin/ont/roam` 全光无缝漫游 | `luci-app-zte-roam/.../zte-roam.js` | 漫游基础开关/预设、门限微调、防乒乓/兼容 | 门限、802.11k/v、usteer 术语需进阶理解；看不到当前选择/保存状态 | **已实改**：默认简单模式只显示漫游开关与三种推荐预设；`thresholds`/`compat` 高级页签默认隐藏，由“显示高级设置/收起高级设置”真实控制并记忆；新增状态行显示当前选择、开关状态和生效方式；新增“恢复推荐默认（均衡）”按钮，实际填回 balanced、开启 enabled、清空 8 个高级门限覆盖、重置防乒乓/兼容安全默认并通知用户手动保存；原预设点击仍只写 profile/占位（不写 shadow defaults，回归测试保持通过） |
| `admin/status/apps` 应用流量 | `luci-app-zte-sqm/.../apps.js` | 应用流量/DPI 统计 | 首屏图表/设备表/过滤搜索信息量大，普通用户只想看“用得怎么样、有没有异常” | **已实改**：保留 KPI 与常用应用墙，新增“应用流量简介（普通用户看这里）”——显示活跃设备数、具体应用数、流量最多前 3 个应用、是否发现 P2P 流量及口径说明；应用占比/24h 趋势/过滤搜索/每台设备明细全部折叠到 `<details class="zsa-more-details">`“查看详细统计”；只读说明明确不会改网络设置；保留零队列/SQM 文案约束 |
| `admin/network/zte-iptv` IPTV 专网 | `luci-app-zte-iptv/.../main.js` | 专网桥连、组播代理、单播转换、VLAN、IPoE Option 60、FCC/RTSP | 桥接/VLAN/Option 60 属运营商专网术语，误改易断电视；原三个页签直接铺开表单且应用无前置确认 | **已实改**：首屏新增“常见场景（一键填入推荐结构）”卡片：机顶盒直连光猫（纯桥接推荐）/机顶盒接路由器（IPoE 路由+端口绑定）/光猫拨号单线复用（组播代理）；前两者实际写入 bridgeMap `mode`/桥接安全选项并检查 VLAN，缺 VLAN 时提示补填不盲目应用，已有 VLAN 时进入确认后应用；只改结构不覆盖用户 VLAN/LAN 口/账号/自定义参数；三个页签的配置表单全部折叠到“运营商专网（高级）”`<details>` 并写明参数风险与恢复方式；`runMapApply` 新增确认弹窗（当前模式/将发生什么/如何恢复/取消），确认后才走原 `doMapApply`（保存→commit→ctl→刷新）；原有单线复用预设新增确认并拆为 `handleRouterSingleCablePreset`（确认）/`doRouterSingleCablePreset`（执行），恢复方法明确为停用对应服务；所有原有校验/提交/回滚路径保留 |
| `admin/system/zte-fwslot` 固件槽位 | `luci-app-zte-fwslot/.../zte-fwslot.js`、`po/zh_Hans/zte-fwslot.po` | A/B 固件槽信息与切换重启 | 原页面直接列槽位/系统/版本/序列号/状态，技术字段与状态混在一起；只有一次切换确认，未说明重启影响与恢复路径 | **已实改**：简明三卡状态（当前运行系统/下次启动系统/系统健康 + 可用槽位数）；技术槽位编号/序列号/版本表与切换说明折叠到 `<details>`；切换改为两步确认：第一步说明当前/目标系统、将发生什么（重启断网约 1–2 分钟、不擦除）、另一系统地址可能变化、如何切回；第二步“最终确认：切换并重启”才调用原 `handleSwitch`/`doSwitch`；`po/zh_Hans` 补齐全部新增 msgid 中文翻译 |
| `admin/network/network` 接口、`admin/network/wireless` 无线、`admin/network/firewall` 防火墙 | OpenWrt/LuCI feeds 原生页面（仓库外，无本仓库源码） | 原生接口/无线/防火墙配置 | 原生表单含大量网卡、VLAN、路由、无线与防火墙术语 | **未改原因**：源码不在本仓库（OpenWrt/LuCI feeds 提供），无法在本仓库改页面；多拨页只管理自己的 `network.mdial*` 接口，不替代原生页面；已由 home 首屏“上网概况”提供直白状态/入口，多拨与光猫配置提供常用场景安全默认 |
| 无菜单（旧版） | `luci-app-zte-pon/.../status.js` | 历史概览：上联光功率/SoC/物理口 + FTTR 看板 + 协议抽屉 | 含旧 SHM/OEM 遥测字段（OEM 运行库、`tx_disable` 等），当前菜单未注册 | t2 已使其 FTTR 看板优先使用 `olt_overview` 真实数据；保留作兼容/测试视图 |

### 1.1 `luci-app-zte-pon` 的 rpcd / UCI 能力映射

- `config.js`：通过 LuCI `form.Map('pon', 'network', 'firewall')` 读写 UCI `pon.main`、`network.wan`、`firewall` 默认区/WAN 区；只写入本页字段，保存应用走 `ui.changes.apply(true)` 的回滚保护流程。
- `olt.js`：通过 rpcd `luci.zte-pon` 的 `olt_overview` / `olt_apply` / `olt_set` / `olt_discover` 管理 `zwrt-olt`（UCI `/etc/config/zwrt-olt`、`/var/run/zwrt-olt/state.json`、`fault.json`）；页面不直接读文件。
- `multidial.js`：通过新增 rpcd `multidial_status` / `multidial_apply` 管理 `/etc/config/multidial`、生成的 `network.mdial1..4`、`network.md_vlan_*` 与防火墙 `wan` 区成员；页面不返回密码。
- `diagnostics.js`：通过 `zte.pon` SHM 遥测与 `zte-pon-mgr` 的 `events`、`hw-regs`、`capture-omci-json`、`apply/register/stop/calibrate/backup-*` 等命令排障；下联部分只读 `olt_overview`。
- `api.js`：共享 RPC 客户端与格式化/DDM 评估；新增 `fetchOltOverview()` 给概览看板复用。
- `root/usr/libexec/rpcd/luci.zte-pon`：scoped root 插件；新增多拨校验、UCI 生成、WAN 自动启动暂挂/恢复、能力探测与状态汇总。

## 2. 面向普通家庭用户的具体简化

### 2.1 光猫配置页

- 标签改为“上网与认证（推荐设置）/宽带拨号与网络优化/设备标识与克隆（进阶）/高级调优（慎改）”，保留原 tab id，兼容旧链接 `#auth`、`#wan_nat`、`#identity`、`#advanced`。
- 信息层级重排：每页先呈现常用项（启用、光纤制式、LOID/密码；宽带接入方式、账号、密码、IPv6、VLAN），把防火墙微调、克隆字段、OMCI/EPON 调优放到后面并标注“进阶/通常留空/慎改”。
- 新增“一键填入家庭推荐值”按钮：只填 FullCone=高性能、NPU 硬件卸载、MTU Fix、SYN 防护、IPv6 自动开启、自动校准、关闭 ME 332 降级、增强安全/OMCI 默认值；不改账号、密码、LOID、SN、工作制式，不自动保存。
- 顶部固定推荐步骤与多拨页面入口；所有容易误会的术语改为直白中文（例如“LOID 认证密码不是宽带拨号密码”“宽带密码与上面的 LOID 认证密码不是同一个”）。
- 关闭内置光猫仍走原有确认与回滚保护，文案明确“会断开宽带，配置不会丢失”。

### 2.2 诊断维护页

- 首屏先展示只读的 `zwrt-olt` 摘要、运行事件与抓包分析，并增加“普通用户先看这里”的说明条。
- 重新注册、重载、重新校准、临时停用、分区备份统一折叠到“光路维护与备份（进阶，会短暂影响上网）”，保留原有确认弹窗，并明确提示当前操作影响、会短暂断网以及备份含设备身份信息。
- 旧原厂 `zte-miniolt-ctl` 启停/紧急关光控制已在 t2 移除，避免与真实 `zwrt-olt` 激光/业务归属冲突。

### 2.3 t7 跨包实际简化（不是只写文档）

- `luci-app-zte-home`：首屏增加普通用户可读的“上网概况”（上网状态/在线设备/无线状态/设备健康）与可执行异常提示；工程化拓扑、硬件、物理口折叠到“高级状态与排障”；导航分组/文案直白并新增“多拨上网”；完整保留 sfp 成员的 SFP Combo 逻辑与样式。测试见 `tests/home/test_zte_home.js`。
- `luci-app-zte-sqm`（硬件加速）：默认简洁模式隐藏高级/自动调速页签；将 TCP/CPU/AQL/队列调度/权重/BT 抑制实际移入 advanced tab；新增“家庭安全推荐值”和“高级项安全默认”两个只填表单、不自动保存、保留自定义的按钮；说明改了什么/不会影响什么/怎么恢复。测试见 `tests/accel/test_view.js`。
- `luci-app-zte-sqm`（应用流量）：新增只读“应用流量简介”摘要（活跃设备、前 3 应用、P2P 提示、口径说明）；详细图表/趋势/搜索/设备表折叠到“查看详细统计”。测试见 `tests/accel/test_home_apps.js`。
- `luci-app-zte-roam`：默认简单模式只留开关/预设/状态；门限与兼容页签可切换高级模式并记忆；新增“恢复推荐默认（均衡）”实际清除高级覆盖并恢复安全默认，不自动保存。测试见 `tests/wifi7/roam_ui.js`。
- `luci-app-zte-iptv`：首屏三个常见场景一键填入/确认应用（只改结构不覆盖 VLAN/端口/账号）；全部运营商表单折叠到“运营商专网（高级）”；应用与单线复用均二次确认并写明当前模式/将发生什么/如何恢复，确认后才执行原 commit→ctl→刷新路径。
- `luci-app-zte-fwslot`：三卡简明状态（当前系统/下次启动/健康）＋技术字段折叠；切换重启两步确认并明确 1–2 分钟断网/不擦除/切回方法；补齐 `zh_Hans` 新增翻译。
- `config.js`：除推荐值/重排外，保存应用对“改变接入制式”和“关闭增强安全握手”增加独立二次确认（当前值→新值/风险/恢复）；`diagnostics.js` 三个备份/诊断下载入口新增含身份信息的隐私确认。
- 未改页面及原因：`admin/network/network`、`wireless`、`firewall` 是 OpenWrt/LuCI feeds 原生页面，本仓库没有其源码，强行注入前端会越过包边界且无法随版本维护；旧 `status.js` 未注册菜单，保留兼容/测试用途；`dataplane` Rust 文件与 sfp 的内核/DTS 文件不在本任务范围，未触碰。

## 3. 多拨上网：能力边界与实现

### 3.1 设备实际能力（只读探测）

- 2026-12-18 对当前 G100S-17N3 主猫只读核对：有 `/usr/sbin/pppd`、`ppp-mod-pppoe`、`netifd`、`/lib/netifd/proto/ppp.sh`、`firewall4`、`ip-full`、`/sbin/reload_config`。
- 内核配置 `target/linux/zte/zx279133/config-7.3` 有 `CONFIG_VLAN_8021Q=y`，运行时 `/sys/module/8021q` 已加载；`CONFIG_MACVLAN=m` 但当前 rootfs 未安装 `/lib/modules/7.3.8/macvlan.ko`，运行时没有 `/sys/module/macvlan`。
- 当前系统未安装 `mwan3`（无 `mwan3` 命令、无 `/etc/init.d/mwan3`，无 `/etc/config/mwan3`；仅仓库有默认关闭遗留配置的 uci-defaults 脚本），defconfig 也未选中 `luci-app-mwan3` 或 `mwan3`。
- 探测时 `free -m`：总内存约 372 MiB、可用约 205 MiB；每个 `pppd` 进程开销较小，但为避免低内存设备压力，本功能硬限制最多 4 路，且只使用原生 netifd + pppd，不引入外部依赖。
- 当前实验主猫 `/etc/config/network` 只有 `loopback`、`lan`、`zx201_conduit`，没有 `network.wan`；实现同时兼容有/无既有单拨 WAN 的情况。

### 3.2 支持范围与如实降级

- **支持**：启用/停用、1–4 路 PPPoE、每条线路名称/账号/密码、`VLAN=0` 时直接使用承载接口（默认 `pon`）、`VLAN=1..4094` 时生成 `8021q` 子接口 `pon.<vid>`、优先级 1–10、主备容灾（按优先级设置路由 metric：`10 + (priority-1)*10`）、并发多拨（所有线路 metric=10）、IPv6 仅第一路协商、WAN 自动启动暂挂与恢复、每路状态/IP/默认出口/累计字节统计/前端实时速率、错误与重载失败提示。
- **不支持或按实际能力降级**：
  - 没有 `mwan3`，并发多拨不做按权重负载均衡，也不会修改任何 mwan3 配置；页面明确提示权重仅记录不生效。主备切换完全依赖 pppd LCP 保活与 netifd 路由 metric（建议保持默认保活 `3 10`，约 30 秒发现掉线）。
  - 未安装 macvlan；需要不同源 MAC 的运营商可能无法在同一 VLAN 上并发多会话，可改用不同 VLAN 或另行安装内核模块后再评估。
  - 运营商/局端是否允许同一宽带多会话由宽带策略决定；界面说明不保证叠加带宽，失败时“停用多拨”恢复原单拨。
  - 仅暂挂显式 `network.wan` 的 `auto`；若用户另有独立的 `network.wan6` 或自定义 WAN 接口，本功能不会擅自停用它（请先在原生接口页确认）。
  - 应用后调用 `/sbin/reload_config` 重载网络/防火墙；管理 LAN（`br-lan`/lan 接口）不改动。与其他 LuCI 页面的暂存修改不合并，应用前前端会确认。

### 3.3 rpcd 接口

ACL：

- read：`luci.zte-pon.olt_overview`、`luci.zte-pon.multidial_status`
- write：`luci.zte-pon.olt_apply`、`olt_set`、`olt_discover`、`multidial_apply`

`multidial_status`（无参数）返回示例：

```json
{
  "ok": true,
  "available": { "pppoe": true, "vlan": true, "mwan3": false, "macvlan": false, "reload": true },
  "config": { "enabled": 1, "mode": "failover", "count": 2, "base_ifname": "pon", "ipv6": 1, "wan_disabled": true },
  "existing_wan": { "present": true, "proto": "pppoe", "device": "pon.41", "vlan": "41", "username": "old_user", "auto": "0" },
  "lines": [
    {
      "id": 1, "name": "主线路", "interface": "mdial1", "device": "pon.41", "l3_device": "pppoe-mdial1",
      "username": "user1@isp", "password_set": true, "vlan": 41, "priority": 1, "metric": 10,
      "enabled": true, "link_up": true, "up": true, "state": "up", "state_text": "已连接",
      "ipv4": "100.64.0.11", "default_route": true, "rx_bytes": 123456, "tx_bytes": 654321
    }
  ],
  "summary": { "configured": 2, "up": 1, "total_rx_bytes": 123456, "total_tx_bytes": 654321 }
}
```

`multidial_apply`（JSON 参数）：

```json
{
  "enabled": 1,
  "mode": "failover",
  "count": 2,
  "base_ifname": "pon",
  "ipv6": 1,
  "line1_name": "主线路", "line1_username": "user1@isp", "line1_password": "secret1", "line1_vlan": "41", "line1_priority": 1,
  "line2_name": "备用线路", "line2_username": "user2@isp", "line2_password": "secret2", "line2_vlan": "0", "line2_priority": 2,
  "line3_name": "", "line3_username": "", "line3_password": "", "line3_vlan": "0", "line3_priority": 3,
  "line4_name": "", "line4_username": "", "line4_password": "", "line4_vlan": "0", "line4_priority": 4
}
```

- 返回：`{ ok, config_saved, enabled, mode, count, wan_disabled, service_reloaded, error? }`。
- 密码留空表示保留该线路已保存密码；新线路或已清除密码时留空会失败并提示，不写出半套凭据。状态接口永不返回密码，只返回 `password_set`。
- 密码通过 `uci -q batch` 标准输入写入，不出现在 `uci` 进程参数；普通选项走 argv/UCI。
- 所有校验在写入前完成：`enabled∈{0,1}`、`mode∈{failover,balanced}`、`count∈1..4`、ASCII 账号/密码长度 1..64、VLAN 0..4094、优先级 1..10、名称非控制字符且 ≤96 字节、承载接口名合法且不得为 `lan*/br-*/fttr*/pppoe-*/mdial*/lo` 等。

### 3.4 UCI 与生成配置样例

`/etc/config/multidial`（默认安装文件 `enabled='0'`）：

```
config globals 'globals'
	option enabled '1'
	option mode 'failover'
	option count '2'
	option base_ifname 'pon'
	option ipv6 '1'
	option wan_disabled '1'
	option wan_auto_present '1'
	option wan_auto_prev '1'

config line 'line1'
	option name '主线路'
	option username 'user1@isp'
	option password 'secret1'
	option vlan '41'
	option priority '1'

config line 'line2'
	option name '备用线路'
	option username 'user2@isp'
	option password 'secret2'
	option vlan '0'
	option priority '2'
```

应用启用后生成的 `network` 片段（密码为示例，实际由接口保存且不返回前端）：

```
config device
	option name 'pon.41'
	option type '8021q'
	option ifname 'pon'
	option vid '41'

config interface 'mdial1'
	option proto 'pppoe'
	option device 'pon.41'
	option auto '1'
	option username 'user1@isp'
	option password 'secret1'
	option keepalive '3 10'
	option persist '1'
	option metric '10'
	option ipv6 '1'

config interface 'mdial2'
	option proto 'pppoe'
	option device 'pon'
	option auto '1'
	option username 'user2@isp'
	option password 'secret2'
	option keepalive '3 10'
	option persist '1'
	option metric '20'
	option ipv6 '0'
```

- 受管 UCI 范围：`multidial.line1..4`、`network.mdial1..4`、`network.md_vlan_*`、防火墙 `wan` 区的 `network` 列表中 `mdial1..4` 成员。
- 启用时若已有 `network.wan`，仅把 `network.wan.auto` 暂设为 `0`，原账号/密码/设备完全保留，并在 `multidial.globals` 记录原 `auto` 值；停用时删除受管接口/设备并仅移除 `mdial1..4` 防火墙成员，再恢复 `network.wan.auto`。停用后保留 `multidial.line*` 与 `count` 方便一键恢复，状态标为“已停用”。
- 已存在同名用户 `config device`（如 `pon.41`）时复用而不重复创建，清理只删除 `md_vlan_*` 受管 section。

### 3.5 前端页面与演示路由

- 多拨向导：`/cgi-bin/luci/admin/ont/multidial`（菜单“光猫管理 → 多拨上网”，order 15）。
- 核心控件：启用开关、路数 1–4、主备/并发模式卡片、一键填入推荐值、导入现有宽带账号、每路名称/账号/密码/VLAN/优先级、折叠的高级选项与系统能力、保存并应用、停用多拨、刷新状态、每 3 秒状态/速率刷新。
- 确认文案包含“当前模式 / 将发生什么 / 线路安排 / 如何恢复”，停用也弹出独立确认；密码输入不回显，成功后清空并显示已保存占位。
- 状态卡显示：在线线路 X/N、默认出口条数与名称、累计下行/上行、每路状态/IP/绑定接口与 VLAN/优先级与 metric/默认出口标记/实时下行上行（由连续采样差值换算）/累计流量。
- 光猫配置页顶部有“需要多拨上网？前往设置 →”链接；配置页的推荐值与多拨页的推荐值互不覆盖账号/密码/LOID。
- 多拨页复用现有 `zte-pon.css` 的 `zont-*` / `ont_olt_*` 类，没有新增样式版本，不改主题。

## 4. 验证

离线测试（不触碰主猫真实网络，仅模拟 UCI/ip/sysfs/重载脚本）：

```sh
node tests/pon/multidial_ui.cjs   # 新：多拨后端生成/校验/能力降级 + 前端向导回归
node tests/pon/olt_ui.cjs         # 保留并更新 ACL 期望
node tests/pon/pages.cjs          # 含配置推荐值/危险确认、诊断折叠/下载隐私确认等回归
node tests/ui/test_simplified_pages.cjs  # t7：跨包简化/安全预设/高级折叠/确认契约
node tests/accel/test_home_apps.js       # t7：应用流量简介 + 详细统计折叠
node tests/accel/test_view.js            # t7：SQM 高级 tab/preset/模式切换
node tests/wifi7/roam_ui.js              # t7：漫游简单模式/恢复默认 + 原预设非 shadowing
node tests/home/test_zte_home.js         # t7：首页 glance/高级折叠 + SFP 保留
python3 -B -m unittest -v tests.ui.test_public_copy
node tests/ui/test_global_theme.js
node --check <modified-js-files>
/bin/sh -n package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon
git diff --check
```

`multidial_ui.cjs` 覆盖：`list` 声明、默认状态、无效请求不写 UCI 不重载、两路 VLAN/承载接口/优先级/metric/保活/持久化生成、密码 argv/响应/状态不泄漏、空密码复用、减少路数清理、均衡模式 metric、停用清理与 `network.wan.auto` 恢复、VLAN/pppd 能力缺失拒绝、重载失败如实返回 `config_saved=true, service_reloaded=false`、前端导入现有账号、推荐值不清空密码、确认取消不提交、表单校验、应用参数顺序、状态摘要/速率计算、停用确认与状态刷新。

t7 追加验证：`tests/ui/test_simplified_pages.cjs` 检查跨包实际改动契约；`tests/home/test_zte_home.js` 验证首屏 glance 与折叠区且保留 SFP；`tests/accel/test_view.js` 验证高级字段进入 advanced tab、预设不覆盖自定义权重/调度；`tests/accel/test_home_apps.js` 验证应用简介与折叠详细统计；`tests/wifi7/roam_ui.js` 验证漫游高级切换与恢复推荐默认；`tests/pon/pages.cjs` 验证配置危险确认/诊断下载门槛；`msgfmt --check` 检查 fwslot 中文 po 通过。

## 5. 仍须真机动态验证的项目（本轮未执行）

以下均会真实改动 WAN/网络，需在队长/release 同意并具备可回滚窗口后执行：

1. 在真正有单拨 `network.wan` 的主猫上启用 2 路（一主一备），读取 `ubus call network.interface dump`、`ip route`、`/etc/ppp` 日志与拨号计数，确认原单拨自动启动被暂停，停用后恢复并能重新拨号。
2. 运营商/局端对同一宽带多会话的允许情况、同 VLAN 多拨是否需要不同源 MAC（本机当前无 macvlan），以及 VLAN 子接口上的 PPPoE 实网可达性。
3. 主备切换时延、保活参数（3 10）在真实局端上的掉线检测时间；均衡模式在本内核上实际默认路由分流效果和是否出现回程不对称。
4. 真实 LAN 客户端通过多拨线路的 NAT/防火墙转发、IPv6 仅第一路是否导致非预期路由。
5. 防火墙热重载后管理 LAN（含 LuCI/SSH）连通性，以及 `/sbin/reload_config` 与 LuCI 页面的实际交互。
6. 在真实 LuCI 浏览器加载页面检查移动端布局、保存后轮询 3 秒刷新、密码占位与成功率；本机测试使用模拟 DOM，未启动真实 LuCI/浏览器动态测试。
