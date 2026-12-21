# 发版前前端 / rpcd / 脚本 Review（main..HEAD）

Review 范围：当前分支 `fix/fttr-zx201-gpio` 的 `main..HEAD`（HEAD `5f24b4e4a8`）前端页面、`luci-app-zte-pon` rpcd/菜单/ACL/初始化脚本、相关 JS/UI/主机测试，以及工作树内的 review 修复；不包含 dataplane Rust 业务逻辑的深度审阅（已由 dataplane/release 负责），未修改 Rust、内核、DTS。

结论：**未发现需要阻断发版的 XSS/HTML 注入、密码泄漏或命令注入问题；发现 4 项应修复的失败处理/危险操作/状态显示问题，已在本工作树修复；其余为不阻断发版的加固建议与测试覆盖建议。**

## Findings

| ID | 严重度 | 文件:行 | 状态 | 问题 / 建议 |
| --- | --- | --- | --- | --- |
| F1 | High（已修复） | `package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon:1681-1686,1722-1726,1430-1436,1739-1759,1844-1847` | **Fixed** | 复核发现多拨校验失败/密码读取失败路径此前可能只置 `failed=1` 而继续执行 WAN 暂挂、清理旧多拨接口和防火墙，然后才返回失败；UCI 写入/commit 失败也无回滚。已修：`tr/mv` 失败立即记录错误并 break；校验循环后只要 `err_msg` 或 `failed=1` 就在任何 UCI 变更前退出；新增 `md_revert_staged()` 对 `multidial/network/firewall` 做 `uci revert`（忽略不支持 revert 的环境），WAN 暂挂/恢复、旧防火墙清理失败及主写循环失败均调用；无法回滚已部分 commit 的情况在错误文案中明确提示“部分配置可能已写入，请刷新核对”，不再谎报干净失败。 |
| F2 | Medium（已修复） | `package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/olt.js:817-834` | **Fixed** | 下联光口“停止并禁用”（会关闭服务/请求关光，下挂从猫离线）以及改变下联 PON 制式/组网策略/认证方式此前直接 `olt_apply`，没有二次确认。已在 `applySettings` 加 `window.confirm` 门槛（仅在浏览器存在 confirm 时；测试桩无 window 保持原测试语义），列出当前→新值、将发生后从猫短暂离线、失败后如何改回/关闭再开启恢复。建议补一条带 window.confirm 的 UI 回归（见 F9）。 |
| F3 | Medium（已修复） | `package/zte/luci-app-zte-home/htdocs/luci-static/resources/view/zte-home/index.js:2005-2010,2040-2043` | **Fixed** | 首页 glance 将缺失 `wifi.ap5_up/ap24_up` 当成 false，旧遥测/采集异常时会误报“无线尚未开启”。已改为 `wifiReported` 判定：未上报时显示“状态未上报 / 等待无线状态上报”，不产生错误告警；正常 false 仍提示去 Wi-Fi 设置开启。 |
| F4 | Medium（已修复） | `package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/multidial.js:325-356` | **Fixed** | 应用成功后 `refreshStatus(true)` 若恰逢 3 秒轮询在途会直接返回，导致密码框/新配置/在线摘要延迟到下一次轮询才刷新。已记录 `inFlightPromise`：显式带 `syncForm` 的刷新会先等当前请求结束再重新读取，静默轮询仍去重；清理时置空 promise。 |
| F5 | Medium（遗留建议） | `package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon:1830-1847` | Open | 多拨分别 commit `multidial`、`network`、`firewall`，不是跨包原子事务；若第一个 commit 成功而后续 commit 失败，`uci revert` 只能撤销未提交 delta，无法恢复已 commit 的包。当前已如实返回“部分配置可能已写入”并尝试 revert。建议后续用配置快照/单次协调生成或启动前恢复检查，并补失败注入测试；正常路径无此失败。 |
| F6 | Medium（遗留建议） | `package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon:1612-1615` | Open | `base_ifname` 只做字符集/保留前缀校验，不检查 `/sys/class/net/<base>` 是否存在；输入拼写错误会保存一套无法拨号的配置（状态显示拨号中，不破坏 LAN）。建议在启用路径校验 `[ -d "$MULTIDIAL_SYS_NET_ROOT/$base" ]` 或由接口列表选择；需同步更新 temp sysfs 测试夹具。 |
| F7 | Low | `package/zte/luci-app-zte-pon/root/usr/share/rpcd/acl.d/luci-app-zte-pon.json:69-74,131-142`；`.../zte-pon/api.js:112-132,560-562` | Open | 最小权限遗留：t2 已移除旧 OEM Mini-OLT 启停/校准/关光 UI，但 ACL 仍保留 `/usr/sbin/zte-miniolt-ctl calibrate/enable/disable/laser-off` 写权限与 status/counters 读权限，`api.js` 仍导出未使用的 `execMiniOltCounters`/`runMiniOltAction`（`execMiniOltStatus` 仅供未注册的旧 `status.js` 兼容）。这些条目为分支前已有、且 `tests/pon/pages.cjs`/ACL 契约当前仍断言它们存在；建议后续版本协调移除旧 ACL 与兼容 helper，缩小权限面。 |
| F8 | Low | `package/zte/luci-app-zte-iptv/htdocs/luci-static/resources/view/zte-iptv/main.js:1348-1665,2103-2173`；`package/zte/luci-app-zte-pon/po/zh_Hans/zte-pon.po:1598-1609` | Open | i18n 一致性：IPTV 新增场景/确认/高级折叠文案使用字面中文，未像该文件其余字符串那样包 `_()` 并补翻译；`zte-pon.po` 新增条目未被 literal-Chinese 页面引用（项目现有多数页面遵循纯中文字面量约定）。不影响中文固件；如需英文 locale 请统一 gettext 或明确仅中文。 |
| F9 | Low | `tests/ui/test_simplified_pages.cjs:16-82`；`tests/pon/multidial_ui.cjs:278-310,439-448` | Open | 测试覆盖建议：新增跨包简化测试主要是静态/契约断言；IPTV 场景预设/确认、fwslot 两步确认、config 制式/ME332 新确认、rpcd 写入/commit 失败注入尚无独立 DOM/故障注入用例（现有 pages/olt/multidial 行为回归通过）。建议 GA 前如有时间补针对确认取消/接受和 mock UCI 半失败测试；不作为发版阻塞。 |
| F10 | Info | `package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon:1623-1629,1672-1719` | Open（已接受） | 多拨临时目录 `/tmp/zte-multidial.XXXXXX` 使用 `umask 077`、仅在成功/正常错误/trap 路径删除；极端 SIGKILL 可留 root-only 临时密码文件直至重启。建议后续启动清理陈旧目录或放到每次启动清空的 tmpfs；当前未发现 argv/响应/状态/日志泄漏密码，`md_set_secret` 走 `uci batch` stdin，测试已验证复杂密码不进 uci argv 且 status 不返回密码。 |

## 已核对无阻塞项

- **JS 语法 / minify 安全**：修改/新增的前端 JS 全部通过 `node --check`；未发现反引号模板字面量、`.innerHTML/.outerHTML/insertAdjacentHTML/document.write/eval/new Function/debugger/console.log` 等危险 sink 或调试残留（`diagnostics.js:256` 的 `/tmp/` 是固定下载路径白名单校验，不是调试路径）。
- **XSS / DOM 转义**：olt/status/multidial/home/sqm/apps/roam/iptv/fwslot 动态文本均通过 `E(...)`/`textContent`/`setText` 写入；`api.badge`/notify 亦用文本节点；apps 既有 XSS 回归测试通过；未发现新的 HTML 拼接或未转义属性。
- **密码/命令注入**：多拨用户名、名称、VLAN、优先级、接口名均在写 UCI 前严格校验；UCI key/value 均作为单个 argv 传入，不用 `eval`/`sh -c`；密码仅经 `uci batch` stdin 写入，status 只返回 `password_set`；测试覆盖引号/反斜杠/`$`/`#`/`=`/`!` 复杂密码及 argv 日志不泄漏。iptv 旧业务代码维持既有校验，新增场景只改 bridgeMap 控件并走原有 save/commit/ctl。
- **ACL**：新增仅 `luci.zte-pon.multidial_status`（read）与 `luci.zte-pon.multidial_apply`（write），无新增通配符；遗留旧权限见 F7。
- **SFP 分工**：`luci-app-zte-home/index.js`/`home.css` 保留 sfp 的 `sfp_combo`/`kind==='sfp'`/`.ports.has-sfp` 逻辑与样式，`home_rpc.inc` SFP sysfs 读取仅固定路径+128 字节缓冲，未见注入或越界；t7 的首页重新分层未回退 SFP。
- **i18n**：`luci-app-zte-fwslot/po/zh_Hans/zte-fwslot.po` 新增 31 条与代码 msgid 匹配，`msgfmt --check` 通过；旧页 literal-Chinese 约定沿用，IPTV/po 细节见 F8。
- **死代码/调试/凭据**：运行时源码未见 TODO/FIXME/debugger/硬编码凭据；测试中的密码、`/tmp` 与 mock 路径均为临时测试夹具；旧 API helper 见 F7。工作树中已存在的 `docs/architecture/10-fttr-zx279201-gm232-release-zh.md` 修改为 release 在途改动，本 review 未编辑。

## 验证命令与结果

以下均在当前工作树实际运行并应于交付时复跑：

```sh
node --check <全部修改/新增前端页面与测试 JS>      # PASS (16 files)
/bin/sh -n package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon
/bin/sh -n package/zte/luci-app-zte-pon/root/etc/init.d/zwrt-olt
shellcheck -s sh -e SC3043,SC1090,SC2046 package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon
node tests/pon/multidial_ui.cjs                   # PASS backend generation/validation + wizard
node tests/pon/pages.cjs                          # PASS overview/config/diagnostics/Mini-OLT
node tests/pon/olt_ui.cjs                         # PASS Mini-OLT rpcd + UI
python3 -B tests/pon/verify.py                    # PASS full PON host verification
node tests/home/test_zte_home.js                  # PASS home/SFP/glance/advanced
node tests/accel/test_home_apps.js                # PASS apps summary/details/XSS
node tests/accel/test_view.js                     # PASS sqm preset/tab/mode
node tests/accel/pon_runtime.js                   # PASS
node tests/wifi7/roam_ui.js                       # PASS roam simple/advanced/restore
node tests/ui/test_simplified_pages.cjs           # PASS
node tests/ui/test_global_theme.js                # PASS
python3 -B -m unittest tests.ui.test_public_copy   # PASS (docs links)
git diff --check                                  # PASS
```

## 本轮 Review 修复涉及文件

- `package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon`
- `package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/olt.js`
- `package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/multidial.js`
- `package/zte/luci-app-zte-home/htdocs/luci-static/resources/view/zte-home/index.js`
- 本 findings 文档与 README 文档索引

说明：本轮未提交、未 push、未打 tag、未触碰线上设备；交 release 统一提交/重建 GA。
