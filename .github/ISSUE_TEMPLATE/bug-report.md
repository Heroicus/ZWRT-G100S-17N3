---
name: 反馈bug/问题
about: 提交前请先核对 FAQ 与最新版 v4.0.3，并附带脱敏诊断信息
title: "[BUG] [G100S/P-17N3/17N6] [v4.0.x] "
labels: ''
assignees: ''

---

## 1. 提交前自检（必选，请用 `[x]` 勾选）

> 请先阅读 **[常见问题与排障速查手册 (FAQ)](../../blob/main/docs/FAQ_TROUBLESHOOTING_ZH.md)**，90% 的登录/空密码/旧书签 404/获取不到 IP/光口未注册/装插件问题已有现成解法。

* [ ] 我已阅读 [FAQ 排障速查手册](../../blob/main/docs/FAQ_TROUBLESHOOTING_ZH.md) 并确认不是使用/配置问题
* [ ] 我已搜索过现有 Issues 和 Discussions（包含已关闭项），没有重复反馈
* [ ] 我已核对当前是否已升级到最新 Release（如 `v4.0.3`），且没有混刷不同机型/256M/512M 或上传 `.itb` 到网页升级
* [ ] 若反馈「无法拨号/WAN 未连接」，我已确认光口注册态已到达 **`O5`** 或 **`EPON_LINK_UP`**（若停在 `O2/O3/EPON_WAIT_LINK` 请先核对光制式、LOID/密码与原猫 MAC/SN）

## 2. 设备与固件信息（必填）

- **设备型号与闪存**：（如 `G100S-17N3 512M` / `G100P-17N3 256M` / `G100P-17N6 512M`）
- **固件版本**：（查看 `cat /etc/zwrt_version` 与 `cat /etc/openwrt_release`）
- **升级方式**：全新刷机 / 保留配置升级（从哪个版本升上来？）
- **上网方式**：内置光猫路由拨号 / 内置光猫桥接 / 关闭光猫用 LAN1 作 WAN

## 3. 详细描述

### (1) 具体现象与复现步骤
1.
2.

### (2) 预期行为


### (3) 脱敏诊断输出与截图（强烈建议贴出，便于一次定位）

> **安全提醒：粘贴前请务必打码删除 LOID、宽带账号/密码、完整 SN、MAC、公网 IP、DDNSTO Token 与 VPN 密钥！**

```sh
# 在路由器 SSH 执行以下命令并脱敏后粘贴输出：
cat /tmp/sysinfo/board_name /etc/zwrt_version 2>/dev/null
zte-pon-mgr status 2>/dev/null
grep -E "MemTotal|MemAvailable|AnonPages|Slab" /proc/meminfo
logread | grep -v "Get miss class=" | grep -iE "\.(err|crit|warn)|fail|error" | tail -n 40
```
