// SPDX-License-Identifier: GPL-2.0-only
//! OpenWrt 25.12 APK package manager backend (`GET/POST /api/system/packages`).
//!
//! Security & anti-brick invariants:
//! - Strictly validates package names/search terms against `[a-zA-Z0-9._+-]` (max 96 chars,
//!   never starts with `-` to prevent CLI flag injection).
//! - Hard-blocks removal of core system packages (`base-files`, `zte-core`, `ferro-web`,
//!   `uhttpd`, `netifd`, `busybox`, `dropbear`, `kernel`, `procd`, `ubus`, `uci`, `dnsmasq`,
//!   `firewall4`, etc.) with `409 AUTHORITY_VIOLATION`.
//! - Direct zero-fork read of `/lib/apk/db/installed` and `/etc/apk/repositories.d/*`.
//! - Strips `LD_PRELOAD` before spawning `/usr/bin/apk`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use ferro_common::atomic_io::write_atomic_str;
use ferro_common::flock::FileLock;
use ferro_common::json::{self as ferro_json, JsonValue};
use ferro_common::manifest::{
    PkgItemStatus, PkgRestoreCounts, PkgRestoreState, RestoreOverallState, TerminalReason,
    FERRO_APK_LOCK_PATH,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::sys::setsid_current;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::BoardCapabilities;

pub const PROTECTED_CORE_PACKAGES: &[&str] = &[
    "base-files",
    "zte-core",
    "ferro-web",
    "ferro-base-defaults",
    "uhttpd",
    "netifd",
    "busybox",
    "dropbear",
    "kernel",
    "procd",
    "procd-ujail",
    "ubus",
    "ubox",
    "uci",
    "dnsmasq",
    "dnsmasq-full",
    "firewall4",
    "libc",
    "libgcc1",
    "fstools",
    "mtd",
    "apk-mbedtls",
    "apk-openssl",
    "rpcd",
    "zte-pon-core",
    "zte-pon-tools",
    "zte-pon-runtime",
    "zte-wifi7-runtime",
    "zte-sqm-runtime",
    "wpad-openssl",
    "kmod-mt7996e",
    "kmod-cfg80211",
    "kmod-mac80211",
    "ca-bundle",
    "curl",
    "ppp",
    "ppp-mod-pppoe",
    "nftables-json",
    "ubi-utils",
];

const MIN_OVERLAY_FREE_BYTES_APK: u64 = 8 * 1024 * 1024;
const MIN_OVERLAY_FREE_BYTES_PROXY_APK: u64 = 24 * 1024 * 1024;
const FERRO_PKG_RESTORE_BIN: &str = "/usr/sbin/ferro-pkg-restore";

static APK_LOCK: Mutex<()> = Mutex::new(());

fn acquire_apk_file_lock(sysroot: Option<&Path>) -> Result<FileLock, String> {
    let lock_path = resolve_path(sysroot, FERRO_APK_LOCK_PATH);
    FileLock::lock(&lock_path)
        .map_err(|e| format!("failed to acquire cross-process APK lock {}: {e}", lock_path.display()))
}

fn clear_app_enabled_on_remove(sysroot: Option<&Path>, pkg: &str) {
    let rel = match pkg {
        "frpc" => "/etc/ferro/app-frpc.json",
        "tailscale" => "/etc/ferro/app-tailscale.json",
        "lucky" => "/etc/ferro/app-lucky.json",
        _ => return,
    };
    let path = resolve_path(sysroot, rel);
    let Ok(raw) = fs::read_to_string(&path) else {
        return;
    };
    let updated = match ferro_json::parse(&raw) {
        Ok(mut val) => {
            if let Some(entries) = val.as_obj_mut() {
                if let Some((_, v)) = entries.iter_mut().find(|(k, _)| k == "enabled") {
                    *v = JsonValue::Bool(false);
                } else {
                    entries.push(("enabled".to_string(), JsonValue::Bool(false)));
                }
                val.to_json_string()
            } else {
                r#"{"enabled":false}"#.to_string()
            }
        }
        Err(_) => r#"{"enabled":false}"#.to_string(),
    };
    let _ = write_atomic_str(&path, &updated, 0o600);
}

fn spawn_pkg_restore_manual() -> Result<(), String> {
    if !Path::new(FERRO_PKG_RESTORE_BIN).exists() {
        return Err(format!("{FERRO_PKG_RESTORE_BIN} 不存在，无法触发后台恢复"));
    }
    let mut cmd = Command::new(FERRO_PKG_RESTORE_BIN);
    cmd.args(["run", "--reason", "manual"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            setsid_current();
            Ok(())
        });
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("启动 {FERRO_PKG_RESTORE_BIN} 失败: {e}"))?;
    crate::infra::sys::reap_child(child);
    Ok(())
}

/// Remove transient `/tmp/cache/apk/APKINDEX.*.tar.gz` index archives after APK
/// `update` / `install` / `remove` / `upload` operations to reclaim ~980 KiB of tmpfs RAM.
fn cleanup_apk_tmp_index_cache(sysroot: Option<&Path>) {
    let cache_dir = resolve_path(sysroot, "/tmp/cache/apk");
    let Ok(entries) = fs::read_dir(&cache_dir) else {
        return;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with("APKINDEX.") && name.ends_with(".tar.gz") {
            let _ = fs::remove_file(ent.path());
        }
    }
}

fn is_failed_restore_item(status: PkgItemStatus) -> bool {
    matches!(
        status,
        PkgItemStatus::FailedTransient
            | PkgItemStatus::FailedTerminal(
                TerminalReason::NotFound
                    | TerminalReason::AbiMismatch
                    | TerminalReason::LocalKmodsDisabled
                    | TerminalReason::NoSpace
            )
    )
}

fn is_clean_asset_status(status: &str) -> bool {
    status == "preserved" || status == "verified"
}

fn restore_has_warnings(st: &PkgRestoreState) -> bool {
    if st.dismissed {
        return false;
    }
    st.items.iter().any(|i| is_failed_restore_item(i.status))
        || st.raw_binaries.iter().any(|b| !is_clean_asset_status(&b.status))
        || st.geo_assets.iter().any(|g| !is_clean_asset_status(&g.status))
}

fn write_pkg_restore_summary(w: &mut JsonWriter, st: &PkgRestoreState) {
    let counts = st.counts();
    let failed_items: Vec<JsonValue> = st
        .items
        .iter()
        .filter(|i| is_failed_restore_item(i.status))
        .map(|i| i.to_json())
        .collect();
    let raw_bins = JsonValue::Array(st.raw_binaries.iter().map(|b| b.to_json()).collect());
    let geo_assets = JsonValue::Array(st.geo_assets.iter().map(|g| g.to_json()).collect());

    w.begin_obj();
    w.kv_str("state", st.state.as_str());
    w.kv_opt_str("reason", st.reason.as_deref());
    w.kv_u64("updated_at", st.updated_at);
    w.kv_bool("dismissed", st.dismissed);
    w.kv_bool("npu_offload_rearmed", st.npu_offload_rearmed);
    w.kv_bool("has_warnings", restore_has_warnings(st));
    w.kv_raw("counts", &counts.to_json().to_json_string());
    w.kv_raw("failed_items", &JsonValue::Array(failed_items).to_json_string());
    w.kv_raw("raw_binaries", &raw_bins.to_json_string());
    w.kv_raw("geo_assets", &geo_assets.to_json_string());
    w.end_obj();
}

fn resolve_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

pub fn is_valid_search_query(q: &str) -> bool {
    !q.is_empty()
        && q.len() <= 96
        && !q.starts_with('-')
        && !q.chars().any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\'))
}

pub struct CuratedPkg {
    pub name: &'static str,
    pub zh_name: &'static str,
    pub zh_desc: &'static str,
    pub category: &'static str,
    pub install_pkgs: &'static [&'static str],
    pub tags: &'static str,
}

pub const CURATED_CATALOG: &[CuratedPkg] = &[
    // 组网远程 (mesh_remote)
    CuratedPkg {
        name: "ddnsto",
        zh_name: "DDNSTO 远程控制",
        zh_desc: "无需公网 IP，出门用浏览器直连光猫后台与内网设备（官方签名源）",
        category: "mesh_remote",
        install_pkgs: &["ddnsto"],
        tags: "远程 穿透 内网穿透 手机访问 后台",
    },
    CuratedPkg {
        name: "prplmesh-helper",
        zh_name: "EasyMesh 异品牌组网 (prplMesh)",
        zh_desc: "标准 EasyMesh R2+ 协议栈与自动纳管工具，含 prplmesh 核心与全部依赖（官方签名源）",
        category: "mesh_remote",
        install_pkgs: &["prplmesh-helper"],
        tags: "mesh 组网 漫游 easymesh prplmesh 副路由",
    },
    CuratedPkg {
        name: "tailscale",
        zh_name: "Tailscale 异地组网",
        zh_desc: "零配置点对点内网穿透，跨宽带安全直连家里电脑和 NAS",
        category: "mesh_remote",
        install_pkgs: &["tailscale"],
        tags: "穿透 异地 组网 vpn 内网",
    },
    CuratedPkg {
        name: "zerotier",
        zh_name: "ZeroTier 虚拟局域网",
        zh_desc: "搭建跨地域虚拟二层局域网，适合远程访问与联机",
        category: "mesh_remote",
        install_pkgs: &["zerotier"],
        tags: "虚拟局域网 穿透 组网 联机",
    },
    CuratedPkg {
        name: "frpc",
        zh_name: "FRP 内网穿透客户端",
        zh_desc: "连接自建公网服务器，将内网端口或网页服务映射到公网",
        category: "mesh_remote",
        install_pkgs: &["frpc"],
        tags: "穿透 映射 公网 反向代理",
    },
    CuratedPkg {
        name: "wireguard-tools",
        zh_name: "WireGuard VPN 工具",
        zh_desc: "轻量级高性能内核 VPN 配置与密钥管理工具",
        category: "mesh_remote",
        install_pkgs: &["wireguard-tools"],
        tags: "vpn 隧道 加密 异地",
    },
    CuratedPkg {
        name: "ddns-scripts",
        zh_name: "动态域名 DDNS",
        zh_desc: "公网 IP 变动时自动同步更新动态域名解析记录",
        category: "mesh_remote",
        install_pkgs: &["ddns-scripts"],
        tags: "动态域名 域名 公网",
    },
    CuratedPkg {
        name: "mwan3",
        zh_name: "多线负载均衡 (mwan3)",
        zh_desc: "支持多条宽带分流叠加与断线主备自动切换",
        category: "mesh_remote",
        install_pkgs: &["mwan3"],
        tags: "多拨 多线 叠加 负载 切换",
    },
    CuratedPkg {
        name: "miniupnpd",
        zh_name: "UPnP 自动端口映射",
        zh_desc: "允许游戏主机、BT 下载等内网设备自动申请 NAT 映射",
        category: "mesh_remote",
        install_pkgs: &["miniupnpd"],
        tags: "upnp 端口映射 nat 游戏",
    },
    CuratedPkg {
        name: "wakeonlan",
        zh_name: "局域网远程唤醒 (WOL)",
        zh_desc: "一键发送唤醒包，远程开机局域网内的台式机或 NAS",
        category: "mesh_remote",
        install_pkgs: &["wakeonlan"],
        tags: "唤醒 开机 wol 电脑",
    },
    // 下载存储 (storage_dl)
    CuratedPkg {
        name: "btrfs-progs",
        zh_name: "Btrfs 磁盘格式支持",
        zh_desc: "一次性安装 Btrfs 内核驱动与格式化工具，支持读写 Linux / 群晖 Btrfs 硬盘",
        category: "storage_dl",
        install_pkgs: &["kmod-fs-btrfs", "btrfs-progs"],
        tags: "磁盘 硬盘 格式化 btrfs 存储 群晖 usb",
    },
    CuratedPkg {
        name: "aria2",
        zh_name: "Aria2 离线下载引擎",
        zh_desc: "支持 HTTP / BT / 磁力链的多线程后台下载工具",
        category: "storage_dl",
        install_pkgs: &["aria2"],
        tags: "下载 bt 磁力 离线",
    },
    CuratedPkg {
        name: "rsync",
        zh_name: "Rsync 增量同步备份",
        zh_desc: "局域网与远程服务器之间高效的增量文件同步备份工具",
        category: "storage_dl",
        install_pkgs: &["rsync"],
        tags: "同步 备份 文件 存储",
    },
    CuratedPkg {
        name: "openssh-sftp-server",
        zh_name: "SFTP 安全文件传输",
        zh_desc: "配合 WinSCP / FileZilla 等客户端通过 SSH 直接上传下载文件",
        category: "storage_dl",
        install_pkgs: &["openssh-sftp-server"],
        tags: "sftp 文件传输 ssh 上传",
    },
    CuratedPkg {
        name: "samba4-server",
        zh_name: "Samba4 完整文件共享",
        zh_desc: "完整版 SMB 共享服务（固件已自带更省内存的轻量 ksmbd）",
        category: "storage_dl",
        install_pkgs: &["samba4-server"],
        tags: "smb 共享 网上邻居 存储",
    },
    // 网络工具 (net_tools)
    CuratedPkg {
        name: "iperf3",
        zh_name: "iPerf3 带宽测速",
        zh_desc: "精准测量内网 2.5G / 万兆有线及 Wi-Fi 7 真实吞吐速率",
        category: "net_tools",
        install_pkgs: &["iperf3"],
        tags: "测速 带宽 速率 吞吐",
    },
    CuratedPkg {
        name: "tcpdump",
        zh_name: "tcpdump 抓包分析",
        zh_desc: "实时抓取网卡报文，排查拨号、VLAN、IPTV 与转发故障必备",
        category: "net_tools",
        install_pkgs: &["tcpdump"],
        tags: "抓包 调试 诊断 排障",
    },
    CuratedPkg {
        name: "socat",
        zh_name: "Socat 端口转发中继",
        zh_desc: "轻巧强大的 IPv4 / IPv6 TCP / UDP 端口转发与中继工具",
        category: "net_tools",
        install_pkgs: &["socat"],
        tags: "端口转发 中继 ipv6 转发",
    },
    CuratedPkg {
        name: "mtr-nojson",
        zh_name: "MTR 路由与丢包诊断",
        zh_desc: "实时追踪去程每一跳的延迟与丢包情况，排查宽带卡顿",
        category: "net_tools",
        install_pkgs: &["mtr-nojson"],
        tags: "路由追踪 丢包 延迟 诊断",
    },
    CuratedPkg {
        name: "ethtool",
        zh_name: "网卡链路参数工具",
        zh_desc: "查询物理网口协商速率、双工模式与硬件统计信息",
        category: "net_tools",
        install_pkgs: &["ethtool"],
        tags: "网口 速率 网卡 诊断",
    },
    CuratedPkg {
        name: "vnstat2",
        zh_name: "vnStat 流量统计",
        zh_desc: "低开销持久化记录按小时、按日、按月的宽带流量用量",
        category: "net_tools",
        install_pkgs: &["vnstat2"],
        tags: "流量 统计 监控 宽带",
    },
    CuratedPkg {
        name: "htop",
        zh_name: "htop 交互式进程监控",
        zh_desc: "在终端实时可视化查看 CPU 核心占用、内存与进程列表",
        category: "net_tools",
        install_pkgs: &["htop"],
        tags: "监控 进程 cpu 内存 终端",
    },
    CuratedPkg {
        name: "nano-full",
        zh_name: "Nano 终端编辑器",
        zh_desc: "比 vi 更顺手的命令行文本编辑器，修改配置文件更省心",
        category: "net_tools",
        install_pkgs: &["nano-full"],
        tags: "编辑器 文本 配置 终端",
    },
    CuratedPkg {
        name: "usbutils",
        zh_name: "USB 设备检测 (lsusb)",
        zh_desc: "查看光猫 USB 口识别到的外接网卡、U 盘与硬件型号",
        category: "net_tools",
        install_pkgs: &["usbutils"],
        tags: "usb 检测 硬件 外设",
    },
    // 驱动与文件系统 (drivers_fs)
    CuratedPkg {
        name: "kmod-usb-net-rndis",
        zh_name: "USB 手机共享网络驱动 (RNDIS)",
        zh_desc: "安卓手机或随身 Wi-Fi 插光猫 USB 口直接当备用宽带（官方签名源）",
        category: "drivers_fs",
        install_pkgs: &["kmod-usb-net-rndis"],
        tags: "usb 网卡 手机 共享网络 备用宽带 驱动",
    },
    CuratedPkg {
        name: "kmod-usb-net-cdc-ncm",
        zh_name: "USB 4G/5G 上网卡驱动 (NCM)",
        zh_desc: "支持华为 / 中兴等常见高速 USB 4G/5G 网卡接入（官方签名源）",
        category: "drivers_fs",
        install_pkgs: &["kmod-usb-net-cdc-ncm"],
        tags: "4g 5g 网卡 usb 驱动",
    },
    CuratedPkg {
        name: "kmod-usb-net-qmi-wwan",
        zh_name: "高通 4G/5G 模块驱动 (QMI)",
        zh_desc: "支持移远 / 高通芯片 USB 5G/LTE 通信模块拨号（官方签名源）",
        category: "drivers_fs",
        install_pkgs: &["kmod-usb-net-qmi-wwan"],
        tags: "5g lte 模块 qmi 驱动 usb",
    },
    CuratedPkg {
        name: "kmod-fs-nfs",
        zh_name: "NFS 网络文件系统驱动",
        zh_desc: "挂载局域网 NAS 或 Linux 服务器的 NFS 共享目录（官方签名源）",
        category: "drivers_fs",
        install_pkgs: &["kmod-fs-nfs"],
        tags: "nfs 挂载 nas 驱动 文件系统",
    },
    CuratedPkg {
        name: "kmod-fs-xfs",
        zh_name: "XFS 文件系统驱动",
        zh_desc: "让光猫 USB 口支持读写 XFS 格式外接硬盘（官方签名源）",
        category: "drivers_fs",
        install_pkgs: &["kmod-fs-xfs"],
        tags: "xfs 硬盘 磁盘 驱动 文件系统",
    },
    CuratedPkg {
        name: "etherwake",
        zh_name: "EtherWake 网卡唤醒",
        zh_desc: "通过指定网口向目标 MAC 地址发送局域网唤醒帧",
        category: "drivers_fs",
        install_pkgs: &["etherwake"],
        tags: "唤醒 mac wol",
    },
    // 代理与安全 (proxy_sec)
    CuratedPkg {
        name: "ferro-ipsec-gw",
        zh_name: "硬件加速 IPsec 全局/分流网关",
        zh_desc: "调用 ZX279133 BTTL SEC AES-GCM 硬件加密引擎，支持智能大陆分流与全局代理一键切换",
        category: "proxy_sec",
        install_pkgs: &["ferro-ipsec-gw"],
        tags: "全局 代理 梯子 ipsec 分流 硬件加速",
    },
    CuratedPkg {
        name: "sing-box",
        zh_name: "sing-box 通用代理核心",
        zh_desc: "新一代多协议高性能透明代理与智能分流引擎，支持原生配置面板",
        category: "proxy_sec",
        install_pkgs: &["sing-box"],
        tags: "代理 分流 梯子 全局 隧道 tproxy",
    },
    CuratedPkg {
        name: "xray-core",
        zh_name: "Xray-core 代理核心",
        zh_desc: "支持 VLESS / VMess / Trojan / Reality 等协议的轻量透明代理引擎",
        category: "proxy_sec",
        install_pkgs: &["xray-core"],
        tags: "xray v2ray 代理 梯子 分流",
    },
    CuratedPkg {
        name: "rp-pppoe-server",
        zh_name: "PPPoE 内网拨号服务器",
        zh_desc: "爱快风格内网 PPPoE 服务端，支持账号管理、固定 IP、限速与在线踢出（默认关闭）",
        category: "mesh_remote",
        install_pkgs: &["rp-pppoe-server"],
        tags: "pppoe 拨号 服务器 账号 爱快 认证",
    },
    CuratedPkg {
        name: "kmod-nft-connlimit",
        zh_name: "单机连接数限制内核模块",
        zh_desc: "为爱快风格单机最大并发连接数限制提供 nftables 内核级支撑",
        category: "net_tools",
        install_pkgs: &["kmod-nft-connlimit"],
        tags: "连接数 限制 nft connlimit 爱快",
    },
    CuratedPkg {
        name: "smartdns",
        zh_name: "SmartDNS 智能解析",
        zh_desc: "多上游并发测速返回最快 IP，防止 DNS 污染并加速访问",
        category: "proxy_sec",
        install_pkgs: &["smartdns"],
        tags: "dns 加速 防污染 解析",
    },
    CuratedPkg {
        name: "adguardhome",
        zh_name: "AdGuard Home 广告拦截",
        zh_desc: "全屋局域网级 DNS 广告屏蔽、追踪防护与家长控制",
        category: "proxy_sec",
        install_pkgs: &["adguardhome"],
        tags: "去广告 拦截 dns 隐私",
    },
    CuratedPkg {
        name: "mosdns",
        zh_name: "MosDNS 分流解析",
        zh_desc: "基于规则的高并发 DNS 国内外分流与防污染转发引擎",
        category: "proxy_sec",
        install_pkgs: &["mosdns"],
        tags: "dns 分流 防污染 mosdns 解析",
    },
    CuratedPkg {
        name: "lucky",
        zh_name: "Lucky 端口转发与反代",
        zh_desc: "集成动态域名、反向代理、自动证书签发与端口转发的一体化网关工具",
        category: "mesh_remote",
        install_pkgs: &["lucky"],
        tags: "反向代理 端口转发 ddns 证书 公网 lucky",
    },
    CuratedPkg {
        name: "openlist",
        zh_name: "OpenList 网盘挂载",
        zh_desc: "多网盘统一挂载、WebDAV 共享与局域网影音直连服务",
        category: "storage_dl",
        install_pkgs: &["openlist"],
        tags: "网盘 挂载 webdav 影音 alist openlist",
    },
    CuratedPkg {
        name: "dockerd",
        zh_name: "Docker 容器运行时",
        zh_desc: "标准 OCI 容器引擎守护服务，支持运行轻量级自建服务容器",
        category: "net_tools",
        install_pkgs: &["dockerd"],
        tags: "docker 容器 虚拟化 镜像",
    },
    CuratedPkg {
        name: "netdata",
        zh_name: "Netdata 实时遥测",
        zh_desc: "高精度秒级系统资源、网络栈与硬件指标可视化监控面板",
        category: "net_tools",
        install_pkgs: &["netdata"],
        tags: "监控 遥测 性能 图表 netdata",
    },
    CuratedPkg {
        name: "udpxy",
        zh_name: "udpxy 组播转单播",
        zh_desc: "将运营商组播 IPTV 节目流转为 HTTP 单播流，供内网终端流畅播放",
        category: "net_tools",
        install_pkgs: &["udpxy"],
        tags: "iptv 组播 单播 电视 直播 udpxy",
    },
];

pub fn pkg_zh_meta(name: &str, raw_desc: &str) -> (String, String, &'static str) {
    if let Some(c) = CURATED_CATALOG.iter().find(|c| c.name == name) {
        return (c.zh_name.to_string(), c.zh_desc.to_string(), c.category);
    }
    let exact: Option<(&str, &str, &str)> = match name {
        "zte-core" => Some(("FerroOS 核心引擎", "纯 Rust 控制面、OTA、PON、Wi-Fi 7 与流控多合一核心", "system_core")),
        "ferro-web" => Some(("FerroOS 网页控制台", "零 LuCI 纯静态现代化路由管理界面", "system_core")),
        "ferro-base-defaults" => Some(("FerroOS 系统默认配置", "G100 系列硬件默认参数与初始化规则", "system_core")),
        "ferro-ipsec-gw" => Some(("硬件加速 IPsec 网关", "调用 BTTL SEC 密码引擎加速的 IPsec 隧道管理组件", "proxy_sec")),
        "zmeshd" => Some(("ZMesh 多协议组网主控", "轻量级多厂商统一 Mesh 控制器", "mesh_remote")),
        "zmeshd-ir" => Some(("ZMesh 协议翻译库", "多品牌 Mesh 协议转换运行库", "mesh_remote")),
        "zmesh-ctl" => Some(("ZMesh 命令行工具", "ZMesh 组网状态查询与配对控制工具", "mesh_remote")),
        "zmesh-agent" => Some(("ZMesh 组网节点代理", "子路由与 FTTR 节点纳管代理程序", "mesh_remote")),
        "prplmesh" => Some(("prplMesh 协议核心引擎", "EasyMesh 协议栈核心运行包", "mesh_remote")),
        "kmod-fs-btrfs" => Some(("Btrfs 内核文件系统驱动", "Btrfs 内核文件系统挂载驱动模块", "drivers_fs")),
        "zte-fttrd" => Some(("FTTR 从光猫管理服务", "管理下联 FTTR 光口、从光猫注册与带宽分配", "mesh_remote")),
        "zte-miniolt" => Some(("内置 Mini-OLT 引擎", "下行 GPON 光口底层控制组件", "mesh_remote")),
        "zte-pon-core" | "zte-pon-tools" | "zte-pon-runtime" => Some(("光口 PON 核心组件", "上联 XG-PON / GPON / EPON 认证与光模块诊断工具", "system_core")),
        "zte-iptv-runtime" | "zte-iptv-omcproxy" | "zte-iptv-msd" => Some(("IPTV 组播与转发组件", "运营商 IPTV 单线复用、组播代理与 UDP 转 HTTP", "net_tools")),
        "zte-sqm-runtime" | "sqm-npu-policy" | "npu-qos" => Some(("NPU 硬件流控与 QoS", "ZX279133 硬件 8 队列调度与低延迟抗缓冲膨胀", "net_tools")),
        "zte-wifi7-runtime" | "zte-roam-runtime" => Some(("Wi-Fi 7 与漫游组件", "MT7993 MLO / MRU / WOE 硬件加速与无线漫游脚本", "system_core")),
        "usteer" => Some(("Wi-Fi 无缝漫游守护", "多 AP 802.11k/v 信号引导与漫游协同服务", "mesh_remote")),
        "ttyd" => Some(("网页 SSH 终端", "直接在浏览器中打开路由器命令行终端", "net_tools")),
        "ksmbd-server" => Some(("轻量 SMB 文件共享", "低内存占用的局域网共享与网上邻居服务", "storage_dl")),
        "cifsmount" => Some(("SMB/CIFS 挂载工具", "挂载局域网共享文件夹", "storage_dl")),
        "exfat-mkfs" => Some(("exFAT 磁盘格式化工具", "支持将外接 U 盘/移动硬盘格式化为 exFAT", "storage_dl")),
        "strongswan" | "strongswan-charon" | "strongswan-swanctl" => Some(("strongSwan IPsec 服务", "标准 IKEv2 / IPsec VPN 协议守护程序", "proxy_sec")),
        "wpad-openssl" => Some(("Wi-Fi 7 无线认证服务", "支持 WPA3 / MLO 的 hostapd 与 wpa_supplicant 核心", "system_core")),
        "dnsmasq-full" | "dnsmasq" => Some(("DNS 与 DHCP 核心服务", "局域网自动分配 IP 与域名解析服务", "system_core")),
        "firewall4" => Some(("nftables 防火墙", "OpenWrt 25.12 原生防火墙与 NAT 转发规则引擎", "system_core")),
        "dropbear" => Some(("SSH 远程登录服务", "轻量级安全终端登录服务", "system_core")),
        "uhttpd" => Some(("HTTP 网页服务器", "路由器 Web 后台静态与反向代理服务", "system_core")),
        "netifd" => Some(("网络接口管理守护", "管理 LAN / WAN / PPPoE / VLAN 与网桥接口", "system_core")),
        "busybox" => Some(("基础命令工具箱", "Linux 常用核心命令行工具集合", "system_core")),
        "base-files" => Some(("系统基础配置包", "系统启动脚本、升级保护与基础目录结构", "system_core")),
        "kernel" => Some(("Linux 7.3.8 系统内核", "中兴 ZX279133 定制 Linux 7.3.8 内核", "system_core")),
        "jq" => Some(("JSON 命令行解析器", "脚本与接口调试常用的 JSON 处理工具", "net_tools")),
        "curl" => Some(("cURL 网络请求工具", "命令行 HTTP/HTTPS 下载与接口测试工具", "net_tools")),
        "bash" => Some(("Bash 增强终端壳", "功能完整的命令行 Shell 环境", "net_tools")),
        "alist" => Some(("AList / OpenList 网盘挂载", "多网盘统一挂载与 WebDAV 局域网共享服务", "storage_dl")),
        "libstdcpp6" => Some(("C++ 标准运行库", "prplMesh 等 C++ 插件必需的系统运行库（官方签名源）", "system_core")),
        _ => None,
    };
    if let Some((zn, zd, cat)) = exact {
        return (zn.to_string(), zd.to_string(), cat);
    }

    let suffix = if raw_desc.is_empty() {
        String::new()
    } else {
        format!("（{raw_desc}）")
    };
    if name.starts_with("kmod-fs-") {
        return (format!("文件系统驱动 · {}", &name[8..]), format!("Linux 内核文件系统支持模块{suffix}"), "drivers_fs");
    }
    if name.starts_with("kmod-usb-") {
        return (format!("USB 外设驱动 · {}", &name[9..]), format!("USB 网卡或外设内核驱动模块{suffix}"), "drivers_fs");
    }
    if name.starts_with("kmod-mt76") || name.starts_with("kmod-mt79") || name.starts_with("kmod-mac80211") || name.starts_with("kmod-cfg80211") {
        return (format!("无线驱动 · {name}"), format!("Wi-Fi 无线射频与协议栈内核模块{suffix}"), "drivers_fs");
    }
    if name.starts_with("kmod-zte") || name.starts_with("kmod-npu") {
        return (format!("中兴硬件驱动 · {name}"), format!("ZX279133 平台硬件加速与光口内核模块{suffix}"), "drivers_fs");
    }
    if name.starts_with("kmod-nf-") || name.starts_with("kmod-nft-") || name.starts_with("kmod-ipt-") || name.starts_with("kmod-ipsec") || name.starts_with("kmod-crypto-") {
        return (format!("网络/加密内核模块 · {}", &name[5..]), format!("内核转发、防火墙或加密扩展{suffix}"), "proxy_sec");
    }
    if name.starts_with("kmod-") {
        return (format!("内核驱动 · {}", &name[5..]), format!("Linux 内核驱动模块{suffix}"), "drivers_fs");
    }
    if name.starts_with("strongswan-") {
        return (format!("IPsec 加密模块 · {}", &name[11..]), format!("strongSwan VPN 协议与算法插件{suffix}"), "proxy_sec");
    }
    if name.starts_with("iptables-") || name.starts_with("ip6tables-") || name.starts_with("xtables-") {
        return (format!("防火墙兼容组件 · {name}"), format!("iptables / nftables 兼容规则工具{suffix}"), "proxy_sec");
    }
    if name.starts_with("lib") {
        return (format!("系统运行库 · {name}"), format!("供上层软件调用的基础共享库{suffix}"), "system_core");
    }
    if name.starts_with("luci-") {
        return (format!("旧版 LuCI 扩展 · {name}"), format!("传统 LuCI 界面包，FerroOS 4.0 无需安装{suffix}"), "system_core");
    }
    if name.starts_with("python3-") {
        return (format!("Python 扩展 · {}", &name[8..]), format!("Python 3 运行时扩展库{suffix}"), "net_tools");
    }
    (
        name.to_string(),
        if raw_desc.is_empty() { "OpenWrt 软件包".to_string() } else { raw_desc.to_string() },
        "net_tools",
    )
}

pub fn is_valid_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

pub fn is_protected_core_package(name: &str) -> bool {
    PROTECTED_CORE_PACKAGES.contains(&name)
        || name.starts_with("kernel-")
        || name.starts_with("kmod-zte-npu")
        || name.starts_with("libubus")
        || name.starts_with("libubox")
        || name.starts_with("libuci")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledPkg {
    pub name: String,
    pub version: String,
    pub description: String,
    pub size_bytes: u64,
    pub installed_size: u64,
    pub provides: Vec<String>,
    pub init_services: Vec<String>,
    pub config_files: Vec<String>,
    pub bin_paths: Vec<String>,
}

fn build_installed_set(pkgs: &[InstalledPkg]) -> HashSet<String> {
    let mut set = HashSet::with_capacity(pkgs.len() * 2);
    for p in pkgs {
        set.insert(p.name.clone());
        for prov in &p.provides {
            set.insert(prov.clone());
        }
    }
    set
}

fn is_valid_apk_dir(dir: &str) -> bool {
    !dir.is_empty()
        && !dir.contains('\\')
        && !dir.bytes().any(|b| b < 0x20 || b == 0x7f)
        && dir.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn is_valid_apk_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Parse OpenWrt 25.12 `/lib/apk/db/installed` directly (zero fork).
pub fn parse_apk_installed_db(raw: &str) -> Vec<InstalledPkg> {
    let mut pkgs = Vec::new();
    let mut cur = InstalledPkg::default();
    let mut cur_dir = String::new();

    let flush = |pkgs: &mut Vec<InstalledPkg>, cur: &mut InstalledPkg, cur_dir: &mut String| {
        cur_dir.clear();
        if !cur.name.is_empty() {
            // Prioritize `/etc/config/*` entries before other `/etc/<dir>/*` files when capping.
            cur.config_files.sort_by(|a, b| {
                let a_uci = a.starts_with("/etc/config/");
                let b_uci = b.starts_with("/etc/config/");
                b_uci.cmp(&a_uci).then_with(|| a.cmp(b))
            });
            cur.config_files.dedup();
            cur.config_files.truncate(8);
            cur.bin_paths.truncate(8);
            pkgs.push(std::mem::take(cur));
        } else {
            *cur = InstalledPkg::default();
        }
    };

    for line in raw.lines() {
        if line.is_empty() {
            flush(&mut pkgs, &mut cur, &mut cur_dir);
            continue;
        }
        if let Some(v) = line.strip_prefix("P:") {
            cur.name = v.to_string();
        } else if let Some(v) = line.strip_prefix("V:") {
            cur.version = v.to_string();
        } else if let Some(v) = line.strip_prefix("T:") {
            cur.description = v.to_string();
        } else if let Some(v) = line.strip_prefix("S:") {
            cur.size_bytes = v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("I:") {
            cur.installed_size = v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("p:") {
            for tok in v.split_ascii_whitespace() {
                if tok.starts_with("cmd:") || tok.starts_with("so:") || tok.starts_with("pc:") {
                    continue;
                }
                let prov = tok.split('=').next().unwrap_or("").trim();
                if !prov.is_empty() {
                    cur.provides.push(prov.to_string());
                }
            }
        } else if let Some(v) = line.strip_prefix("F:") {
            let trimmed = v.trim().trim_matches('/');
            if is_valid_apk_dir(trimmed) {
                cur_dir = trimmed.to_string();
            } else {
                cur_dir.clear();
            }
        } else if let Some(v) = line.strip_prefix("R:") {
            if cur_dir.is_empty() {
                continue;
            }
            let fname = v.trim();
            if !is_valid_apk_filename(fname) {
                continue;
            }
            if cur_dir == "etc/init.d" {
                if crate::app_store::generic::is_valid_service_name(fname)
                    && !cur.init_services.iter().any(|s| s == fname)
                {
                    cur.init_services.push(fname.to_string());
                }
            } else if crate::app_store::generic::is_safe_apk_config_entry(&cur_dir, fname) {
                let abs = format!("/{cur_dir}/{fname}");
                if !cur.config_files.iter().any(|p| p == &abs) {
                    cur.config_files.push(abs);
                }
            } else if matches!(cur_dir.as_str(), "usr/bin" | "usr/sbin" | "bin" | "sbin") {
                let abs = format!("/{cur_dir}/{fname}");
                if cur.bin_paths.len() < 8 && !cur.bin_paths.iter().any(|p| p == &abs) {
                    cur.bin_paths.push(abs);
                }
            }
        }
    }
    flush(&mut pkgs, &mut cur, &mut cur_dir);
    pkgs.sort_by(|a, b| a.name.cmp(&b.name));
    pkgs
}

pub fn load_installed_pkgs(sysroot: Option<&Path>) -> Vec<InstalledPkg> {
    let db_path = resolve_path(sysroot, "/lib/apk/db/installed");
    let raw = fs::read_to_string(&db_path).unwrap_or_default();
    parse_apk_installed_db(&raw)
}

fn read_apk_world(path: &Path) -> HashSet<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return HashSet::new();
    };
    let mut out = HashSet::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
            continue;
        }
        let name = t.split(['=', '<', '>', '~']).next().unwrap_or("").trim();
        if !name.is_empty() {
            out.insert(name.to_string());
        }
    }
    out
}

pub fn detect_user_installed_names(
    sysroot: Option<&Path>,
    pkgs: &[InstalledPkg],
) -> HashSet<String> {
    let rom_world_path = resolve_path(sysroot, "/rom/etc/apk/world");
    let rom_db_path = resolve_path(sysroot, "/rom/lib/apk/db/installed");
    let live_world_path = resolve_path(sysroot, "/etc/apk/world");

    let (rom_db_present, rom_pkgs) = match fs::read_to_string(&rom_db_path) {
        Ok(raw) => (
            true,
            parse_apk_installed_db(&raw)
                .into_iter()
                .map(|p| p.name)
                .collect::<HashSet<String>>(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, HashSet::new()),
        // Fail safe on non-NotFound I/O errors so ROM packages are never misclassified as user-installed.
        Err(_) => return HashSet::new(),
    };
    let has_rom = rom_world_path.exists() || rom_db_present;
    let rom_world = read_apk_world(&rom_world_path);
    let live_world = read_apk_world(&live_world_path);

    let in_world = |world: &HashSet<String>, pkg: &InstalledPkg| -> bool {
        world.contains(&pkg.name) || pkg.provides.iter().any(|pr| world.contains(pr))
    };

    let mut out = HashSet::new();
    for p in pkgs {
        if is_protected_core_package(&p.name) {
            continue;
        }
        let in_live_world = in_world(&live_world, p);
        if has_rom {
            let in_rom = rom_pkgs.contains(&p.name) || in_world(&rom_world, p);
            if !in_rom
                && (in_live_world
                    || (!p.name.starts_with("lib")
                        && !p.name.starts_with("kmod-")
                        && (!p.init_services.is_empty() || !p.bin_paths.is_empty())))
            {
                out.insert(p.name.clone());
            }
        } else if in_live_world
            || (!p.name.starts_with("lib")
                && !p.name.starts_with("kmod-")
                && !p.init_services.is_empty())
        {
            out.insert(p.name.clone());
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApkSearchHit {
    pub name: String,
    pub version: String,
    pub description: String,
    pub installed: bool,
}

/// Strip trailing OpenWrt/APK release suffix `-r<digits>` (e.g. `-r1`, `-r27`).
fn strip_apk_rev_suffix(pkg_ver: &str) -> &str {
    if let Some(pos) = pkg_ver.rfind("-r") {
        let rev = &pkg_ver[pos + 2..];
        if !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()) {
            return &pkg_ver[..pos];
        }
    }
    pkg_ver
}

/// Split an OpenWrt APK `name-version` token from the RIGHT so package names containing
/// hyphen+digit segments (e.g. `ntfs-3g-2022.10.3-r1`, `kmod-8021q-7.3.8-r27`,
/// `kmod-fs-9p-7.3.8-r1`, `python3-2to3-3.11.9-r1`) are never truncated.
pub fn split_apk_name_version(pkg_ver: &str) -> (&str, &str) {
    let stem = strip_apk_rev_suffix(pkg_ver);
    let bytes = stem.as_bytes();
    for i in (1..bytes.len().saturating_sub(1)).rev() {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            return (&pkg_ver[..i], &pkg_ver[i + 1..]);
        }
    }
    (pkg_ver, "")
}

/// Parse `apk search -v <query>` lines (`pkg-1.2.3-r1 - Short description`).
pub fn parse_apk_search_output(raw: &str, installed_set: &HashSet<String>) -> Vec<ApkSearchHit> {
    parse_apk_search_output_limit(raw, installed_set, 120)
}

fn parse_apk_search_output_limit(
    raw: &str,
    installed_set: &HashSet<String>,
    max_hits: usize,
) -> Vec<ApkSearchHit> {
    let mut hits = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let (pkg_ver, desc) = match t.split_once(" - ") {
            Some((lhs, rhs)) => (lhs.trim(), rhs.trim()),
            None => (t, ""),
        };
        if pkg_ver.is_empty() {
            continue;
        }
        let (name, version) = split_apk_name_version(pkg_ver);
        if name.is_empty() {
            continue;
        }
        hits.push(ApkSearchHit {
            installed: installed_set.contains(name),
            name: name.to_string(),
            version: version.to_string(),
            description: desc.to_string(),
        });
        if hits.len() >= max_hits {
            break;
        }
    }
    hits
}

fn read_non_custom_apk_repos(sysroot: Option<&Path>) -> Vec<String> {
    let mut repos = Vec::new();
    let main_file = resolve_path(sysroot, "/etc/apk/repositories");
    if main_file.is_file() {
        if let Ok(txt) = fs::read_to_string(&main_file) {
            for l in txt.lines() {
                let t = l.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    repos.push(t.to_string());
                }
            }
        }
    }
    let dir = resolve_path(sysroot, "/etc/apk/repositories.d");
    if dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&dir) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            files.sort();
            for f in files {
                if f.file_name().and_then(|n| n.to_str()) == Some("customfeeds.list") {
                    continue;
                }
                if let Ok(txt) = fs::read_to_string(&f) {
                    for l in txt.lines() {
                        let t = l.trim();
                        if !t.is_empty() && !t.starts_with('#') {
                            repos.push(t.to_string());
                        }
                    }
                }
            }
        }
    }
    repos
}

fn is_valid_repo_url(url: &str) -> bool {
    let has_scheme = url.starts_with("https://")
        || url.starts_with("http://")
        || url.starts_with("file://");
    has_scheme
        && url.len() <= 256
        && !url.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\' | '"' | '\''
                )
        })
}

fn is_valid_uploaded_apk_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".apk")
        && name.len() >= 5
        && name.len() <= 128
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn read_apk_repos(sysroot: Option<&Path>) -> Vec<String> {
    let mut repos = Vec::new();
    for rel in ["/etc/apk/repositories", "/etc/apk/repositories.d"] {
        let p = resolve_path(sysroot, rel);
        if p.is_file() {
            if let Ok(txt) = fs::read_to_string(&p) {
                for l in txt.lines() {
                    let t = l.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        repos.push(t.to_string());
                    }
                }
            }
        } else if p.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                files.sort();
                for f in files {
                    if let Ok(txt) = fs::read_to_string(&f) {
                        for l in txt.lines() {
                            let t = l.trim();
                            if !t.is_empty() && !t.starts_with('#') {
                                repos.push(t.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    repos
}

fn run_apk_command(args: &[&str]) -> Result<(i32, String), String> {
    let (code, mut combined, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/usr/bin/apk", args, 90_000)
            .map_err(|e| format!("failed to execute /usr/bin/apk: {e}"))?;

    if !stderr.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(stderr.trim_end());
    }
    Ok((code, combined))
}

/// `GET /api/system/packages` — return installed APK inventory, sizes, protection flags & repos.
pub fn handle_system_packages_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let db_path = resolve_path(sysroot, "/lib/apk/db/installed");
    let pkgs = load_installed_pkgs(sysroot);
    let user_installed_set = detect_user_installed_names(sysroot, &pkgs);
    let repos = read_apk_repos(sysroot);

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if db_path.exists() || !repos.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if db_path.exists() || !repos.is_empty() {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Programmed
        },
        health: HealthStatus::Healthy,
        evidence: if db_path.exists() || !repos.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "OpenWrt 25.12 APK inventory ({} installed, {} repos)",
            pkgs.len(),
            repos.len()
        ),
    };

    let installed_set = build_installed_set(&pkgs);
    let mut catalog_pkg_names: HashSet<&str> = HashSet::new();
    for c in CURATED_CATALOG {
        catalog_pkg_names.insert(c.name);
        for ip in c.install_pkgs {
            catalog_pkg_names.insert(ip);
        }
    }

    let snap = crate::app_store::generic::RuntimeSnapshot::capture(sysroot);
    let mut probe_cache: HashMap<&str, crate::app_store::generic::GenericRuntimeProbe> =
        HashMap::new();
    for p in &pkgs {
        if is_protected_core_package(&p.name) {
            continue;
        }
        let in_catalog = catalog_pkg_names.contains(p.name.as_str())
            || p.provides
                .iter()
                .any(|pr| catalog_pkg_names.contains(pr.as_str()));
        let eligible = !p.init_services.is_empty()
            || !p.config_files.is_empty()
            || !p.bin_paths.is_empty()
            || in_catalog
            || user_installed_set.contains(&p.name);
        if eligible {
            probe_cache.insert(p.name.as_str(), snap.probe(sysroot, p));
        }
    }

    let match_catalog_pkg = |c: &CuratedPkg| -> Option<&InstalledPkg> {
        pkgs.iter()
            .find(|p| p.name == c.name)
            .or_else(|| {
                c.install_pkgs
                    .iter()
                    .find_map(|ip| pkgs.iter().find(|p| p.name == *ip))
            })
            .or_else(|| {
                pkgs.iter().find(|p| {
                    p.provides.iter().any(|pr| {
                        pr == c.name || c.install_pkgs.iter().any(|ip| ip == pr)
                    })
                })
            })
    };

    let empty_probe = crate::app_store::generic::GenericRuntimeProbe::default();
    let mut w = JsonWriter::with_capacity(8192);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("package_manager", "apk");
    w.kv_u64("count", pkgs.len() as u64);
    w.key_arr("catalog");
    for c in CURATED_CATALOG {
        let all_inst = c.install_pkgs.iter().all(|p| installed_set.contains(*p));
        let matched_pkg = match_catalog_pkg(c);
        let installed_pkg = matched_pkg.map(|p| p.name.as_str()).unwrap_or("");
        let probe = matched_pkg
            .and_then(|p| probe_cache.get(p.name.as_str()))
            .unwrap_or(&empty_probe);
        w.begin_obj();
        w.kv_str("name", c.name);
        w.kv_str("installed_pkg", installed_pkg);
        w.kv_str("zh_name", c.zh_name);
        w.kv_str("zh_desc", c.zh_desc);
        w.kv_str("category", c.category);
        w.kv_bool("installed", all_inst);
        w.kv_bool("protected_core", is_protected_core_package(c.name));
        w.key_arr("install_pkgs");
        for ip in c.install_pkgs {
            w.val_str(ip);
        }
        w.end_arr();
        w.kv_str("init_service", &probe.init_service);
        w.key_arr("config_files");
        for cf in &probe.config_files {
            w.val_str(cf);
        }
        w.end_arr();
        w.key_arr("bin_paths");
        for bp in &probe.bin_paths {
            w.val_str(bp);
        }
        w.end_arr();
        w.kv_bool("running", probe.running);
        w.kv_bool("enabled", probe.enabled);
        w.kv_u64("webui_port", probe.webui_port as u64);
        w.kv_str("webui_path", &probe.webui_path);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("packages");
    for p in &pkgs {
        let (zh_name, zh_desc, category) = pkg_zh_meta(&p.name, &p.description);
        let protected = is_protected_core_package(&p.name);
        let user_installed = user_installed_set.contains(&p.name);
        let probe = probe_cache.get(p.name.as_str()).unwrap_or(&empty_probe);
        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_str("version", &p.version);
        w.kv_str("description", &p.description);
        w.kv_str("zh_name", &zh_name);
        w.kv_str("zh_desc", &zh_desc);
        w.kv_str("category", category);
        w.kv_u64("size_bytes", p.size_bytes);
        w.kv_u64("installed_size", p.installed_size);
        w.kv_bool("protected_core", protected);
        w.kv_bool("user_installed", user_installed);
        w.kv_str("init_service", &probe.init_service);
        w.key_arr("config_files");
        for cf in &probe.config_files {
            w.val_str(cf);
        }
        w.end_arr();
        w.key_arr("bin_paths");
        for bp in &probe.bin_paths {
            w.val_str(bp);
        }
        w.end_arr();
        w.kv_bool("has_bin", !p.bin_paths.is_empty());
        w.kv_bool("running", probe.running);
        w.kv_bool("enabled", probe.enabled);
        w.kv_u64("webui_port", probe.webui_port as u64);
        w.kv_str("webui_path", &probe.webui_path);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("repositories");
    for r in &repos {
        w.val_str(r);
    }
    w.end_arr();
    let restore_root = sysroot.unwrap_or_else(|| Path::new("/"));
    w.key("pkg_restore");
    match ferro_pkg_restore::read_restore_status(restore_root) {
        Some(ref st) => write_pkg_restore_summary(&mut w, st),
        None => w.val_null(),
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `GET /api/system/packages/restore` — return full post-upgrade package & raw-binary restore status.
pub fn handle_system_packages_restore_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let restore_root = sysroot.unwrap_or_else(|| Path::new("/"));
    let status_opt = ferro_pkg_restore::read_restore_status(restore_root);
    let present = status_opt.is_some();
    let (state_str, health, summary) = match &status_opt {
        Some(st) => {
            let counts = st.counts();
            let h = if restore_has_warnings(st) || st.state == RestoreOverallState::Failed {
                HealthStatus::Degraded
            } else {
                HealthStatus::Healthy
            };
            (
                st.state.as_str(),
                h,
                format!(
                    "pkg restore state={} ({}/{} done, {} pending, {} failed)",
                    st.state.as_str(),
                    counts.installed + counts.satisfied_in_rom,
                    counts.total,
                    counts.pending,
                    counts.failed_transient + counts.failed_terminal
                ),
            )
        }
        None => (
            RestoreOverallState::Idle.as_str(),
            HealthStatus::Healthy,
            "no pending or recorded package restore state".to_string(),
        ),
    };

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary,
    };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("present", present);
    if let Some(ref st) = status_opt {
        let items = JsonValue::Array(st.items.iter().map(|i| i.to_json()).collect());
        let raw_bins = JsonValue::Array(st.raw_binaries.iter().map(|b| b.to_json()).collect());
        let geo_assets = JsonValue::Array(st.geo_assets.iter().map(|g| g.to_json()).collect());
        w.kv_str("state", st.state.as_str());
        w.kv_opt_str("reason", st.reason.as_deref());
        w.kv_u64("updated_at", st.updated_at);
        w.kv_bool("dismissed", st.dismissed);
        w.kv_bool("npu_offload_rearmed", st.npu_offload_rearmed);
        w.kv_bool("has_warnings", restore_has_warnings(st));
        w.kv_raw("counts", &st.counts().to_json().to_json_string());
        w.kv_raw("items", &items.to_json_string());
        w.kv_raw("raw_binaries", &raw_bins.to_json_string());
        w.kv_raw("geo_assets", &geo_assets.to_json_string());
    } else {
        w.kv_str("state", state_str);
        w.kv_null("reason");
        w.kv_u64("updated_at", 0);
        w.kv_bool("dismissed", false);
        w.kv_bool("npu_offload_rearmed", false);
        w.kv_bool("has_warnings", false);
        w.kv_raw("counts", &PkgRestoreCounts::default().to_json().to_json_string());
        w.kv_raw("items", "[]");
        w.kv_raw("raw_binaries", "[]");
        w.kv_raw("geo_assets", "[]");
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/system/packages` — run validated APK `update` / `search` / `install` / `remove`.
pub fn handle_system_packages_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let _guard = APK_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    match action.as_str() {
        "update" => {
            let _apk_flock = match acquire_apk_file_lock(sysroot) {
                Ok(g) => g,
                Err(e) => return HttpResponse::error_json(500, "APK_LOCK_ERROR", &e, request_id),
            };
            let (exit_code, output, applied_live) = if sysroot.is_none() {
                match run_apk_command(&["update"]) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                }
            } else {
                (0, "OK: offline sysroot apk index updated".to_string(), false)
            };
            cleanup_apk_tmp_index_cache(sysroot);
            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "update");
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("repo_error", exit_code != 0);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str(
                "message",
                if exit_code == 0 {
                    "软件源索引已刷新"
                } else {
                    "刷新软件源失败"
                },
            );
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "search" => {
            let query = extract_json_string(&body, "query")
                .or_else(|| extract_json_string(&body, "keyword"))
                .or_else(|| extract_json_string(&body, "package"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !is_valid_search_query(&query) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "请输入有效的中文或英文搜索关键词（1–96 字符）",
                    request_id,
                );
            }

            let installed_raw =
                fs::read_to_string(resolve_path(sysroot, "/lib/apk/db/installed"))
                    .unwrap_or_default();
            let installed_pkgs = parse_apk_installed_db(&installed_raw);
            let installed_set = build_installed_set(&installed_pkgs);

            let q_lower = query.to_lowercase();
            let mut hits: Vec<ApkSearchHit> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();

            // 1. Match curated Chinese catalog first (supports both Chinese and English keywords).
            for c in CURATED_CATALOG {
                let hay = format!("{} {} {} {}", c.name, c.zh_name, c.zh_desc, c.tags).to_lowercase();
                if hay.contains(&q_lower) && seen.insert(c.name.to_string()) {
                    hits.push(ApkSearchHit {
                        name: c.name.to_string(),
                        version: "软件源".to_string(),
                        description: c.zh_desc.to_string(),
                        installed: c.install_pkgs.iter().all(|p| installed_set.contains(*p)),
                    });
                }
            }

            // 2. If ASCII package token, also query live `apk search -v` (or sysroot mock).
            let (exit_code, output, applied_live) = if is_valid_pkg_name(&query) {
                if let Some(root) = sysroot {
                    let mock = fs::read_to_string(root.join("tmp/apk-search.txt")).unwrap_or_default();
                    let filtered: Vec<&str> = mock
                        .lines()
                        .filter(|l| l.to_ascii_lowercase().contains(&q_lower))
                        .collect();
                    (0, filtered.join("\n"), false)
                } else {
                    match run_apk_command(&["search", "-v", &query]) {
                        Ok((c, out)) => (c, out, true),
                        Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                    }
                }
            } else {
                // Chinese query: also include any installed packages whose Chinese label matches.
                for p in &installed_pkgs {
                    let (zn, zd, _) = pkg_zh_meta(&p.name, &p.description);
                    let hay = format!("{} {} {} {}", p.name, zn, zd, p.description).to_lowercase();
                    if hay.contains(&q_lower) && seen.insert(p.name.clone()) {
                        hits.push(ApkSearchHit {
                            name: p.name.clone(),
                            version: p.version.clone(),
                            description: p.description.clone(),
                            installed: true,
                        });
                    }
                }
                (0, String::new(), false)
            };

            for h in parse_apk_search_output(&output, &installed_set) {
                if let Some(existing) = hits.iter_mut().find(|x| x.name == h.name) {
                    if !h.version.is_empty() {
                        existing.version = h.version;
                    }
                    if !h.description.is_empty() {
                        existing.description = h.description;
                    }
                } else if seen.insert(h.name.clone()) && hits.len() < 120 {
                    hits.push(h);
                }
            }

            let mut w = JsonWriter::with_capacity(output.len() + 1024);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0 || !hits.is_empty());
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "search");
            w.kv_str("query", &query);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("repo_error", exit_code != 0);
            w.kv_bool("applied_live", applied_live);
            w.key_arr("results");
            for h in &hits {
                let (zh_name, zh_desc, category) = pkg_zh_meta(&h.name, &h.description);
                let install_pkgs: &[&str] = CURATED_CATALOG
                    .iter()
                    .find(|c| c.name == h.name)
                    .map(|c| c.install_pkgs)
                    .unwrap_or(&[]);
                w.begin_obj();
                w.kv_str("name", &h.name);
                w.kv_str("version", &h.version);
                w.kv_str("description", &h.description);
                w.kv_str("zh_name", &zh_name);
                w.kv_str("zh_desc", &zh_desc);
                w.kv_str("category", category);
                w.kv_bool("installed", h.installed);
                if !install_pkgs.is_empty() {
                    w.key_arr("install_pkgs");
                    for ip in install_pkgs {
                        w.val_str(ip);
                    }
                    w.end_arr();
                }
                w.end_obj();
            }
            w.end_arr();
            w.kv_str("output", &output);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "install" => {
            let pkg_raw = extract_json_string(&body, "package")
                .or_else(|| extract_json_string(&body, "name"))
                .unwrap_or_default();
            let mut pkg_list: Vec<String> = Vec::new();
            for token in pkg_raw.split(',') {
                let t = token.trim();
                if t.is_empty() {
                    continue;
                }
                if !is_valid_pkg_name(t) || pkg_list.len() >= 8 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "package name must match [a-zA-Z0-9._+-] (1..96 chars)",
                        request_id,
                    );
                }
                if !pkg_list.iter().any(|x| x == t) {
                    pkg_list.push(t.to_string());
                }
            }
            if pkg_list.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "package name must match [a-zA-Z0-9._+-] (1..96 chars)",
                    request_id,
                );
            }
            // Also expand single curated alias like `btrfs-progs` when caller passed its bundle.
            let pkg_joined = pkg_list.join(" ");
            if sysroot.is_none() {
                let min_free = if pkg_list
                    .iter()
                    .any(|p| matches!(p.as_str(), "sing-box" | "xray-core" | "xray" | "mihomo"))
                {
                    MIN_OVERLAY_FREE_BYTES_PROXY_APK
                } else {
                    MIN_OVERLAY_FREE_BYTES_APK
                };
                let avail_opt = crate::live_hw::fs_avail_bytes(Path::new("/overlay"))
                    .or_else(|| crate::live_hw::fs_avail_bytes(Path::new("/")));
                if let Some(avail) = avail_opt {
                    if avail < min_free {
                        return HttpResponse::error_json(
                            507,
                            "INSUFFICIENT_SPACE",
                            &format!(
                                "闪存可用空间不足 {} MiB（当前剩余 {} MiB），已中止安装",
                                min_free / (1024 * 1024),
                                avail / (1024 * 1024)
                            ),
                            request_id,
                        );
                    }
                }
            }
            let (exit_code, output, applied_live) = {
                let _apk_flock = match acquire_apk_file_lock(sysroot) {
                    Ok(g) => g,
                    Err(e) => return HttpResponse::error_json(500, "APK_LOCK_ERROR", &e, request_id),
                };
                if sysroot.is_none() {
                    let mut args: Vec<&str> = Vec::with_capacity(pkg_list.len() + 2);
                    args.push("add");
                    args.push("--");
                    for p in &pkg_list {
                        args.push(p.as_str());
                    }
                    match run_apk_command(&args) {
                        Ok((0, out)) => (0, out, true),
                        Ok((_, first_out)) => {
                            // On freshly booted routers without a cached APK index, auto-refresh once and retry.
                            let _ = run_apk_command(&["update"]);
                            match run_apk_command(&args) {
                                Ok((c2, out2)) => {
                                    (c2, if out2.is_empty() { first_out } else { out2 }, true)
                                }
                                Err(e) => {
                                    return HttpResponse::error_json(500, "APK_ERROR", &e, request_id);
                                }
                            }
                        }
                        Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                    }
                } else {
                    (0, format!("OK: offline sysroot installed {pkg_joined}"), false)
                }
            };
            cleanup_apk_tmp_index_cache(sysroot);

            if exit_code == 0
                && sysroot.is_none()
                && pkg_list.iter().any(|p| {
                    matches!(
                        p.as_str(),
                        "sing-box" | "xray-core" | "xray" | "mihomo" | "frpc" | "lucky"
                    )
                })
            {
                crate::app_store::write_reconcile_trigger(None, &pkg_joined);
            }

            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "install");
            w.kv_str("package", &pkg_joined);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("repo_error", exit_code != 0);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str(
                "message",
                if exit_code == 0 {
                    "软件包安装完成"
                } else {
                    "软件包安装失败"
                },
            );
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "remove" => {
            let pkg = extract_json_string(&body, "package")
                .or_else(|| extract_json_string(&body, "name"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !is_valid_pkg_name(&pkg) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "package name must match [a-zA-Z0-9._+-] (1..96 chars)",
                    request_id,
                );
            }
            if is_protected_core_package(&pkg) {
                return HttpResponse::error_json(
                    409,
                    "AUTHORITY_VIOLATION",
                    &format!("核心系统软件包 '{pkg}' 受防砖保护，禁止卸载"),
                    request_id,
                );
            }
            let restore_root = sysroot.unwrap_or_else(|| Path::new("/"));
            let (exit_code, output, applied_live) = {
                let _apk_flock = match acquire_apk_file_lock(sysroot) {
                    Ok(g) => g,
                    Err(e) => return HttpResponse::error_json(500, "APK_LOCK_ERROR", &e, request_id),
                };
                // Mark removed under `_apk_flock` (safe because `mark_package_removed_by_user`
                // uses its own leaf state lock) so `ferro-pkg-restore` can never race in and
                // reinstall a package the user explicitly uninstalled.
                let _ = ferro_pkg_restore::mark_package_removed_by_user(restore_root, &pkg);
                if sysroot.is_none() {
                    if let Some(proxy_app) = match pkg.as_str() {
                        "sing-box" => Some("sing-box"),
                        "xray-core" | "xray" => Some("xray-core"),
                        "mihomo" => Some("mihomo"),
                        _ => None,
                    } {
                        let stop_req = HttpRequest {
                            method: "POST".to_string(),
                            target: "/api/system/app-config".to_string(),
                            path: "/api/system/app-config".to_string(),
                            query: String::new(),
                            headers: std::collections::BTreeMap::new(),
                            body: format!(r#"{{"app":"{proxy_app}","action":"stop"}}"#).into_bytes(),
                        };
                        let _ = crate::app_store::handle_app_config_post(
                            &stop_req, None, board, request_id,
                        );
                    }
                    match run_apk_command(&["del", "--", &pkg]) {
                        Ok((c, out)) => (c, out, true),
                        Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                    }
                } else {
                    (0, format!("OK: offline sysroot removed {pkg}"), false)
                }
            };
            cleanup_apk_tmp_index_cache(sysroot);

            if exit_code == 0 {
                clear_app_enabled_on_remove(sysroot, &pkg);
            }

            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "remove");
            w.kv_str("package", &pkg);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("repo_error", exit_code != 0);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str(
                "message",
                if exit_code == 0 {
                    "软件包已卸载"
                } else {
                    "软件包卸载失败"
                },
            );
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "retry_restore" => {
            let applied_live = if sysroot.is_none() {
                if let Err(e) = spawn_pkg_restore_manual() {
                    return HttpResponse::error_json(500, "PKG_RESTORE_ERROR", &e, request_id);
                }
                true
            } else {
                false
            };
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "retry_restore");
            w.kv_bool("started", true);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("message", "已触发后台软件包与插件自动恢复");
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "dismiss_restore" => {
            let restore_root = sysroot.unwrap_or_else(|| Path::new("/"));
            let dismissed = match ferro_pkg_restore::dismiss_restore_warnings(restore_root) {
                Ok(changed) => changed,
                Err(e) => {
                    return HttpResponse::error_json(500, "PKG_RESTORE_ERROR", &e, request_id);
                }
            };
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "dismiss_restore");
            w.kv_bool("dismissed", dismissed);
            w.kv_str("message", "已确认并忽略升级恢复提示");
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "list_available" => {
            let query = extract_json_string(&body, "query")
                .or_else(|| extract_json_string(&body, "keyword"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !query.is_empty() && !is_valid_search_query(&query) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "请输入有效的中文或英文搜索关键词（1–96 字符）",
                    request_id,
                );
            }
            let max_hits = crate::http::extract_json_u64(&body, "limit")
                .unwrap_or(300)
                .clamp(1, 500) as usize;

            let installed_raw =
                fs::read_to_string(resolve_path(sysroot, "/lib/apk/db/installed"))
                    .unwrap_or_default();
            let installed_pkgs = parse_apk_installed_db(&installed_raw);
            let installed_set = build_installed_set(&installed_pkgs);

            let q_lower = query.to_lowercase();
            let mut hits: Vec<ApkSearchHit> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();

            for c in CURATED_CATALOG {
                let hay = format!("{} {} {} {}", c.name, c.zh_name, c.zh_desc, c.tags).to_lowercase();
                if (q_lower.is_empty() || hay.contains(&q_lower))
                    && seen.insert(c.name.to_string())
                    && hits.len() < max_hits
                {
                    hits.push(ApkSearchHit {
                        name: c.name.to_string(),
                        version: "软件源".to_string(),
                        description: c.zh_desc.to_string(),
                        installed: c.install_pkgs.iter().all(|p| installed_set.contains(*p)),
                    });
                }
            }

            let (exit_code, output, applied_live) = if let Some(root) = sysroot {
                let mock = fs::read_to_string(root.join("tmp/apk-search.txt")).unwrap_or_default();
                let filtered: Vec<&str> = if q_lower.is_empty() {
                    mock.lines().collect()
                } else {
                    mock.lines()
                        .filter(|l| l.to_ascii_lowercase().contains(&q_lower))
                        .collect()
                };
                (0, filtered.join("\n"), false)
            } else if query.is_empty() {
                match run_apk_command(&["search", "-v"]) {
                    Ok((c, out)) => (c, out, true),
                    Err(_) => (0, String::new(), false),
                }
            } else if is_valid_pkg_name(&query) {
                match run_apk_command(&["search", "-v", &query]) {
                    Ok((c, out)) => (c, out, true),
                    Err(_) => (0, String::new(), false),
                }
            } else {
                (0, String::new(), false)
            };

            for h in parse_apk_search_output_limit(&output, &installed_set, max_hits) {
                if let Some(existing) = hits.iter_mut().find(|x| x.name == h.name) {
                    if !h.version.is_empty() {
                        existing.version = h.version;
                    }
                    if !h.description.is_empty() {
                        existing.description = h.description;
                    }
                } else if seen.insert(h.name.clone()) && hits.len() < max_hits {
                    hits.push(h);
                }
            }

            for p in &installed_pkgs {
                if hits.len() >= max_hits {
                    break;
                }
                let (zn, zd, _) = pkg_zh_meta(&p.name, &p.description);
                let hay = format!("{} {} {} {}", p.name, zn, zd, p.description).to_lowercase();
                if (q_lower.is_empty() || hay.contains(&q_lower)) && seen.insert(p.name.clone()) {
                    hits.push(ApkSearchHit {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        description: p.description.clone(),
                        installed: true,
                    });
                }
            }

            let mut w = JsonWriter::with_capacity(hits.len() * 160 + 512);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "list_available");
            w.kv_str("query", &query);
            w.kv_u64("count", hits.len() as u64);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("applied_live", applied_live);
            w.key_arr("results");
            for h in &hits {
                let (zh_name, zh_desc, category) = pkg_zh_meta(&h.name, &h.description);
                let install_pkgs: &[&str] = CURATED_CATALOG
                    .iter()
                    .find(|c| c.name == h.name)
                    .map(|c| c.install_pkgs)
                    .unwrap_or(&[]);
                w.begin_obj();
                w.kv_str("name", &h.name);
                w.kv_str("version", &h.version);
                w.kv_str("description", &h.description);
                w.kv_str("zh_name", &zh_name);
                w.kv_str("zh_desc", &zh_desc);
                w.kv_str("category", category);
                w.kv_bool("installed", h.installed);
                if !install_pkgs.is_empty() {
                    w.key_arr("install_pkgs");
                    for ip in install_pkgs {
                        w.val_str(ip);
                    }
                    w.end_arr();
                }
                w.end_obj();
            }
            w.end_arr();
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save_repos" => {
            let parsed = match ferro_json::parse(&body) {
                Ok(v) => v,
                Err(_) => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid JSON body",
                        request_id,
                    );
                }
            };
            let Some(arr) = parsed
                .as_obj()
                .and_then(|o| o.iter().find(|(k, _)| k == "repositories"))
                .and_then(|(_, v)| match v {
                    JsonValue::Array(items) => Some(items),
                    _ => None,
                })
            else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "repositories array is required",
                    request_id,
                );
            };
            if arr.len() > 16 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "软件源地址数量不能超过 16 条",
                    request_id,
                );
            }
            let mut clean_repos: Vec<String> = Vec::new();
            for item in arr {
                let Some(s) = item.as_str() else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "repositories entries must be URL strings",
                        request_id,
                    );
                };
                let t = s.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if !is_valid_repo_url(t) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        &format!("无效的软件源地址: {t}"),
                        request_id,
                    );
                }
                if !clean_repos.iter().any(|x| x == t) {
                    clean_repos.push(t.to_string());
                }
            }

            let _apk_flock = match acquire_apk_file_lock(sysroot) {
                Ok(g) => g,
                Err(e) => return HttpResponse::error_json(500, "APK_LOCK_ERROR", &e, request_id),
            };
            let base_repos = read_non_custom_apk_repos(sysroot);
            let base_set: HashSet<&str> = base_repos.iter().map(|s| s.as_str()).collect();
            let custom_only: Vec<&str> = clean_repos
                .iter()
                .map(|s| s.as_str())
                .filter(|u| !base_set.contains(u))
                .collect();

            let repo_dir = resolve_path(sysroot, "/etc/apk/repositories.d");
            if let Err(e) = fs::create_dir_all(&repo_dir) {
                return HttpResponse::error_json(
                    500,
                    "IO_ERROR",
                    &format!("无法创建软件源目录 {}: {e}", repo_dir.display()),
                    request_id,
                );
            }
            let custom_path = repo_dir.join("customfeeds.list");
            if custom_only.is_empty() {
                let _ = fs::remove_file(&custom_path);
            } else {
                let mut content = String::from("# FerroOS user custom APK repositories\n");
                for u in &custom_only {
                    content.push_str(u);
                    content.push('\n');
                }
                if let Err(e) = write_atomic_str(&custom_path, &content, 0o644) {
                    return HttpResponse::error_json(
                        500,
                        "IO_ERROR",
                        &format!("写入自定义软件源失败: {e}"),
                        request_id,
                    );
                }
            }

            let all_repos = read_apk_repos(sysroot);
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "save_repos");
            w.kv_u64("custom_count", custom_only.len() as u64);
            w.key_arr("repositories");
            for r in &all_repos {
                w.val_str(r);
            }
            w.end_arr();
            w.kv_str("message", "自定义软件源已保存");
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be update, search, list_available, save_repos, install, remove, retry_restore, or dismiss_restore",
            request_id,
        ),
    }
}

/// `POST /api/system/packages/upload?filename=<name>.apk` — upload & install a local `.apk` archive.
pub fn handle_system_packages_upload(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let raw_name = req
        .query_param_decoded("filename")
        .unwrap_or_default()
        .trim()
        .to_string();
    let base_name = raw_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if !is_valid_uploaded_apk_filename(&base_name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "文件名无效，仅支持字母、数字、点、下划线、加号与连字符组成的 .apk 软件包",
            request_id,
        );
    }
    if req.body.is_empty() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "上传的 .apk 软件包内容为空",
            request_id,
        );
    }
    if req.body.len() > crate::http::MAX_PKG_UPLOAD_BYTES {
        return HttpResponse::error_json(
            413,
            "VALIDATION_ERROR",
            "上传的 .apk 软件包超过 64 MiB 安全上限",
            request_id,
        );
    }

    let _guard = APK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _apk_flock = match acquire_apk_file_lock(sysroot) {
        Ok(g) => g,
        Err(e) => return HttpResponse::error_json(500, "APK_LOCK_ERROR", &e, request_id),
    };

    if sysroot.is_none() {
        let need_overlay = MIN_OVERLAY_FREE_BYTES_APK.saturating_add((req.body.len() as u64) / 2);
        let avail_opt = crate::live_hw::fs_avail_bytes(Path::new("/overlay"))
            .or_else(|| crate::live_hw::fs_avail_bytes(Path::new("/")));
        if let Some(avail) = avail_opt {
            if avail < need_overlay {
                return HttpResponse::error_json(
                    507,
                    "INSUFFICIENT_SPACE",
                    &format!(
                        "闪存可用空间不足 {} MiB（当前剩余 {} MiB），已中止本地安装",
                        need_overlay / (1024 * 1024),
                        avail / (1024 * 1024)
                    ),
                    request_id,
                );
            }
        }
    }

    let stage_dir = resolve_path(sysroot, "/tmp/ferro-apk-upload");
    if let Err(e) = fs::create_dir_all(&stage_dir) {
        return HttpResponse::error_json(
            500,
            "IO_ERROR",
            &format!("无法创建临时上传目录: {e}"),
            request_id,
        );
    }
    let stage_path = stage_dir.join(&base_name);
    let _ = fs::remove_file(&stage_path);
    if let Err(e) = fs::write(&stage_path, &req.body) {
        let _ = fs::remove_file(&stage_path);
        return HttpResponse::error_json(
            500,
            "IO_ERROR",
            &format!("写入临时软件包失败: {e}"),
            request_id,
        );
    }

    let stage_str = stage_path.to_string_lossy().into_owned();
    let (exit_code, output, applied_live) = if sysroot.is_none() {
        let res = run_apk_command(&["add", "--allow-untrusted", "--", &stage_str]);
        let _ = fs::remove_file(&stage_path);
        match res {
            Ok((c, out)) => (c, out, true),
            Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
        }
    } else {
        let sz = req.body.len();
        let _ = fs::remove_file(&stage_path);
        (
            0,
            format!("OK: offline sysroot installed uploaded archive {base_name} ({sz} bytes)"),
            false,
        )
    };
    cleanup_apk_tmp_index_cache(sysroot);

    if exit_code == 0 && sysroot.is_none() {
        let lower = base_name.to_ascii_lowercase();
        for watched in ["sing-box", "xray-core", "xray", "mihomo", "frpc", "lucky"] {
            if lower.starts_with(watched) {
                crate::app_store::write_reconcile_trigger(None, watched);
                break;
            }
        }
    }

    let mut w = JsonWriter::with_capacity(output.len() + 256);
    w.begin_obj();
    w.kv_bool("ok", exit_code == 0);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("action", "upload_install");
    w.kv_str("filename", &base_name);
    w.kv_u64("size_bytes", req.body.len() as u64);
    w.kv_i64("exit_code", exit_code as i64);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("output", &output);
    w.kv_str(
        "message",
        if exit_code == 0 {
            "本地 .apk 软件包安装完成"
        } else {
            "本地 .apk 软件包安装失败"
        },
    );
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/packages".to_string(),
            path: "/api/system/packages".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn pkg_mgr_get_search_install_and_core_protection_guards() {
        let dir = PathBuf::from(format!("/tmp/ferro_pkg_mgr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/apk/repositories.d")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();

        fs::write(
            dir.join("lib/apk/db/installed"),
            "P:zte-core\nV:4.0.1-r1\nS:2900000\nI:3100000\nT:FerroOS Rust Core\n\n\
             P:curl\nV:8.11.0-r1\nS:120000\nI:250000\nT:Command line URL transfer\n\n\
             P:nano\nV:8.2-r1\nS:95000\nI:190000\nT:Terminal text editor\n\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/apk/repositories.d/distfeeds.list"),
            "https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/base/packages.adb\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/apk-search.txt"),
            "curl-8.11.0-r1 - Command line URL transfer\nhtop-3.3.0-r2 - Interactive process viewer\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let g = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        assert!(gs.contains("\"zte-core\""));
        assert!(gs.contains("\"protected_core\":true"));
        assert!(gs.contains("\"size_bytes\":2900000"));
        assert!(gs.contains("\"receipt\":{"));

        // Core package removal MUST be hard-blocked with 409 AUTHORITY_VIOLATION!
        for core in ["base-files", "zte-core", "ferro-web", "uhttpd", "netifd", "busybox", "dropbear", "kernel", "procd", "ubus", "uci", "dnsmasq", "firewall4", "curl"] {
            let r = handle_system_packages_post(
                &make_req(&format!("{{\"action\":\"remove\",\"package\":\"{core}\"}}")),
                Some(&dir),
                &board,
                "r-core",
            );
            assert_eq!(r.status, 409, "core package {core} must be protected");
            assert!(String::from_utf8_lossy(&r.body).contains("AUTHORITY_VIOLATION"));
        }

        // Invalid package names (injection/flags) rejected with 400.
        for bad in ["-rf", "curl;id", "pkg name", "../etc", ""] {
            assert_eq!(
                handle_system_packages_post(
                    &make_req(&format!("{{\"action\":\"install\",\"package\":\"{bad}\"}}")),
                    Some(&dir),
                    &board,
                    "r-bad"
                )
                .status,
                400
            );
        }

        // Chinese catalog & Chinese keyword search work cleanly.
        assert!(gs.contains("\"catalog\":["));
        assert!(gs.contains("DDNSTO 远程控制"));
        assert!(gs.contains("FerroOS 核心引擎"));
        let sr_zh = handle_system_packages_post(
            &make_req("{\"action\":\"search\",\"query\":\"穿透\"}"),
            Some(&dir),
            &board,
            "r-zh",
        );
        assert_eq!(sr_zh.status, 200);
        let sz = String::from_utf8_lossy(&sr_zh.body);
        assert!(sz.contains("\"name\":\"ddnsto\""), "{sz}");
        assert!(sz.contains("\"name\":\"tailscale\""), "{sz}");

        // Multi-package install (comma-separated) validates every token.
        assert_eq!(
            handle_system_packages_post(
                &make_req("{\"action\":\"install\",\"package\":\"kmod-fs-btrfs,btrfs-progs\"}"),
                Some(&dir),
                &board,
                "r-multi"
            )
            .status,
            200
        );

        // Search returns structured hits marking already-installed packages.
        let sr = handle_system_packages_post(
            &make_req("{\"action\":\"search\",\"query\":\"htop\"}"),
            Some(&dir),
            &board,
            "r-search",
        );
        assert_eq!(sr.status, 200);
        let ss = String::from_utf8_lossy(&sr.body);
        assert!(ss.contains("\"name\":\"htop\""));
        assert!(ss.contains("\"version\":\"3.3.0-r2\""));
        assert!(ss.contains("\"installed\":false"));

        // Non-core remove & install succeed cleanly in offline sysroot.
        assert_eq!(
            handle_system_packages_post(
                &make_req("{\"action\":\"install\",\"package\":\"htop\"}"),
                Some(&dir),
                &board,
                "r-inst"
            )
            .status,
            200
        );
        assert_eq!(
            handle_system_packages_post(
                &make_req("{\"action\":\"remove\",\"package\":\"nano\"}"),
                Some(&dir),
                &board,
                "r-rem"
            )
            .status,
            200
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apk_search_splitter_preserves_hyphen_digit_package_names_and_catalog_dedup() {
        // Right-to-left OpenWrt APK name-version splitting (P0 fix for ntfs-3g / kmod-8021q / xfrpc).
        let cases = [
            ("ntfs-3g-2022.10.3-r1", "ntfs-3g", "2022.10.3-r1"),
            ("kmod-8021q-7.3.8-r27", "kmod-8021q", "7.3.8-r27"),
            ("xfrpc-3.04.888-r1", "xfrpc", "3.04.888-r1"),
            ("kmod-fs-9p-7.3.8-r1", "kmod-fs-9p", "7.3.8-r1"),
            ("python3-2to3-3.11.9-r1", "python3-2to3", "3.11.9-r1"),
            ("sing-box-1.10.7-r1", "sing-box", "1.10.7-r1"),
            ("foo-1.2.3-rc1-r2", "foo", "1.2.3-rc1-r2"),
            ("my-2d-tool-1-r0", "my-2d-tool", "1-r0"),
            ("plain-1.0.0", "plain", "1.0.0"),
        ];
        for (input, exp_name, exp_ver) in cases {
            assert_eq!(
                split_apk_name_version(input),
                (exp_name, exp_ver),
                "unexpected split for {input}"
            );
        }

        let raw = "\
ntfs-3g-2022.10.3-r1 - Stable Read/Write NTFS Driver\n\
kmod-8021q-7.3.8-r27 - 802.1Q VLAN support\n\
xfrpc-3.04.888-r1 - Lightweight FRP client\n";
        let installed: HashSet<String> = ["kmod-8021q".to_string()].into_iter().collect();
        let hits = parse_apk_search_output(raw, &installed);
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].name, "ntfs-3g");
        assert_eq!(hits[0].version, "2022.10.3-r1");
        assert!(!hits[0].installed);
        assert_eq!(hits[1].name, "kmod-8021q");
        assert_eq!(hits[1].version, "7.3.8-r27");
        assert!(hits[1].installed);
        assert_eq!(hits[2].name, "xfrpc");
        assert_eq!(hits[2].version, "3.04.888-r1");
        assert!(!hits[2].installed);

        // Catalog must keep one-click complete entries `prplmesh-helper` & `btrfs-progs`
        // and drop duplicate `prplmesh` & `kmod-fs-btrfs` clutter.
        assert!(CURATED_CATALOG.iter().any(|c| c.name == "prplmesh-helper"));
        assert!(CURATED_CATALOG.iter().any(|c| c.name == "btrfs-progs"));
        assert!(!CURATED_CATALOG.iter().any(|c| c.name == "prplmesh"));
        assert!(!CURATED_CATALOG.iter().any(|c| c.name == "kmod-fs-btrfs"));
    }

    #[test]
    fn apk_provides_recognition_and_expanded_core_protection() {
        let raw = "\
P:miniupnpd-nftables\n\
V:2.3.7-r1\n\
p:miniupnpd=2.3.7-r1 cmd:miniupnpd\n\
T:Lightweight UPnP daemon (nftables)\n\n";
        let pkgs = parse_apk_installed_db(raw);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].provides, vec!["miniupnpd"]);

        let dir = PathBuf::from(format!("/tmp/ferro_pkg_prov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::write(dir.join("lib/apk/db/installed"), raw).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let g = handle_system_packages_get(Some(&dir), &board);
        let gs = String::from_utf8_lossy(&g.body);
        let mini_pos = gs.find(r#""name":"miniupnpd""#).expect("miniupnpd in catalog");
        let mini_slice = &gs[mini_pos..mini_pos + 260.min(gs.len() - mini_pos)];
        assert!(mini_slice.contains(r#""installed":true"#), "{mini_slice}");

        for core in [
            "zte-pon-core",
            "zte-pon-tools",
            "zte-pon-runtime",
            "zte-wifi7-runtime",
            "zte-sqm-runtime",
            "wpad-openssl",
            "kmod-zte-npu-v4",
            "kmod-mt7996e",
            "kmod-cfg80211",
            "kmod-mac80211",
            "ca-bundle",
            "curl",
            "ppp",
            "ppp-mod-pppoe",
            "nftables-json",
            "ubi-utils",
        ] {
            assert!(is_protected_core_package(core), "{core} must be protected");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apk_fr_ownership_parsing_and_rom_user_installed_diff() {
        let dir = PathBuf::from(format!("/tmp/ferro_pkg_romdiff_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/apk")).unwrap();
        fs::create_dir_all(dir.join("rom/lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("rom/etc/apk")).unwrap();
        fs::create_dir_all(dir.join("etc/rc.d")).unwrap();

        let rom_db = "\
P:base-files\nV:1-r1\nF:etc/init.d\nR:boot\n\n\
P:baked-tool\nV:1.0-r1\nF:usr/bin\nR:baked-tool\n\n";
        let live_db = "\
P:base-files\nV:1-r1\nF:etc/init.d\nR:boot\n\n\
P:baked-tool\nV:1.0-r1\nF:usr/bin\nR:baked-tool\n\n\
P:ttyd\nV:1.7.7-r1\nT:Web terminal\nF:etc/init.d\nR:ttyd\nF:etc/config\nR:ttyd\nF:etc/dropbear\nR:authorized_keys\nF:etc/ssl\nR:cert.pem\nF:usr/bin\nR:ttyd\n\n\
P:miniupnpd-nftables\nV:2.3.7-r1\np:miniupnpd=2.3.7-r1 cmd:miniupnpd\nF:etc/init.d\nR:miniupnpd\nF:etc/config\nR:upnpd\nF:usr/sbin\nR:miniupnpd\n\n\
P:adguardhome\nV:0.107.55-r1\nF:etc/init.d\nR:adguardhome\nF:etc/adguardhome\nR:secret.key\nR:extra.yaml\nF:usr/bin\nR:AdGuardHome\n\n\
P:alist\nV:3.40.0-r1\nF:etc/init.d\nR:alist\nF:etc/alist\nR:config.json\nF:usr/bin\nR:alist\n\n\
P:kmod-user-picked\nV:7.3.8-r1\nT:User-installed kmod\n\n\
P:libdep-auto\nV:1.0-r1\nT:Auto dep lib\n\n";

        fs::write(dir.join("rom/lib/apk/db/installed"), rom_db).unwrap();
        fs::write(dir.join("rom/etc/apk/world"), "base-files\nbaked-tool\n").unwrap();
        fs::write(dir.join("lib/apk/db/installed"), live_db).unwrap();
        fs::write(
            dir.join("etc/apk/world"),
            "base-files\nbaked-tool\nttyd\nminiupnpd-nftables\nkmod-user-picked\n",
        )
        .unwrap();
        fs::write(dir.join("etc/rc.d/S95ttyd"), "").unwrap();

        let pkgs = load_installed_pkgs(Some(&dir));
        let ttyd = pkgs.iter().find(|p| p.name == "ttyd").unwrap();
        assert_eq!(ttyd.init_services, vec!["ttyd"]);
        assert_eq!(ttyd.config_files, vec!["/etc/config/ttyd"]); // excludes dropbear/authorized_keys & ssl/cert.pem!
        assert_eq!(ttyd.bin_paths, vec!["/usr/bin/ttyd"]);

        let upnp = pkgs.iter().find(|p| p.name == "miniupnpd-nftables").unwrap();
        assert_eq!(upnp.init_services, vec!["miniupnpd"]);
        assert_eq!(upnp.config_files, vec!["/etc/config/upnpd"]);
        assert_eq!(upnp.bin_paths, vec!["/usr/sbin/miniupnpd"]);

        let agh = pkgs.iter().find(|p| p.name == "adguardhome").unwrap();
        assert_eq!(agh.init_services, vec!["adguardhome"]);
        assert_eq!(agh.config_files, vec!["/etc/adguardhome/extra.yaml"]); // excludes *.key!
        assert_eq!(agh.bin_paths, vec!["/usr/bin/AdGuardHome"]);

        let alist = pkgs.iter().find(|p| p.name == "alist").unwrap();
        assert_eq!(alist.config_files, vec!["/etc/alist/config.json"]);

        let user_set = detect_user_installed_names(Some(&dir), &pkgs);
        assert!(user_set.contains("ttyd"));
        assert!(user_set.contains("miniupnpd-nftables"));
        assert!(user_set.contains("adguardhome")); // not in rom, non-lib/kmod, has init+bin
        assert!(user_set.contains("alist"));
        assert!(user_set.contains("kmod-user-picked")); // explicitly in live_world & not in rom
        assert!(!user_set.contains("base-files"));
        assert!(!user_set.contains("baked-tool"));
        assert!(!user_set.contains("libdep-auto"));

        let board = BoardCapabilities::g100s_17n3();
        let g = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        assert!(gs.contains(r#""user_installed":true"#), "{gs}");
        assert!(gs.contains(r#""init_service":"ttyd""#), "{gs}");
        assert!(gs.contains(r#""enabled":true"#), "{gs}");
        assert!(gs.contains(r#""has_bin":true"#), "{gs}");

        // Catalog entry for `miniupnpd` matches `miniupnpd-nftables` via `provides` and exposes runtime metadata.
        let mini_pos = gs.find(r#""name":"miniupnpd""#).expect("miniupnpd in catalog");
        let mini_slice = &gs[mini_pos..mini_pos + 380.min(gs.len() - mini_pos)];
        assert!(mini_slice.contains(r#""installed":true"#), "{mini_slice}");
        assert!(mini_slice.contains(r#""init_service":"miniupnpd""#), "{mini_slice}");
        assert!(mini_slice.contains(r#"/etc/config/upnpd"#), "{mini_slice}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rom_absent_fallback_marks_live_world_and_init_services_as_user_installed() {
        let dir = PathBuf::from(format!("/tmp/ferro_pkg_norom_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/apk")).unwrap();
        fs::write(
            dir.join("lib/apk/db/installed"),
            "P:svc-app\nV:1.0-r1\nF:etc/init.d\nR:svc-app\n\n\
             P:world-pkg\nV:1.0-r1\n\n\
             P:libfoo\nV:1.0-r1\nF:etc/init.d\nR:libfoo\n\n",
        )
        .unwrap();
        fs::write(dir.join("etc/apk/world"), "world-pkg\n").unwrap();

        let pkgs = load_installed_pkgs(Some(&dir));
        let user_set = detect_user_installed_names(Some(&dir), &pkgs);
        assert!(user_set.contains("svc-app"));
        assert!(user_set.contains("world-pkg"));
        assert!(!user_set.contains("libfoo"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn miniupnpd_catalog_installed_pkg_provides_and_rom_io_failsafe() {
        let dir = PathBuf::from(format!("/tmp/ferro_pkg_mini_prov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/apk")).unwrap();
        fs::create_dir_all(dir.join("rom/lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("rom/etc/apk")).unwrap();

        let live_db = "\
P:miniupnpd-nftables\nV:2.3.7-r1\np:miniupnpd=2.3.7-r1 cmd:miniupnpd\nF:etc/init.d\nR:miniupnpd\nF:etc/config\nR:upnpd\n\n";
        fs::write(dir.join("lib/apk/db/installed"), live_db).unwrap();
        fs::write(dir.join("rom/lib/apk/db/installed"), "").unwrap();
        // Virtual provider listed in live world (not ROM) -> matched via `provides`.
        fs::write(dir.join("etc/apk/world"), "miniupnpd\n").unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let g = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        let mini_pos = gs.find(r#""name":"miniupnpd""#).expect("miniupnpd in catalog");
        let mini_slice = &gs[mini_pos..mini_pos + 380.min(gs.len() - mini_pos)];
        assert!(mini_slice.contains(r#""installed":true"#), "{mini_slice}");
        assert!(
            mini_slice.contains(r#""installed_pkg":"miniupnpd-nftables""#),
            "{mini_slice}"
        );

        let pkgs = load_installed_pkgs(Some(&dir));
        let user_set = detect_user_installed_names(Some(&dir), &pkgs);
        assert!(user_set.contains("miniupnpd-nftables"));
        assert!(!user_set.contains("miniupnpd"));
        assert_eq!(user_set.len(), 1);

        // When virtual provider is in ROM world, it must NOT be classified as user-installed.
        fs::write(dir.join("rom/etc/apk/world"), "miniupnpd\n").unwrap();
        assert!(detect_user_installed_names(Some(&dir), &pkgs).is_empty());

        // When /rom/lib/apk/db/installed exists but fails to read (non-NotFound), fail safe.
        fs::remove_file(dir.join("rom/etc/apk/world")).unwrap();
        fs::remove_file(dir.join("rom/lib/apk/db/installed")).unwrap();
        fs::create_dir_all(dir.join("rom/lib/apk/db/installed")).unwrap();
        assert!(detect_user_installed_names(Some(&dir), &pkgs).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkg_restore_status_api_dismiss_remove_app_disable_and_cross_process_lock() {
        use ferro_common::manifest::{
            GeoAssetEntry, PkgItemState, RawBinaryEntry, TerminalReason,
            PKG_RESTORE_STATE_REL_PATH,
        };

        let dir = PathBuf::from(format!("/tmp/ferro_pkg_restore_api_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/backup")).unwrap();
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::write(dir.join("lib/apk/db/installed"), "").unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. No state file yet -> `pkg_restore: null` on GET /packages, `state: "idle"` on GET /packages/restore
        let g_empty = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g_empty.status, 200);
        let ge = String::from_utf8_lossy(&g_empty.body);
        assert!(ge.contains(r#""pkg_restore":null"#), "{ge}");

        let r_empty = handle_system_packages_restore_get(Some(&dir), &board);
        assert_eq!(r_empty.status, 200);
        let re = String::from_utf8_lossy(&r_empty.body);
        assert!(re.contains(r#""present":false"#), "{re}");
        assert!(re.contains(r#""state":"idle""#), "{re}");

        // 2. Write a rich PkgRestoreState with installed, pending, terminal failure, and skipped raw binary
        let state = PkgRestoreState {
            schema: 1,
            state: RestoreOverallState::CompletedWithWarnings,
            reason: Some("boot".to_string()),
            updated_at: 1_766_620_500,
            dismissed: false,
            npu_offload_rearmed: true,
            items: vec![
                PkgItemState {
                    name: "tailscale".to_string(),
                    status: PkgItemStatus::Pending,
                    detail: None,
                    attempts: 1,
                },
                PkgItemState {
                    name: "kmod-fs-btrfs".to_string(),
                    status: PkgItemStatus::FailedTerminal(TerminalReason::AbiMismatch),
                    detail: Some("kernel vermagic mismatch".to_string()),
                    attempts: 1,
                },
                PkgItemState {
                    name: "frpc".to_string(),
                    status: PkgItemStatus::Installed,
                    detail: None,
                    attempts: 1,
                },
            ],
            raw_binaries: vec![RawBinaryEntry {
                id: "lucky".to_string(),
                path: "/usr/bin/lucky".to_string(),
                sha256: None,
                size: 12_000_000,
                status: "skipped".to_string(),
                skip_reason: Some("low_tmp_budget".to_string()),
                init_script: None,
                enabled: true,
            }],
            geo_assets: vec![GeoAssetEntry {
                path: "/etc/mihomo/geoip.metadb".to_string(),
                sha256: None,
                size: 4_000_000,
                status: "preserved".to_string(),
                skip_reason: None,
            }],
        };
        write_atomic_str(
            &dir.join(PKG_RESTORE_STATE_REL_PATH),
            &state.to_json_pretty(),
            0o600,
        )
        .unwrap();

        // 3. GET /api/system/packages embeds concise `pkg_restore` summary
        let g_pop = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g_pop.status, 200);
        let gp = String::from_utf8_lossy(&g_pop.body);
        assert!(gp.contains(r#""pkg_restore":{"state":"completed_with_warnings""#), "{gp}");
        assert!(gp.contains(r#""npu_offload_rearmed":true"#), "{gp}");
        assert!(gp.contains(r#""has_warnings":true"#), "{gp}");
        assert!(gp.contains(r#""failed_terminal":1"#), "{gp}");
        assert!(gp.contains(r#""id":"lucky""#), "{gp}");

        // 4. GET /api/system/packages/restore returns full detail
        let r_pop = handle_system_packages_restore_get(Some(&dir), &board);
        assert_eq!(r_pop.status, 200);
        let rp = String::from_utf8_lossy(&r_pop.body);
        assert!(rp.contains(r#""present":true"#), "{rp}");
        assert!(rp.contains(r#""state":"completed_with_warnings""#), "{rp}");
        assert!(rp.contains(r#""name":"kmod-fs-btrfs""#), "{rp}");
        assert!(rp.contains(r#""terminal_reason":"abi_mismatch""#), "{rp}");
        assert!(rp.contains(r#""/etc/mihomo/geoip.metadb""#), "{rp}");

        // 5. Removing `tailscale`, `frpc`, or `lucky` marks RemovedByUser in restore state
        //    AND clears `enabled: false` in `/etc/ferro/app-*.json` while preserving other fields!
        fs::write(
            dir.join("etc/ferro/app-tailscale.json"),
            r#"{"enabled":true,"hostname":"my-g100s","accept_routes":true}"#,
        )
        .unwrap();
        fs::write(dir.join("etc/ferro/app-frpc.json"), r#"{"enabled":true}"#).unwrap();
        fs::write(dir.join("etc/ferro/app-lucky.json"), r#"{"enabled":true}"#).unwrap();

        for app in ["tailscale", "frpc", "lucky"] {
            let rem = handle_system_packages_post(
                &make_req(&format!(r#"{{"action":"remove","package":"{app}"}}"#)),
                Some(&dir),
                &board,
                "r-rm",
            );
            assert_eq!(rem.status, 200);
        }
        let ts_after = fs::read_to_string(dir.join("etc/ferro/app-tailscale.json")).unwrap();
        assert!(ts_after.contains(r#""enabled":false"#), "{ts_after}");
        assert!(ts_after.contains(r#""hostname":"my-g100s""#), "{ts_after}");
        assert!(
            fs::read_to_string(dir.join("etc/ferro/app-frpc.json"))
                .unwrap()
                .contains(r#""enabled":false"#)
        );
        assert!(
            fs::read_to_string(dir.join("etc/ferro/app-lucky.json"))
                .unwrap()
                .contains(r#""enabled":false"#)
        );
        assert!(dir.join(FERRO_APK_LOCK_PATH.trim_start_matches('/')).exists());

        // Verify `tailscale` was marked `removed_by_user` in restore state
        let after_rm_state = ferro_pkg_restore::read_restore_status(&dir).expect("restore state");
        let ts_item = after_rm_state
            .items
            .iter()
            .find(|i| i.name == "tailscale")
            .unwrap();
        assert_eq!(
            ts_item.status,
            PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser)
        );

        // 6. POST retry_restore & dismiss_restore actions
        let retry = handle_system_packages_post(
            &make_req(r#"{"action":"retry_restore"}"#),
            Some(&dir),
            &board,
            "r-retry",
        );
        assert_eq!(retry.status, 200);
        assert!(String::from_utf8_lossy(&retry.body).contains(r#""started":true"#));

        let dismiss = handle_system_packages_post(
            &make_req(r#"{"action":"dismiss_restore"}"#),
            Some(&dir),
            &board,
            "r-dismiss",
        );
        assert_eq!(dismiss.status, 200);
        let r_after = handle_system_packages_restore_get(Some(&dir), &board);
        let r_after_s = String::from_utf8_lossy(&r_after.body);
        assert!(r_after_s.contains(r#""dismissed":true"#), "{r_after_s}");
        assert!(r_after_s.contains(r#""has_warnings":false"#), "{r_after_s}");

        // 7. Healthy completed state with `"verified"` raw/geo assets and a `RemovedByUser` item
        //    MUST report `has_warnings: false`, `health: "Healthy"`, and empty `failed_items: []`!
        let clean_state = PkgRestoreState {
            schema: 1,
            state: RestoreOverallState::Completed,
            reason: Some("boot".to_string()),
            updated_at: 1_766_620_999,
            dismissed: false,
            npu_offload_rearmed: true,
            items: vec![
                PkgItemState {
                    name: "frpc".to_string(),
                    status: PkgItemStatus::Installed,
                    detail: None,
                    attempts: 1,
                },
                PkgItemState {
                    name: "tailscale".to_string(),
                    status: PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser),
                    detail: Some("removed by user".to_string()),
                    attempts: 0,
                },
            ],
            raw_binaries: vec![RawBinaryEntry {
                id: "mihomo".to_string(),
                path: "/usr/bin/mihomo".to_string(),
                sha256: None,
                size: 20_000_000,
                status: "verified".to_string(),
                skip_reason: None,
                init_script: Some("/etc/init.d/mihomo".to_string()),
                enabled: true,
            }],
            geo_assets: vec![GeoAssetEntry {
                path: "/etc/mihomo/geoip.metadb".to_string(),
                sha256: None,
                size: 4_000_000,
                status: "verified".to_string(),
                skip_reason: None,
            }],
        };
        ferro_pkg_restore::state::persist_state_locked(&dir, &clean_state).unwrap();

        let g_clean = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g_clean.status, 200);
        let gc = String::from_utf8_lossy(&g_clean.body);
        assert!(gc.contains(r#""has_warnings":false"#), "{gc}");
        assert!(gc.contains(r#""failed_items":[]"#), "{gc}");

        let r_clean = handle_system_packages_restore_get(Some(&dir), &board);
        assert_eq!(r_clean.status, 200);
        let rc = String::from_utf8_lossy(&r_clean.body);
        assert!(rc.contains(r#""has_warnings":false"#), "{rc}");
        assert!(rc.contains(r#""health":"Healthy""#), "{rc}");

        // 8. POST list_available, save_repos, and /api/system/packages/upload
        let list_res = handle_system_packages_post(
            &make_req(r#"{"action":"list_available"}"#),
            Some(&dir),
            &board,
            "r-list",
        );
        assert_eq!(list_res.status, 200);
        let list_s = String::from_utf8_lossy(&list_res.body);
        assert!(list_s.contains(r#""action":"list_available""#), "{list_s}");
        assert!(list_s.contains(r#""name":"mosdns""#), "{list_s}");

        let save_repos_res = handle_system_packages_post(
            &make_req(
                r#"{"action":"save_repos","repositories":["https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/packages/packages.adb"]}"#,
            ),
            Some(&dir),
            &board,
            "r-repos",
        );
        assert_eq!(save_repos_res.status, 200);
        let sr_s = String::from_utf8_lossy(&save_repos_res.body);
        assert!(sr_s.contains(r#""action":"save_repos""#), "{sr_s}");
        assert!(dir.join("etc/apk/repositories.d/customfeeds.list").exists());

        let bad_repo_res = handle_system_packages_post(
            &make_req(r#"{"action":"save_repos","repositories":["ftp://bad.example.com/repo"]}"#),
            Some(&dir),
            &board,
            "r-bad-repo",
        );
        assert_eq!(bad_repo_res.status, 400);

        let upload_req = HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/packages/upload?filename=mosdns-5.3.3-r1.apk&size=16".to_string(),
            path: "/api/system/packages/upload".to_string(),
            query: "filename=mosdns-5.3.3-r1.apk&size=16".to_string(),
            headers: BTreeMap::new(),
            body: b"FAKE_APK_PAYLOAD".to_vec(),
        };
        let up_res = handle_system_packages_upload(&upload_req, Some(&dir), &board, "r-upload");
        assert_eq!(up_res.status, 200);
        let up_s = String::from_utf8_lossy(&up_res.body);
        assert!(up_s.contains(r#""action":"upload_install""#), "{up_s}");
        assert!(!dir.join("tmp/ferro-apk-upload/mosdns-5.3.3-r1.apk").exists());

        let bad_up_req = HttpRequest {
            query: "filename=../../evil.sh".to_string(),
            ..upload_req
        };
        assert_eq!(
            handle_system_packages_upload(&bad_up_req, Some(&dir), &board, "r-bad-up").status,
            400
        );

        // 9. APK update / install / remove / upload cleans `/tmp/cache/apk/APKINDEX.*.tar.gz`
        let apk_cache = dir.join("tmp/cache/apk");
        fs::create_dir_all(&apk_cache).unwrap();
        fs::write(apk_cache.join("APKINDEX.a1b2c3d4.tar.gz"), b"index-bytes").unwrap();
        fs::write(apk_cache.join("keep-other.dat"), b"keep").unwrap();
        assert_eq!(
            handle_system_packages_post(
                &make_req(r#"{"action":"update"}"#),
                Some(&dir),
                &board,
                "r-upd-clean",
            )
            .status,
            200
        );
        assert!(!apk_cache.join("APKINDEX.a1b2c3d4.tar.gz").exists());
        assert!(apk_cache.join("keep-other.dat").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
