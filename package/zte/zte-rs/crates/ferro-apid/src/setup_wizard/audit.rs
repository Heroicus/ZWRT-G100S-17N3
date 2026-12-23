// SPDX-License-Identifier: GPL-2.0-only
//! Honest 7-check audit scoring engine, MLO telemetry serializer, and `GET` handler.

use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::domains_net::{build_read_receipt, write_board_header};
use crate::http::HttpResponse;
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::collect::collect_audit_current;
use super::live_exec::is_setup_completed;
use super::model::{
    is_auto_or_zero_channel, is_cpu_throttled, is_high_power_country, is_pon_online, AuditCheck,
    AuditCurrent, AuditReport, OPTIMAL_MIN_DNS_CACHESIZE, RECOMMENDED_DNS_CACHESIZE,
};

/// Evaluate all 7 diagnostic checks (total 100 points) with strict anti-fake-green scoring.
pub(super) fn evaluate_audit(cur: &AuditCurrent) -> AuditReport {
    let mut checks: Vec<AuditCheck> = Vec::with_capacity(7);

    // 1. Hardware NAT / Optical L2 Bridge Offload + NPU Ready (25 pts)
    {
        let (status, pts, cur_desc) = if !cur.l2br_pon_omci_unmapped.is_empty() {
            (
                "critical",
                10,
                format!(
                    "光猫桥接 {} 被 NPU 硬件 L2 桥拒绝 (pon_omci_unmapped)，当前走 CPU 软桥接；开启 l2br_epon_untagged / l2br_gpon_untagged 即可启用硬件直通",
                    cur.l2br_pon_omci_unmapped.join(",")
                ),
            )
        } else if cur.wan_mode_bridge && cur.l2br_pon_active > 0 {
            (
                "optimal",
                25,
                format!(
                    "光猫桥接 NPU L2 硬件转发已激活（pon_bridges={}，fdb_hw={}）",
                    cur.l2br_pon_active, cur.l2br_fdb_hw
                ),
            )
        } else if !cur.has_firewall_uci {
            ("critical", 0, "未读取到防火墙配置 (/etc/config/firewall)".to_string())
        } else if cur.npu_ready == Some(false) {
            ("critical", 0, "NPU 硬件引擎未就绪 (ready=false)".to_string())
        } else if !cur.flow_offloading || !cur.flow_offloading_hw {
            if cur.flow_offloading {
                ("critical", 8, "仅开启软件流卸载，NPU 硬件卸载未启用".to_string())
            } else {
                ("critical", 0, "软件与 NPU 硬件流卸载均未开启".to_string())
            }
        } else if cur.npu_ready == Some(true) {
            if cur.synflood_protect {
                ("optimal", 25, "软件+NPU 硬件 NAT 卸载已开启，SYN 防护已开启，NPU 就绪".to_string())
            } else {
                ("warn", 20, "NPU 硬件 NAT 卸载已就绪，但未开启 SYN 洪水防护".to_string())
            }
        } else {
            // Config is optimal, but live NPU telemetry is uncollected -> anti-fake-green
            (
                "warn",
                17,
                "UCI 已配置 NPU 硬件 NAT 卸载，但实机 NPU 就绪态未采集".to_string(),
            )
        };
        checks.push(AuditCheck {
            id: "hw_nat",
            category: "硬件加速",
            title: "NPU 硬件 NAT 卸载",
            status,
            current: cur_desc,
            recommended: "开启软件+硬件流卸载 (flow_offloading=1, flow_offloading_hw=1, synflood_protect=1) 且 NPU 就绪".to_string(),
            impact: "未开启硬件 NAT 卸载时，所有转发流量走双核 CPU 软路由，千兆/2.5G 宽带常被卡在 300~500 Mbps".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 2. Dual-Core Hardware IRQ Isolation & CPU Scheduling (15 pts)
    // On ZX279133: `packet_steering=0` with NPU HW offload + `zte-lowlat` pins wired/PON/WOE/IPsec
    // to CPU0 and Wi-Fi 7 `mt7996e` exclusively to CPU1, eliminating cross-core RPS cache jitter.
    {
        let cpu_throttled = is_cpu_throttled(cur);
        let cpu_note = match (cur.cpu_governor.as_str(), cur.cpu_max_khz) {
            (g, Some(khz)) if !g.is_empty() && khz > 0 => {
                format!("，CPU {g} @ {} MHz", khz / 1000)
            }
            (g, _) if !g.is_empty() => format!("，CPU 策略 {g}"),
            (_, Some(khz)) if khz > 0 => format!("，CPU 上限 {} MHz", khz / 1000),
            _ => String::new(),
        };
        let (status, pts, cur_desc) = if !cur.has_network_uci {
            ("critical", 0, "未读取到网络配置 (/etc/config/network)".to_string())
        } else if cpu_throttled {
            let max_mhz = cur.cpu_max_khz.map(|k| k / 1000).unwrap_or(0);
            (
                "warn",
                8,
                format!(
                    "处理器处于低频限制态（策略={}，上限 {} MHz），可能限制 PPPoE 与无线调度",
                    if cur.cpu_governor.is_empty() {
                        "未知"
                    } else {
                        cur.cpu_governor.as_str()
                    },
                    max_mhz
                ),
            )
        } else if cur.packet_steering == 0 {
            if !cur.flow_offloading_hw && cur.npu_ready != Some(true) {
                (
                    "warn",
                    9,
                    format!(
                        "packet_steering=0 已关闭软件 RPS，但 NPU 硬件卸载尚未开启，请同步启用硬件 NAT 卸载{cpu_note}"
                    ),
                )
            } else {
                (
                    "optimal",
                    15,
                    format!(
                        "双核硬件 IRQ 隔离已生效（packet_steering=0，CPU0 管有线/PON/WOE，CPU1 独占 Wi-Fi 7{cpu_note}）"
                    ),
                )
            }
        } else {
            (
                "warn",
                11,
                format!(
                    "已手动开启软件 RPS (packet_steering={})；NPU 硬件卸载场景建议保持 0，走双核硬件 IRQ 隔离降低延迟抖动{cpu_note}",
                    cur.packet_steering
                ),
            )
        };
        checks.push(AuditCheck {
            id: "packet_steering",
            category: "双核调度",
            title: "双核硬件中断隔离与 CPU 调度",
            status,
            current: cur_desc,
            recommended: "保持 packet_steering=0（CPU0 管有线/PON/WOE，CPU1 独占 Wi-Fi 7 硬件中断隔离），配合 g100s-lowlat 与 CPU 满速 (performance @ 1200 MHz)".to_string(),
            impact: "在 ZX279133 硬件卸载架构下，关闭软件 RPS 走硬件双核 IRQ 隔离可避免跨核抖动与锁竞争，降低延迟并稳住满速".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 3. Wi-Fi 7 5GHz 160MHz Bandwidth & High-Power Country Code (15 pts)
    {
        let ht_upper = cur.wifi_5g_htmode.to_ascii_uppercase();
        let is_160 = ht_upper == "EHT160" || ht_upper == "HE160";
        let is_80 = ht_upper == "EHT80" || ht_upper == "HE80" || ht_upper == "VHT80";
        let is_high_pwr = is_high_power_country(&cur.wifi_country);
        let has_auto_ch = is_auto_or_zero_channel(&cur.wifi_5g_configured_channel)
            || is_auto_or_zero_channel(&cur.wifi_5g_channel)
            || is_auto_or_zero_channel(&cur.wifi_2g_channel);

        let (status, pts, cur_desc) = if !cur.has_wireless_uci {
            ("critical", 0, "未读取到无线配置 (/etc/config/wireless)".to_string())
        } else if cur.wifi_5g_disabled {
            ("critical", 0, "5GHz 射频已禁用，终端只能连接 2.4GHz 慢速频段".to_string())
        } else if has_auto_ch {
            (
                "warn",
                10,
                format!(
                    "检测到无线信道设为 auto（单 wiphy 硬件并发 ACS 易触发 5G 掉线），建议固定为非 DFS 安全信道（2.4G: 6，5G: {}）",
                    if is_160 { "36" } else { "149" }
                ),
            )
        } else if is_160 && is_high_pwr {
            (
                "optimal",
                15,
                format!(
                    "5GHz 已启用 {} 满血频宽，高功率地区码 {}{}",
                    cur.wifi_5g_htmode,
                    cur.wifi_country,
                    if cur.wifi_ssid.is_empty() {
                        String::new()
                    } else {
                        format!("，主 SSID「{}」", cur.wifi_ssid)
                    }
                ),
            )
        } else if is_160 && !is_high_pwr {
            (
                "warn",
                10,
                format!(
                    "5GHz 频宽 {}，但地区码为「{}」（默认/低功率地区码可能导致发射功率与 160MHz 信道受限）",
                    cur.wifi_5g_htmode,
                    if cur.wifi_country.is_empty() {
                        "未设置"
                    } else {
                        cur.wifi_country.as_str()
                    }
                ),
            )
        } else if is_80 {
            (
                "warn",
                7,
                format!(
                    "5GHz 当前仅 {} (80MHz)，地区码 {}",
                    cur.wifi_5g_htmode,
                    if cur.wifi_country.is_empty() {
                        "未设置"
                    } else {
                        cur.wifi_country.as_str()
                    }
                ),
            )
        } else {
            (
                "critical",
                2,
                format!(
                    "5GHz 频宽过窄 ({})，地区码 {}",
                    if cur.wifi_5g_htmode.is_empty() {
                        "未配置"
                    } else {
                        cur.wifi_5g_htmode.as_str()
                    },
                    if cur.wifi_country.is_empty() {
                        "未设置"
                    } else {
                        cur.wifi_country.as_str()
                    }
                ),
            )
        };
        checks.push(AuditCheck {
            id: "wifi_5g_bw",
            category: "无线满速",
            title: "5GHz 160MHz 频宽与高功率地区码",
            status,
            current: cur_desc,
            recommended: "5GHz 设为 EHT160 (160MHz)，保持合规高功率地区码 (CN / HK / US / AU / SG / TW)".to_string(),
            impact: "5GHz 停留在 80MHz 或使用未设置/00 低功率地区码时，手机/笔记本无线协商速率减半，千兆宽带难以无线跑满".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 4. Wi-Fi 7 MLO & WOE Hardware Offload (10 pts)
    {
        let mlo_blocked = cur.wifi_mlo_supported == Some(false) && !cur.wifi_mlo;
        let mlo_reason = if !cur.wifi_mlo_reason.is_empty() {
            cur.wifi_mlo_reason.clone()
        } else {
            "当前无线配置暂不支持自动启用 MLO（请先在无缝漫游页关闭 802.11r 等冲突项）".to_string()
        };
        let (status, pts, cur_desc, recommended, auto_fixable) = if !cur.has_wireless_uci {
            (
                "critical",
                0,
                "无线配置缺失，无法启用 MLO/WOE".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else if cur.woe_active == Some(false) {
            (
                "critical",
                0,
                "WOE 无线硬件卸载未开启，Wi-Fi 吞吐回退 CPU 处理".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                !mlo_blocked,
            )
        } else if mlo_blocked {
            let woe_txt = match cur.woe_active {
                Some(true) => "（WOE 无线硬件卸载已活跃）",
                _ => "",
            };
            let pts_val = if cur.woe_active == Some(true) { 7 } else { 5 };
            let rec_txt = if mlo_reason.contains("多个运行热点") {
                "当前频段存在多个运行热点，如需自动合并为 Wi-Fi 7 MLO 请先精简至 2.4G/5G 各一个主热点后再开启"
            } else {
                "如需开启 Wi-Fi 7 MLO，请先在「无线网络 → 无缝漫游」关闭 802.11r 等冲突配置后再手动开启"
            };
            (
                "warn",
                pts_val,
                format!("MLO 暂不可自动开启：{mlo_reason}{woe_txt}"),
                rec_txt.to_string(),
                false,
            )
        } else if cur.wifi_mlo
            && cur.wifi_mlo_active == Some(true)
            && cur.woe_active == Some(true)
        {
            (
                "optimal",
                10,
                "Wi-Fi 7 MLO 双频聚合运行中，WOE 无线硬件卸载活跃".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else if cur.wifi_mlo {
            let mlo_txt = match cur.wifi_mlo_active {
                Some(true) => "MLO 已活跃",
                Some(false) => "MLO 已配置但暂未激活",
                None => "MLO 实机态未采集",
            };
            let woe_txt = match cur.woe_active {
                Some(true) => "WOE 硬件卸载活跃",
                Some(false) => "WOE 未启用",
                None => "WOE 实机态未采集",
            };
            (
                "warn",
                6,
                format!("MLO 配置已开启（{mlo_txt}，{woe_txt}）"),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else if cur.woe_active == Some(true) {
            (
                "warn",
                5,
                "WOE 无线卸载已开启，但 Wi-Fi 7 MLO 双频聚合未启用".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else {
            (
                "warn",
                3,
                "Wi-Fi 7 MLO 未启用，WOE 无线卸载状态未采集".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        };
        checks.push(AuditCheck {
            id: "wifi_mlo_woe",
            category: "Wi-Fi 7 特性",
            title: "Wi-Fi 7 MLO 双频聚合与 WOE 卸载",
            status,
            current: cur_desc,
            recommended,
            impact: "开启 MLO 与 WOE 卸载可大幅提升 Wi-Fi 7 终端峰值速率并降低无线高负载下的 CPU 占用".to_string(),
            auto_fixable,
            points: pts,
        });
    }

    // 5. Smart QoS Bandwidth Matching + TCP CC + AQL (15 pts)
    {
        let cc_bbr = cur.tcp_cc.eq_ignore_ascii_case("bbr");
        let aql_label = if cur.aql_mode.is_empty() {
            "未配置"
        } else {
            cur.aql_mode.as_str()
        };
        let cc_label = if cur.tcp_cc.is_empty() {
            "未采集"
        } else {
            cur.tcp_cc.as_str()
        };

        let (status, pts, cur_desc) = if cur.wan_mode_bridge && !cur.sqm_enabled {
            if cc_bbr {
                (
                    "optimal",
                    15,
                    format!(
                        "光猫桥接模式：L2 硬件直通不经过 L3 流控（默认保持关闭），TCP CC=bbr，AQL={aql_label}"
                    ),
                )
            } else {
                (
                    "warn",
                    12,
                    format!(
                        "光猫桥接模式：已跳过默认 SQM 开启，但 TCP 拥塞控制为 {cc_label}（推荐 bbr）"
                    ),
                )
            }
        } else if !cur.has_sqm_uci && cur.tcp_cc.is_empty() {
            ("critical", 0, "未读取到流控配置 (/etc/config/sqm-npu) 与拥塞控制状态".to_string())
        } else if cur.sqm_enabled && cur.down_mbps > 0 && cur.down_mbps < 300 {
            (
                "critical",
                2,
                format!(
                    "智能流控已开启但下行带宽仅 {} Mbps（< 300 Mbps），可能人为限速！上行 {} Mbps，TCP CC={}，AQL={}",
                    cur.down_mbps, cur.up_mbps, cc_label, aql_label
                ),
            )
        } else if cur.sqm_enabled && (cur.down_mbps == 0 || cur.up_mbps == 0) {
            (
                "critical",
                3,
                format!(
                    "智能流控已开启但带宽未填写完整（下行 {} / 上行 {} Mbps）",
                    cur.down_mbps, cur.up_mbps
                ),
            )
        } else if cur.sqm_enabled && cur.up_mbps < 20 {
            (
                "warn",
                8,
                format!(
                    "智能流控下行 {} Mbps，但上行仅 {} Mbps（过低易拖慢 TCP ACK 回传），TCP CC={}",
                    cur.down_mbps, cur.up_mbps, cc_label
                ),
            )
        } else if cur.sqm_enabled && cur.down_mbps >= 300 && cc_bbr && !cur.aql_mode.is_empty() {
            (
                "optimal",
                15,
                format!(
                    "智能流控匹配 {}M / {}M，autorate={}，TCP CC=bbr，AQL={}",
                    cur.down_mbps,
                    cur.up_mbps,
                    if cur.sqm_autorate { "开" } else { "关" },
                    aql_label
                ),
            )
        } else if cur.sqm_enabled && cur.down_mbps >= 300 {
            (
                "warn",
                10,
                format!(
                    "智能流控带宽 {}M / {}M，但 TCP 拥塞控制 ({}) 或 AQL ({}) 未达最优",
                    cur.down_mbps, cur.up_mbps, cc_label, aql_label
                ),
            )
        } else if cc_bbr {
            (
                "warn",
                10,
                format!(
                    "智能流控未启用（不限速，TCP CC=bbr，AQL={}），建议按实际签约带宽匹配防缓冲膨胀",
                    aql_label
                ),
            )
        } else {
            (
                "warn",
                6,
                format!(
                    "智能流控未启用且 TCP 拥塞控制为 {}（推荐 bbr）",
                    cc_label
                ),
            )
        };
        checks.push(AuditCheck {
            id: "sqm_qos",
            category: "智能流控",
            title: "智能流控 QoS 带宽与拥塞控制",
            status,
            current: cur_desc,
            recommended: "按真实签约带宽匹配上下行 Mbps（千兆建议 >=1000M），启用 BBR 拥塞控制与自适应 AQL".to_string(),
            impact: "若流控下行填小（如默认或误填 <300 Mbps），硬件限速器会直接把千兆宽带压成百兆".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 6. Broadband WAN & PON Optical State (or Pure-Router Physical WAN) + IPv6 (10 pts)
    {
        let proto_ok = matches!(cur.wan_proto.as_str(), "pppoe" | "dhcp" | "static");
        if cur.wan_mode_bridge {
            let pon_online = is_pon_online(cur);
            let pon_has_live = !cur.pon_o_state.is_empty()
                || !cur.pon_auth_status.is_empty()
                || cur.pon_service_ready.is_some();
            let pon_state_label = if !cur.pon_o_state.is_empty() {
                cur.pon_o_state.as_str()
            } else if cur.pon_auth_status.eq_ignore_ascii_case("authenticated") {
                "EPON 已认证"
            } else if cur.pon_service_ready == Some(true) {
                "已就绪"
            } else {
                "待采集"
            };
            let rx_ok = cur
                .pon_rx_dbm
                .map(|r| (-27.0..=-7.0).contains(&r))
                .unwrap_or(false);
            let rx_bad = cur
                .pon_rx_dbm
                .map(|r| !(-28.0..=-6.0).contains(&r))
                .unwrap_or(false);
            let (status, pts, cur_desc) = if pon_has_live && !pon_online {
                (
                    "critical",
                    0,
                    format!("光猫桥接模式：光口未注册成功（当前状态 {pon_state_label}）"),
                )
            } else if rx_bad {
                (
                    "critical",
                    2,
                    format!(
                        "光猫桥接模式：光功率异常（收光 {:.2} dBm，建议 -27 ~ -8 dBm）",
                        cur.pon_rx_dbm.unwrap_or(0.0)
                    ),
                )
            } else if !cur.l2br_pon_omci_unmapped.is_empty() {
                (
                    "warn",
                    4,
                    format!(
                        "光猫桥接模式：{} 存在 pon_omci_unmapped，当前退回 CPU 软桥接",
                        cur.l2br_pon_omci_unmapped.join(",")
                    ),
                )
            } else if pon_online && rx_ok && cur.l2br_pon_active > 0 {
                (
                    "optimal",
                    10,
                    format!(
                        "光猫桥接模式：PON {pon_state_label} 正常（收光 {:.2} dBm），L2 硬件直通已激活（pon_bridges={}）",
                        cur.pon_rx_dbm.unwrap_or(0.0),
                        cur.l2br_pon_active
                    ),
                )
            } else if pon_online {
                (
                    "warn",
                    7,
                    format!("光猫桥接模式：PON {pon_state_label} 在线，L2 硬件桥或光功率待复核"),
                )
            } else {
                (
                    "warn",
                    6,
                    "光猫桥接模式（免本机拨号）：光口注册/收光实机状态待采集".to_string(),
                )
            };
            checks.push(AuditCheck {
                id: "wan_pon",
                category: "光猫桥接",
                title: "光口注册与 L2 透传状态",
                status,
                current: cur_desc,
                recommended: "桥接模式下保持光口 O5 / EPON_LINK_UP、收光 -27~-8 dBm 且 NPU L2 桥已激活（由下级路由拨号）".to_string(),
                impact: "光衰过大或 PON 未注册上线会导致下级路由器拨号失败或丢包".to_string(),
                auto_fixable: false,
                points: pts,
            });
        } else if cur.pon_disabled {
            // Pure-router mode: internal PON intentionally disabled (`pon.main.enabled == '0'`),
            // using physical Ethernet WAN (e.g. 2.5G `lan1`). Never flag missing PON registration!
            let dev_label = if cur.wan_device.is_empty() {
                "物理 WAN"
            } else {
                cur.wan_device.as_str()
            };
            let proto_label = if cur.wan_proto.is_empty() {
                "未配置"
            } else {
                cur.wan_proto.as_str()
            };
            let (status, pts, cur_desc) = if !cur.wan_ipv4.is_empty() {
                (
                    "optimal",
                    10,
                    format!(
                        "纯路由模式：物理 WAN 已联网（{} / {}，IP {}{}）",
                        dev_label,
                        proto_label,
                        cur.wan_ipv4,
                        if cur.ipv6_ready { "，IPv6 就绪" } else { "" }
                    ),
                )
            } else if !proto_ok {
                (
                    "critical",
                    0,
                    "纯路由模式（内置光猫已关闭），未配置有效 WAN 上网协议且未获取到 IPv4 地址".to_string(),
                )
            } else {
                (
                    "warn",
                    6,
                    format!(
                        "纯路由模式（内置光猫已关闭）：物理 WAN ({dev_label}) 协议已设为 {proto_label}{}，在线 IP 实机状态未采集",
                        if cur.ipv6_ready { "，IPv6 配置就绪" } else { "" }
                    ),
                )
            };
            checks.push(AuditCheck {
                id: "wan_pon",
                category: "宽带与接入",
                title: "纯路由物理 WAN 与 IPv6 状态",
                status,
                current: cur_desc,
                recommended: "纯路由模式下物理 WAN 口（如 2.5G LAN1）正常联网获取 IP 且 IPv6 就绪".to_string(),
                impact: "物理 WAN 口未获取到 IP 或拨号异常会导致无法联网".to_string(),
                auto_fixable: false,
                points: pts,
            });
        } else {
            let pon_online = is_pon_online(cur);
            let pon_has_live = !cur.pon_o_state.is_empty()
                || !cur.pon_auth_status.is_empty()
                || cur.pon_service_ready.is_some();
            let pon_state_label = if !cur.pon_o_state.is_empty() {
                cur.pon_o_state.as_str()
            } else if cur.pon_auth_status.eq_ignore_ascii_case("authenticated") {
                "EPON 已认证"
            } else if cur.pon_service_ready == Some(true) {
                "已就绪"
            } else {
                "未知"
            };
            let rx_ok = cur
                .pon_rx_dbm
                .map(|r| (-27.0..=-7.0).contains(&r))
                .unwrap_or(false);
            let rx_bad = cur
                .pon_rx_dbm
                .map(|r| !(-28.0..=-6.0).contains(&r))
                .unwrap_or(false);

            let (status, pts, cur_desc) = if pon_has_live && !pon_online {
                (
                    "critical",
                    0,
                    format!("光口未注册成功（当前状态 {pon_state_label}，非 O5 / EPON_LINK_UP）"),
                )
            } else if rx_bad {
                (
                    "critical",
                    2,
                    format!(
                        "光功率异常（收光 {:.2} dBm，建议 -27 ~ -8 dBm）",
                        cur.pon_rx_dbm.unwrap_or(0.0)
                    ),
                )
            } else if !proto_ok && cur.wan_ipv4.is_empty() {
                ("critical", 0, "未配置有效的 WAN 上网协议且未获取到 IPv4 地址".to_string())
            } else if pon_online && !cur.wan_ipv4.is_empty() && rx_ok && cur.ipv6_ready {
                (
                    "optimal",
                    10,
                    format!(
                        "PON {pon_state_label} 正常（收光 {:.2} dBm），{} 已获 IP {}，IPv6 就绪",
                        cur.pon_rx_dbm.unwrap_or(0.0),
                        cur.wan_proto,
                        cur.wan_ipv4
                    ),
                )
            } else if pon_online && !cur.wan_ipv4.is_empty() {
                (
                    "warn",
                    7,
                    format!(
                        "PON {pon_state_label} 在线，{} 已获 IP {}，{}",
                        cur.wan_proto,
                        cur.wan_ipv4,
                        if cur.ipv6_ready {
                            "光功率待复核"
                        } else {
                            "IPv6 未就绪"
                        }
                    ),
                )
            } else {
                // Config present, live PON/IPv4 uncollected -> honest warn, not 10/10
                (
                    "warn",
                    5,
                    format!(
                        "WAN 协议已设为 {}{}，光口注册/在线 IP 实机状态未采集",
                        if cur.wan_proto.is_empty() {
                            "未配置"
                        } else {
                            cur.wan_proto.as_str()
                        },
                        if cur.ipv6_ready { "，IPv6 配置就绪" } else { "" }
                    ),
                )
            };
            checks.push(AuditCheck {
                id: "wan_pon",
                category: "宽带与光路",
                title: "宽带拨号、光口注册与 IPv6",
                status,
                current: cur_desc,
                recommended: "光口处于 O5 / EPON_LINK_UP 注册态、收光在 -27~-8 dBm，WAN 已获 IP 且 IPv6 就绪".to_string(),
                impact: "光衰过大、PON 未注册上线或拨号异常会直接导致丢包、限速或无法联网".to_string(),
                auto_fixable: false,
                points: pts,
            });
        }
    }

    // 7. DNS Upstreams & Memory-Slim Cache (10 pts; aligns with v4.0.2 2000-entry budget & ipsec-gw split DNS)
    {
        let srv_label = if cur.dns_servers.is_empty() {
            "运营商原生 DNS".to_string()
        } else {
            cur.dns_servers.join(", ")
        };

        let (status, pts, cur_desc) = if !cur.has_dhcp_uci {
            ("critical", 0, "未读取到 DNS/DHCP 配置 (/etc/config/dhcp)".to_string())
        } else if cur.dns_cachesize == 0 {
            (
                "critical",
                2,
                format!("DNS 本地缓存已禁用 (cachesize=0)，上游：{srv_label}"),
            )
        } else if cur.ipsec_gw_dns_active && cur.dns_cachesize >= OPTIMAL_MIN_DNS_CACHESIZE {
            (
                "optimal",
                10,
                format!(
                    "已启用分流 DNS + 精简省内存缓存（{} 条{}）",
                    cur.dns_cachesize,
                    if cur.rebind_protection {
                        "，重绑定保护已开启"
                    } else {
                        ""
                    }
                ),
            )
        } else if cur.dns_cachesize >= OPTIMAL_MIN_DNS_CACHESIZE && cur.rebind_protection {
            (
                "optimal",
                10,
                format!(
                    "DNS 精简省内存缓存 {} 条，重绑定保护已开启，上游：{srv_label}",
                    cur.dns_cachesize
                ),
            )
        } else {
            (
                "warn",
                5,
                format!(
                    "DNS 缓存 {} 条（推荐 {RECOMMENDED_DNS_CACHESIZE} 条省内存配置），重绑定保护{}，上游：{srv_label}",
                    cur.dns_cachesize,
                    if cur.rebind_protection { "开启" } else { "关闭" }
                ),
            )
        };
        checks.push(AuditCheck {
            id: "dns_cache",
            category: "DNS 解析",
            title: "DNS 上游与精简解析缓存",
            status,
            current: cur_desc,
            recommended: "配置 2000 条省内存本地解析缓存 + 开启重绑定保护；启用 ipsec-gw 分流时自动保护分流 DNS".to_string(),
            impact: "DNS 缓存过小或上游响应慢会导致网页首屏卡顿；过大缓存则会额外占用路由器内存".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    let score: u64 = checks.iter().map(|c| c.points).sum::<u64>().min(100);
    let optimal_count = checks.iter().filter(|c| c.status == "optimal").count() as u64;
    let issue_count = (checks.len() as u64).saturating_sub(optimal_count);

    AuditReport {
        score,
        optimal_count,
        issue_count,
        current: cur.clone(),
        checks,
    }
}

// ============================================================================
// Public HTTP Handlers
// ============================================================================

pub(super) fn write_audit_mlo_fields(w: &mut JsonWriter, cur: &AuditCurrent) {
    w.kv_bool("wifi_mlo", cur.wifi_mlo);
    match cur.wifi_mlo_active {
        Some(b) => w.kv_bool("wifi_mlo_active", b),
        None => w.kv_null("wifi_mlo_active"),
    }
    match cur.wifi_mlo_supported {
        Some(b) => w.kv_bool("wifi_mlo_supported", b),
        None => w.kv_null("wifi_mlo_supported"),
    }
    w.kv_str("wifi_mlo_reason", &cur.wifi_mlo_reason);
    match cur.wifi_mlo_managed {
        Some(b) => w.kv_bool("wifi_mlo_managed", b),
        None => w.kv_null("wifi_mlo_managed"),
    }
    match cur.wifi_mlo_pending {
        Some(b) => w.kv_bool("wifi_mlo_pending", b),
        None => w.kv_null("wifi_mlo_pending"),
    }
    match cur.wifi_mlo_can_enable {
        Some(b) => w.kv_bool("wifi_mlo_can_enable", b),
        None => w.kv_null("wifi_mlo_can_enable"),
    }
    match cur.wifi_mlo_can_disable {
        Some(b) => w.kv_bool("wifi_mlo_can_disable", b),
        None => w.kv_null("wifi_mlo_can_disable"),
    }
    if let Some(ref rc) = cur.wifi_mlo_required_confirmations_json {
        w.kv_raw("wifi_mlo_required_confirmations", rc);
    }
    match cur.wifi_mlo_snapshot_available {
        Some(b) => w.kv_bool("wifi_mlo_snapshot_available", b),
        None => w.kv_null("wifi_mlo_snapshot_available"),
    }
    match cur.wifi_mlo_credentials_changed {
        Some(b) => w.kv_bool("wifi_mlo_credentials_changed", b),
        None => w.kv_null("wifi_mlo_credentials_changed"),
    }
    w.kv_str("wifi_mlo_restore_mode", &cur.wifi_mlo_restore_mode);
    w.kv_str("wifi_mlo_operation_id", &cur.wifi_mlo_operation_id);
    w.kv_str("wifi_mlo_op_target", &cur.wifi_mlo_op_target);
    w.kv_str("wifi_mlo_op_phase", &cur.wifi_mlo_op_phase);
    w.kv_str("wifi_mlo_op_result", &cur.wifi_mlo_op_result);
    w.kv_str("wifi_mlo_last_error", &cur.wifi_mlo_last_error);
    w.kv_str("wifi_mlo_warning", &cur.wifi_mlo_warning);
    if let Some(ref w7) = cur.wifi7_live_json {
        w.kv_raw("wifi7_live", w7);
    }
}

/// `GET /api/system/setup/audit`
///
/// Inspects real UCI configurations (`/etc/config/{network,firewall,wireless,sqm-npu,dhcp,lowlat}`)
/// and live ZX279133 hardware telemetry (`pon home`, `npu-status`, `wifi7`, `sqm`, `ponctl`)
/// to diagnose throughput bottlenecks and compute an honest 0..100 score.
pub fn handle_setup_audit(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cur = collect_audit_current(sysroot);
    let report = evaluate_audit(&cur);
    let setup_completed = is_setup_completed(sysroot);

    let has_any_source = cur.has_network_uci
        || cur.has_firewall_uci
        || cur.has_wireless_uci
        || cur.has_sqm_uci
        || cur.has_dhcp_uci
        || cur.npu_ready.is_some();
    let hw_prog = match cur.npu_ready {
        Some(true) if cur.flow_offloading && cur.flow_offloading_hw => HwProgrammed::True,
        Some(false) => HwProgrammed::False,
        _ => HwProgrammed::NotApplicable,
    };
    let receipt = build_read_receipt(
        board,
        has_any_source,
        hw_prog,
        format!(
            "guided setup audit completed: score={}/100 ({} optimal, {} issues)",
            report.score, report.optimal_count, report.issue_count
        ),
    );

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("setup_completed", setup_completed);
    w.kv_u64("score", report.score);
    w.kv_u64("optimal_count", report.optimal_count);
    w.kv_u64("issue_count", report.issue_count);

    w.key_obj("current");
    w.kv_str("wan_proto", &report.current.wan_proto);
    w.kv_str("wan_device", &report.current.wan_device);
    w.kv_str("wan_username", &report.current.wan_username);
    w.kv_str("wan_ipv4", &report.current.wan_ipv4);
    w.kv_bool("pon_disabled", report.current.pon_disabled);
    w.kv_bool("wan_mode_bridge", report.current.wan_mode_bridge);
    w.kv_str("pon_o_state", &report.current.pon_o_state);
    w.kv_str("pon_mode", &report.current.pon_mode);
    w.kv_bool(
        "pon_online",
        if report.current.pon_disabled {
            !report.current.wan_ipv4.is_empty()
        } else {
            is_pon_online(&report.current)
        },
    );
    match report.current.pon_rx_dbm {
        Some(v) => w.kv_f64("pon_rx_dbm", v, 2),
        None => w.kv_null("pon_rx_dbm"),
    }
    w.kv_u64("down_mbps", report.current.down_mbps);
    w.kv_u64("up_mbps", report.current.up_mbps);
    w.kv_bool("sqm_enabled", report.current.sqm_enabled);
    w.kv_bool("sqm_autorate", report.current.sqm_autorate);
    w.kv_str("aql_mode", &report.current.aql_mode);
    w.kv_str("tcp_cc", &report.current.tcp_cc);
    w.kv_bool("flow_offloading", report.current.flow_offloading);
    w.kv_bool("flow_offloading_hw", report.current.flow_offloading_hw);
    w.kv_bool("synflood_protect", report.current.synflood_protect);
    match report.current.npu_ready {
        Some(b) => w.kv_bool("npu_ready", b),
        None => w.kv_null("npu_ready"),
    }
    match report.current.woe_active {
        Some(b) => w.kv_bool("woe_active", b),
        None => w.kv_null("woe_active"),
    }
    w.kv_u64("packet_steering", report.current.packet_steering);
    w.kv_u64("steering_flows", report.current.steering_flows);
    w.kv_str("cpu_governor", &report.current.cpu_governor);
    match report.current.cpu_max_khz {
        Some(k) if k > 0 => w.kv_u64("cpu_max_mhz", k / 1000),
        _ => w.kv_null("cpu_max_mhz"),
    }
    match report.current.cpu_cur_khz {
        Some(k) if k > 0 => w.kv_u64("cpu_cur_mhz", k / 1000),
        _ => w.kv_null("cpu_cur_mhz"),
    }
    w.kv_str("wifi_ssid", &report.current.wifi_ssid);
    w.kv_str("wifi_5g_htmode", &report.current.wifi_5g_htmode);
    w.kv_str("wifi_5g_channel", &report.current.wifi_5g_channel);
    w.kv_str("wifi_5g_configured_channel", &report.current.wifi_5g_configured_channel);
    w.kv_str("wifi_2g_channel", &report.current.wifi_2g_channel);
    w.kv_str("wifi_country", &report.current.wifi_country);
    write_audit_mlo_fields(&mut w, &report.current);
    w.key_arr("dns_servers");
    for srv in &report.current.dns_servers {
        w.val_str(srv);
    }
    w.end_arr();
    w.kv_u64("dns_cachesize", report.current.dns_cachesize);
    w.kv_bool("rebind_protection", report.current.rebind_protection);
    w.kv_bool("ipsec_gw_dns_active", report.current.ipsec_gw_dns_active);
    w.kv_bool("ipv6_ready", report.current.ipv6_ready);
    w.end_obj();

    w.key_arr("checks");
    for chk in &report.checks {
        w.begin_obj();
        w.kv_str("id", chk.id);
        w.kv_str("category", chk.category);
        w.kv_str("title", chk.title);
        w.kv_str("status", chk.status);
        w.kv_str("current", &chk.current);
        w.kv_str("recommended", &chk.recommended);
        w.kv_str("impact", &chk.impact);
        w.kv_bool("auto_fixable", chk.auto_fixable);
        w.end_obj();
    }
    w.end_arr();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
