// SPDX-License-Identifier: GPL-2.0-only
//! Overview active connections (`/api/overview/connections`).

use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::{HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::shared::{build_read_receipt, parse_conntrack_rows_filtered, write_board_header};

pub fn handle_overview_connections(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let limit = req
        .query_param("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 512);
    let ip_filter = req
        .query_param_decoded("ip")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (rows, complete, present) =
        parse_conntrack_rows_filtered(sysroot, limit, ip_filter.as_deref());
    let hw_cnt = rows.iter().filter(|r| r.hw_offload).count();
    let sw_cnt = rows.iter().filter(|r| r.sw_offload).count();
    let ft_summary = crate::live_hw::read_flowtable_summary_with_fallback(
        sysroot,
        Some((hw_cnt as u64, sw_cnt as u64)),
    );
    let conntrack_total = crate::live_hw::read_conntrack_total(sysroot, Some(rows.len() as u64))
        .unwrap_or(rows.len() as u64);

    let receipt = build_read_receipt(
        board,
        present,
        if hw_cnt > 0 {
            HwProgrammed::True
        } else if rows.is_empty() {
            HwProgrammed::NotApplicable
        } else {
            HwProgrammed::False
        },
        if !present {
            "/proc/net/nf_conntrack unavailable"
        } else if !complete {
            "conntrack truncated at bounded limit"
        } else {
            "bounded conntrack table snapshot"
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("present", present);
    w.kv_u64("total", rows.len() as u64);
    w.kv_u64("hw_offload_count", hw_cnt as u64);
    w.kv_u64("sw_offload_count", sw_cnt as u64);
    w.kv_u64("flowtable_total", ft_summary.flowtable_total);
    w.kv_u64("flowtable_hw", ft_summary.flowtable_hw);
    w.kv_u64("flowtable_sw", ft_summary.flowtable_sw);
    w.kv_u64("flowtable_hw_pct", ft_summary.flowtable_hw_pct as u64);
    w.kv_u64("conntrack_total", conntrack_total);
    w.kv_bool("complete", complete);
    w.key_arr("connections");
    for r in &rows {
        w.begin_obj();
        w.kv_str("proto", &r.proto);
        w.kv_str("state", &r.state);
        w.kv_str("src", &r.src);
        w.kv_str("dst", &r.dst);
        w.kv_str("reply_src", &r.reply_src);
        w.kv_str("reply_dst", &r.reply_dst);
        w.kv_str("sport", &r.sport);
        w.kv_str("dport", &r.dport);
        w.kv_bool("hw_offload", r.hw_offload);
        w.kv_bool("sw_offload", r.sw_offload);
        w.kv_u64("packets", r.packets);
        w.kv_u64("bytes", r.bytes);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;

    #[test]
    fn overview_connections_filters_ip_before_limit_and_handles_truncation() {
        let dir = super::super::shared::test_support::temp_dir("ov_conn");
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.10 dst=1.1.1.1 sport=1000 dport=443 packets=1 bytes=100 src=1.1.1.1 dst=203.0.113.1 sport=443 dport=1000 packets=2 bytes=200\n\
             ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.99 dst=8.8.8.8 sport=2000 dport=53 packets=3 bytes=300 src=8.8.8.8 dst=203.0.113.1 sport=53 dport=2000 packets=4 bytes=400 [HW_OFFLOAD]\n",
        )
        .unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let req = HttpRequest {
            method: "GET".to_string(),
            target: "/api/overview/connections?limit=1&ip=192.168.10.99".to_string(),
            path: "/api/overview/connections".to_string(),
            query: "limit=1&ip=192.168.10.99".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let resp = handle_overview_connections(&req, Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert!(body.contains(r#""present":true"#), "{body}");
        assert!(body.contains(r#""total":1"#), "{body}");
        assert!(body.contains(r#""complete":true"#), "{body}");
        assert!(body.contains("192.168.10.99"), "{body}");
        assert!(body.contains(r#""bytes":700"#), "{body}");

        let trunc_req = HttpRequest {
            method: "GET".to_string(),
            target: "/api/overview/connections?limit=1".to_string(),
            path: "/api/overview/connections".to_string(),
            query: "limit=1".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let trunc_body = String::from_utf8(handle_overview_connections(&trunc_req, Some(&dir), &board).body).unwrap();
        assert!(trunc_body.contains(r#""complete":false"#), "{trunc_body}");
        assert!(trunc_body.contains(r#""health":"Healthy""#), "{trunc_body}");
        assert!(!trunc_body.contains(r#""health":"Failed""#), "{trunc_body}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overview_connections_exposes_accurate_flowtable_hw_pct_with_conntrack_total() {
        let dir = super::super::shared::test_support::temp_dir("ov_conn_ft");
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("proc/sys/net/netfilter")).unwrap();
        fs::write(
            dir.join("proc/net/nf_flowtable_summary"),
            "version=1 source=flowtable sample=55 interval_ms=3000 status=ok connections=24 hw=24 sw=0\n",
        )
        .unwrap();
        fs::write(dir.join("proc/sys/net/netfilter/nf_conntrack_count"), "104\n").unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.10 dst=1.1.1.1 sport=1000 dport=443 packets=1 bytes=100 src=1.1.1.1 dst=203.0.113.1 sport=443 dport=1000 packets=2 bytes=200\n\
             ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.20 dst=8.8.8.8 sport=2000 dport=443 packets=3 bytes=300 src=8.8.8.8 dst=203.0.113.1 sport=443 dport=2000 packets=4 bytes=400 [HW_OFFLOAD]\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let req = HttpRequest {
            method: "GET".to_string(),
            target: "/api/overview/connections?limit=200".to_string(),
            path: "/api/overview/connections".to_string(),
            query: "limit=200".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let resp = handle_overview_connections(&req, Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert!(body.contains(r#""flowtable_total":24"#), "{body}");
        assert!(body.contains(r#""flowtable_hw":24"#), "{body}");
        assert!(body.contains(r#""flowtable_sw":0"#), "{body}");
        assert!(body.contains(r#""flowtable_hw_pct":100"#), "{body}");
        assert!(body.contains(r#""conntrack_total":104"#), "{body}");
        let _ = fs::remove_dir_all(&dir);
    }
}
