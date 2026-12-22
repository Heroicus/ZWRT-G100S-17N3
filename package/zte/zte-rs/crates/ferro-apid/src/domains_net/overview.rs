// SPDX-License-Identifier: GPL-2.0-only
//! Overview active connections (`/api/overview/connections`).

use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::{HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::shared::{build_read_receipt, parse_conntrack_rows, write_board_header};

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
    let (rows, complete, present) = parse_conntrack_rows(sysroot, limit);
    let hw_cnt = rows.iter().filter(|r| r.hw_offload).count();
    let sw_cnt = rows.iter().filter(|r| r.sw_offload).count();

    let receipt = build_read_receipt(
        board,
        present && complete,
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
            "conntrack truncated at bounded scan cap"
        } else {
            "bounded conntrack table snapshot"
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("total", rows.len() as u64);
    w.kv_u64("hw_offload_count", hw_cnt as u64);
    w.kv_u64("sw_offload_count", sw_cnt as u64);
    w.kv_bool("complete", complete);
    w.key_arr("connections");
    for r in &rows {
        w.begin_obj();
        w.kv_str("proto", &r.proto);
        w.kv_str("state", &r.state);
        w.kv_str("src", &r.src);
        w.kv_str("dst", &r.dst);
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
