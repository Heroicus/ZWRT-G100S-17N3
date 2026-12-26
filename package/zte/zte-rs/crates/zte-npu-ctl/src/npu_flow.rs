// SPDX-License-Identifier: GPL-2.0-only
//! `npu-qos flow`: opt-in 0x0f generic CTL flow bundles.
//!
//! Example:
//!   npu-qos flow add 'in=lan1,out=wan,proto=tcp,sport=12345,dport=443,src=192.168.1.10,dst=203.0.113.10,srcmac=02:00:00:00:00:01,dstmac=02:00:00:00:00:02' \
//!                    'in=wan,out=lan1,proto=tcp,sport=443,dport=12345,src=203.0.113.10,dst=192.168.1.10,srcmac=02:00:00:00:00:02,dstmac=02:00:00:00:00:01' 300000
//!
//! The kernel verifies the pair, allocates a handle and keeps the lease; the
//! CLI only translates key=value specs to `zte_npu_flow_op_req`.

use crate::npu_ctl::{errno_msg, NpuCtl};
use std::io::Write;
use zte_sys::uapi_npu::{
    ZteNpuFlowDir, ZteNpuFlowOpReq, ZTE_NPU_FLOW_F_DNAT4, ZTE_NPU_FLOW_F_DNAT6,
    ZTE_NPU_FLOW_F_PORT_XLATE, ZTE_NPU_FLOW_F_QUEUE, ZTE_NPU_FLOW_F_SNAT4,
    ZTE_NPU_FLOW_F_SNAT6, ZTE_NPU_FLOW_F_SUPPORTED_MASK, ZTE_NPU_FLOW_LEASE_MAX_MS,
    ZTE_NPU_FLOW_OP_ADD, ZTE_NPU_FLOW_OP_DEL, ZTE_NPU_FLOW_OP_FLUSH, ZTE_NPU_FLOW_OP_GET,
    ZTE_NPU_FLOW_OP_REFRESH, ZTE_NPU_FLOW_S_ACTIVE, ZTE_NPU_FLOW_S_COUNTER_ERR,
    ZTE_NPU_FLOW_S_PARTIAL, ZTE_NPU_FLOW_S_STALE, ZTE_NPU_FLOW_API_VERSION,
};

const USAGE: &str = "\
Usage:
  npu-qos flow add FWD_SPEC REV_SPEC [LEASE_MS]
  npu-qos flow del HANDLE
  npu-qos flow get HANDLE
  npu-qos flow refresh HANDLE [LEASE_MS]
  npu-qos flow flush
  npu-qos flow --help

Each SPEC is one comma-separated key=value argument:
  in=IFNAME|IFINDEX,out=IFNAME|IFINDEX,proto=tcp|udp,sport=N,dport=N,
  src=IP,dst=IP,xsrc=IP,xdst=IP,xsport=N,xdport=N,srcmac=MAC,dstmac=MAC,queue=0..7
xsrc/xdst/xsport/xdport default to src/dst/sport/dport; family is inferred.
";

fn resolve_ifindex(token: &str) -> Result<u32, String> {
    if let Ok(v) = token.parse::<u32>() {
        if v > 0 {
            return Ok(v);
        }
    }
    if token.is_empty() || token.len() >= 16 || token.contains('/') {
        return Err(format!("invalid interface '{token}'"));
    }
    let path = format!("/sys/class/net/{token}/ifindex");
    std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {path}: {e}"))?
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid ifindex at {path}"))
        .and_then(|v| if v > 0 { Ok(v) } else { Err(format!("invalid ifindex at {path}")) })
}

fn parse_mac(raw: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC '{raw}' (expected six octets)"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return Err(format!("invalid MAC '{raw}'"));
        }
        out[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC '{raw}'"))?;
    }
    if out == [0, 0, 0, 0, 0, 0] {
        return Err("Ethernet MAC must be nonzero".to_string());
    }
    Ok(out)
}

fn parse_ip(raw: &str, out: &mut [u8; 16]) -> Result<u8, String> {
    if let Ok(v4) = raw.parse::<std::net::Ipv4Addr>() {
        out[..4].copy_from_slice(&v4.octets());
        return Ok(4);
    }
    if let Ok(v6) = raw.parse::<std::net::Ipv6Addr>() {
        out.copy_from_slice(&v6.octets());
        return Ok(6);
    }
    Err(format!("invalid IP address '{raw}'"))
}

fn parse_port(map: &std::collections::HashMap<&str, &str>, key: &str) -> Result<u16, String> {
    let raw = map.get(key).ok_or_else(|| format!("missing {key}=N"))?;
    let v = raw
        .parse::<u16>()
        .map_err(|_| format!("invalid {key} '{raw}'"))?;
    if v == 0 {
        return Err(format!("{key} must be 1..65535"));
    }
    Ok(v)
}

fn parse_spec(spec: &str) -> Result<ZteNpuFlowDir, String> {
    let mut map = std::collections::HashMap::new();
    for pair in spec.split(',') {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| format!("invalid spec token '{pair}' (expected key=value)"))?;
        if map.insert(k.trim(), v.trim()).is_some() {
            return Err(format!("duplicate spec key '{k}'"));
        }
    }
    let mut d = ZteNpuFlowDir::default();
    d.ingress_ifindex = resolve_ifindex(
        map.get("in")
            .ok_or_else(|| "missing in=IFNAME|IFINDEX".to_string())?,
    )?;
    d.egress_ifindex = resolve_ifindex(
        map.get("out")
            .ok_or_else(|| "missing out=IFNAME|IFINDEX".to_string())?,
    )?;
    if d.ingress_ifindex == d.egress_ifindex {
        return Err("in and out must differ".to_string());
    }
    let proto = *map.get("proto").ok_or_else(|| "missing proto=tcp|udp".to_string())?;
    d.proto = match proto {
        "tcp" | "TCP" => 6,
        "udp" | "UDP" => 17,
        _ => return Err(format!("invalid proto '{proto}' (tcp|udp)")),
    };
    d.sport = parse_port(&map, "sport")?;
    d.dport = parse_port(&map, "dport")?;
    let src = parse_ip(
        map.get("src").ok_or_else(|| "missing src=IP".to_string())?,
        &mut d.src,
    )?;
    let dst = parse_ip(
        map.get("dst").ok_or_else(|| "missing dst=IP".to_string())?,
        &mut d.dst,
    )?;
    if src != dst {
        return Err("src and dst must use the same address family".to_string());
    }
    d.family = if src == 4 { 2 } else { 10 };
    if let Some(x) = map.get("xsrc") {
        if parse_ip(x, &mut d.xsrc)? != src {
            return Err("xsrc must use the same address family".to_string());
        }
    } else {
        d.xsrc = d.src;
    }
    if let Some(x) = map.get("xdst") {
        if parse_ip(x, &mut d.xdst)? != src {
            return Err("xdst must use the same address family".to_string());
        }
    } else {
        d.xdst = d.dst;
    }
    d.xsport = match map.get("xsport") {
        Some(raw) => {
            let v = raw.parse::<u16>().map_err(|_| format!("invalid xsport '{raw}'"))?;
            if v == 0 { return Err("xsport must be 1..65535".to_string()); }
            v
        }
        None => d.sport,
    };
    d.xdport = match map.get("xdport") {
        Some(raw) => {
            let v = raw.parse::<u16>().map_err(|_| format!("invalid xdport '{raw}'"))?;
            if v == 0 { return Err("xdport must be 1..65535".to_string()); }
            v
        }
        None => d.dport,
    };
    d.eth_src = parse_mac(
        map.get("srcmac")
            .ok_or_else(|| "missing srcmac=MAC".to_string())?,
    )?;
    d.eth_dst = parse_mac(
        map.get("dstmac")
            .ok_or_else(|| "missing dstmac=MAC".to_string())?,
    )?;
    if let Some(raw) = map.get("queue") {
        let v = raw.parse::<u8>().map_err(|_| format!("invalid queue '{raw}'"))?;
        if v > 7 {
            return Err("queue must be 0..7".to_string());
        }
        d.queue = v;
        d.flags |= ZTE_NPU_FLOW_F_QUEUE;
    }
    let addr_changed = d.src != d.xsrc || d.dst != d.xdst;
    let port_changed = d.sport != d.xsport || d.dport != d.xdport;
    if d.xsrc != d.src {
        d.flags |= if d.family == 2 { ZTE_NPU_FLOW_F_SNAT4 } else { ZTE_NPU_FLOW_F_SNAT6 };
    }
    if d.xdst != d.dst {
        d.flags |= if d.family == 2 { ZTE_NPU_FLOW_F_DNAT4 } else { ZTE_NPU_FLOW_F_DNAT6 };
    }
    if port_changed {
        d.flags |= ZTE_NPU_FLOW_F_PORT_XLATE;
    }
    if addr_changed || port_changed {
        // flags are hints; make sure only supported bits can reach the kernel
    }
    if d.flags & !ZTE_NPU_FLOW_F_SUPPORTED_MASK != 0 {
        return Err("unsupported flow flags".to_string());
    }
    Ok(d)
}

fn print_status(req: &ZteNpuFlowOpReq, out: &mut dyn Write) {
    let _ = write!(
        out,
        "handle={} status=0x{:x} packets={} bytes={} owner_uid={} owner_pid={} lease_ms={}",
        req.handle, req.status, req.packets, req.bytes, req.owner_uid, req.owner_pid, req.lease_ms
    );
    let mut names = Vec::new();
    if req.status & ZTE_NPU_FLOW_S_ACTIVE != 0 { names.push("active"); }
    if req.status & ZTE_NPU_FLOW_S_PARTIAL != 0 { names.push("partial"); }
    if req.status & ZTE_NPU_FLOW_S_STALE != 0 { names.push("stale"); }
    if req.status & ZTE_NPU_FLOW_S_COUNTER_ERR != 0 { names.push("counter_err"); }
    if !names.is_empty() {
        let _ = write!(out, " state={}", names.join(","));
    }
    let _ = writeln!(out);
}

/// Core testable `npu-qos flow` runner; `args[0]` is the operator (`add`, ...).
pub fn run_npu_flow(
    args: &[String],
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let op = args.first().map(String::as_str).unwrap_or("--help");
    if op == "-h" || op == "--help" || op == "help" {
        let _ = stdout.write_all(USAGE.as_bytes());
        return 0;
    }
    let mut req = ZteNpuFlowOpReq {
        version: ZTE_NPU_FLOW_API_VERSION,
        ..Default::default()
    };
    match op {
        "add" => {
            if args.len() < 3 || args.len() > 4 {
                let _ = stderr.write_all(USAGE.as_bytes());
                return 2;
            }
            let Ok(fwd) = parse_spec(&args[1]) else {
                let _ = writeln!(stderr, "npu-flow: invalid FWD_SPEC");
                return 2;
            };
            let Ok(rev) = parse_spec(&args[2]) else {
                let _ = writeln!(stderr, "npu-flow: invalid REV_SPEC");
                return 2;
            };
            if fwd.family != rev.family || fwd.proto != rev.proto {
                let _ = writeln!(stderr, "npu-flow: FWD/REV family and proto must match");
                return 2;
            }
            if args.len() == 4 {
                match args[3].parse::<u32>() {
                    Ok(v) if v <= ZTE_NPU_FLOW_LEASE_MAX_MS => req.lease_ms = v,
                    _ => {
                        let _ = writeln!(stderr, "npu-flow: invalid LEASE_MS");
                        return 2;
                    }
                }
            }
            req.op = ZTE_NPU_FLOW_OP_ADD;
            req.fwd = fwd;
            req.rev = rev;
        }
        "del" | "get" => {
            if args.len() != 2 {
                let _ = stderr.write_all(USAGE.as_bytes());
                return 2;
            }
            let Ok(handle) = args[1].parse::<u64>() else {
                let _ = writeln!(stderr, "npu-flow: invalid HANDLE");
                return 2;
            };
            req.handle = handle;
            req.op = if op == "del" { ZTE_NPU_FLOW_OP_DEL } else { ZTE_NPU_FLOW_OP_GET };
        }
        "refresh" => {
            if args.len() < 2 || args.len() > 3 {
                let _ = stderr.write_all(USAGE.as_bytes());
                return 2;
            }
            let Ok(handle) = args[1].parse::<u64>() else {
                let _ = writeln!(stderr, "npu-flow: invalid HANDLE");
                return 2;
            };
            req.handle = handle;
            if args.len() == 3 {
                match args[2].parse::<u32>() {
                    Ok(v) if v <= ZTE_NPU_FLOW_LEASE_MAX_MS => req.lease_ms = v,
                    _ => {
                        let _ = writeln!(stderr, "npu-flow: invalid LEASE_MS");
                        return 2;
                    }
                }
            }
            req.op = ZTE_NPU_FLOW_OP_REFRESH;
        }
        "flush" => {
            if args.len() != 1 {
                let _ = stderr.write_all(USAGE.as_bytes());
                return 2;
            }
            req.op = ZTE_NPU_FLOW_OP_FLUSH;
        }
        _ => {
            let _ = stderr.write_all(USAGE.as_bytes());
            return 2;
        }
    }
    let writable = req.op != ZTE_NPU_FLOW_OP_GET;
    if let Err(e) = ctl.flow_op(&mut req, writable) {
        let _ = writeln!(stderr, "npu-flow: {op} failed: {}", errno_msg(e));
        return 1;
    }
    if req.op == ZTE_NPU_FLOW_OP_FLUSH {
        let _ = writeln!(stdout, "flushed={} status=0x{:x}", req.count, req.status);
    } else {
        print_status(&req, stdout);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use zte_sys::libc_ffi::ENOTTY;
    use zte_sys::uapi_npu::{
        zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
        zte_npu_tun_op_req, zte_npu_wan_ports_req,
    };

    struct MockCtl {
        last: std::cell::RefCell<Option<ZteNpuFlowOpReq>>,
    }
    impl NpuCtl for MockCtl {
        fn get_qos_status(&self, _: &mut zte_npu_qos_status) -> Result<(), i32> { Err(ENOTTY) }
        fn qos_op(&self, _: &mut zte_npu_qos_op_req) -> Result<(), i32> { Err(ENOTTY) }
        fn tun_op(&self, _: &mut zte_npu_tun_op_req, _: bool) -> Result<(), i32> { Err(ENOTTY) }
        fn get_clients(&self, _: &mut zte_npu_clients_resp) -> Result<(), i32> { Err(ENOTTY) }
        fn set_client(&self, _: &mut zte_npu_client_req) -> Result<(), i32> { Err(ENOTTY) }
        fn sync_wan_ports(&self, _: &mut zte_npu_wan_ports_req, _: bool) -> Result<(), i32> { Err(ENOTTY) }
        fn flow_op(&self, req: &mut ZteNpuFlowOpReq, _: bool) -> Result<(), i32> {
            if req.op == ZTE_NPU_FLOW_OP_ADD {
                req.handle = 0x1234;
            }
            req.status = ZTE_NPU_FLOW_S_ACTIVE;
            *self.last.borrow_mut() = Some(*req);
            Ok(())
        }
    }

    fn run(args: &[&str]) -> (i32, String, String, Option<ZteNpuFlowOpReq>) {
        let ctl = MockCtl { last: std::cell::RefCell::new(None) };
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_npu_flow(&argv, &ctl, &mut out, &mut err);
        let last = *ctl.last.borrow();
        (rc, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), last)
    }

    #[test]
    fn parses_spec_and_fills_nat_and_queue() {
        let fwd = parse_spec("in=10,out=20,proto=tcp,sport=12345,dport=443,src=192.168.1.10,dst=203.0.113.10,xsrc=203.0.113.20,xdst=203.0.113.30,xdport=8443,srcmac=02:00:00:00:00:01,dstmac=02:00:00:00:00:02,queue=3").unwrap();
        let rev = parse_spec("in=20,out=10,proto=tcp,sport=8443,dport=12345,src=203.0.113.10,dst=203.0.113.20,xsrc=203.0.113.10,xdst=192.168.1.10,srcmac=02:00:00:00:00:02,dstmac=02:00:00:00:00:01").unwrap();
        assert_eq!(fwd.family, 2);
        assert_eq!(fwd.proto, 6);
        assert_eq!(fwd.xsrc, [203, 0, 113, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(fwd.xdport, 8443);
        assert_eq!(fwd.xsport, fwd.sport);
        assert_eq!(fwd.flags & ZTE_NPU_FLOW_F_QUEUE, ZTE_NPU_FLOW_F_QUEUE);
        assert_eq!(fwd.flags & ZTE_NPU_FLOW_F_SNAT4, ZTE_NPU_FLOW_F_SNAT4);
        assert_eq!(fwd.flags & ZTE_NPU_FLOW_F_DNAT4, ZTE_NPU_FLOW_F_DNAT4);
        assert_eq!(fwd.flags & ZTE_NPU_FLOW_F_PORT_XLATE, ZTE_NPU_FLOW_F_PORT_XLATE);
        assert_eq!(rev.dport, 12345);
        assert_eq!(rev.xdst, [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(parse_spec("in=10,out=20,proto=icmp,sport=1,dport=2,src=1.1.1.1,dst=2.2.2.2,srcmac=02:00:00:00:00:01,dstmac=02:00:00:00:00:02").is_err());
        assert!(parse_spec("in=10,out=10,proto=tcp,sport=1,dport=2,src=1.1.1.1,dst=2.2.2.2,srcmac=02:00:00:00:00:01,dstmac=02:00:00:00:00:02").is_err());
    }

    #[test]
    fn add_cli_emits_request_and_prints_handle() {
        let fwd = "in=10,out=20,proto=udp,sport=5353,dport=53,src=192.168.1.10,dst=203.0.113.10,srcmac=02:00:00:00:00:01,dstmac=02:00:00:00:00:02";
        let rev = "in=20,out=10,proto=udp,sport=53,dport=5353,src=203.0.113.10,dst=192.168.1.10,srcmac=02:00:00:00:00:02,dstmac=02:00:00:00:00:01";
        let (rc, out, err, req) = run(&["add", fwd, rev, "1000"]);
        assert_eq!(rc, 0, "{err}");
        assert!(out.contains("handle=4660"), "{out}");
        assert!(out.contains("active"), "{out}");
        let req = req.unwrap();
        assert_eq!(req.version, ZTE_NPU_FLOW_API_VERSION);
        assert_eq!(req.op, ZTE_NPU_FLOW_OP_ADD);
        assert_eq!(req.lease_ms, 1000);
        assert_eq!(req.fwd.ingress_ifindex, 10);
        assert_eq!(req.fwd.egress_ifindex, 20);
        assert_eq!(req.rev.ingress_ifindex, 20);
        assert_eq!(req.rev.egress_ifindex, 10);
    }

    #[test]
    fn del_get_flush_cli_roundtrip() {
        let (rc, out, _, req) = run(&["get", "42"]);
        assert_eq!((rc, req.unwrap().handle), (0, 42));
        assert!(out.contains("status=0x1"));
        let (rc, _, _, req) = run(&["del", "42"]);
        assert_eq!((rc, req.unwrap().op), (0, ZTE_NPU_FLOW_OP_DEL));
        let (rc, _, _, req) = run(&["refresh", "42", "60000"]);
        assert_eq!((rc, req.unwrap().lease_ms), (0, 60000));
        let (rc, _, _, req) = run(&["flush"]);
        assert_eq!((rc, req.unwrap().op), (0, ZTE_NPU_FLOW_OP_FLUSH));
        assert_eq!(run(&["--help"]).0, 0);
        assert_eq!(run(&["add"]).0, 2);
    }
}
