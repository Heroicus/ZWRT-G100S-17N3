// SPDX-License-Identifier: GPL-2.0-only
//! Patch only scalar entries of the outer Clash mapping, never reserialize a subscription.

use super::{ProxyEngineMeta, MAX_SUB_CONFIG_BYTES};

pub(super) fn sync_tproxy(
    app: &str,
    mut yaml: String,
    meta: &ProxyEngineMeta,
) -> Result<(String, &'static str), &'static str> {
    if app != "mihomo" || meta.mode != "tproxy" {
        return Ok((yaml, ""));
    }
    let port = meta.tproxy_port.to_string();
    let fields = [("tproxy-port", port.as_str()), ("routing-mark", "255")];
    let mut seen = [false; 2];
    let mut edits = Vec::new();
    let mut first_key = None;
    let mut header = false;
    let mut ended = false;
    let mut after_scalar = false;
    let body = yaml.trim_start_matches('\u{feff}');
    let mut pos = yaml.len() - body.len();
    const INVALID: &str = "订阅须为单个 Clash YAML 映射，TPROXY 顶层字段须为唯一标量；原配置未改动";

    for raw in body.split_inclusive('\n') {
        let start = pos;
        pos += raw.len();
        let line = raw.trim_end_matches(['\r', '\n']);
        let content = line.trim_start();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if ended {
            return Err(INVALID);
        }
        if line.starts_with('%') && first_key.is_none() && !header {
            continue;
        }
        let marker = line
            .split_once('#')
            .map_or(line, |(left, _)| left)
            .trim_end();
        if marker == "---" {
            if header || first_key.is_some() {
                return Err(INVALID);
            }
            header = true;
            continue;
        }
        if marker == "..." {
            ended = true;
            continue;
        }
        let indent = line.len() - content.len();
        let &mut (_, root_indent) = first_key.get_or_insert((start, indent));
        if indent > root_indent {
            if after_scalar {
                return Err(INVALID);
            }
            continue;
        }
        if indent < root_indent || content.starts_with(['{', '[', '?']) {
            return Err(INVALID);
        }
        after_scalar = false;
        let Some((key, tail)) = content.split_once(':') else {
            continue;
        };
        let key = key.trim_end();
        let key = key
            .strip_prefix('"')
            .and_then(|k| k.strip_suffix('"'))
            .or_else(|| key.strip_prefix('\'').and_then(|k| k.strip_suffix('\'')))
            .unwrap_or(key);
        let Some(index) = fields.iter().position(|(name, _)| *name == key) else {
            continue;
        };
        if seen[index] {
            return Err(INVALID);
        }
        seen[index] = true;
        after_scalar = true;
        let before_comment = tail.split_once('#').map_or(tail, |(value, _)| value);
        let value = before_comment.trim();
        if value.starts_with(['|', '>', '[', '{', '&', '*', '!']) {
            return Err(INVALID);
        }
        let wanted = fields[index].1;
        if value != wanted {
            let colon_end = start + line.len() - tail.len();
            let value_end = colon_end + before_comment.trim_end().len();
            let suffix = if tail.starts_with('#') { " " } else { "" };
            edits.push((colon_end..value_end, format!(" {wanted}{suffix}")));
        }
    }

    let (insert_at, indent) = first_key.ok_or(INVALID)?;
    let eol = if yaml.contains("\r\n") { "\r\n" } else { "\n" };
    let mut missing = String::new();
    for ((key, value), found) in fields.into_iter().zip(seen) {
        if !found {
            missing.push_str(&format!("{:indent$}{key}: {value}{eol}", ""));
        }
    }
    if missing.is_empty() && edits.is_empty() {
        return Ok((yaml, "；TPROXY 端口和出站标记已匹配，无需修改"));
    }
    for (range, replacement) in edits.into_iter().rev() {
        yaml.replace_range(range, &replacement);
    }
    yaml.insert_str(insert_at, &missing);
    if yaml.len() > MAX_SUB_CONFIG_BYTES {
        return Err("自动同步后订阅超过 2 MiB 上限，原配置未改动");
    }
    Ok((
        yaml,
        "；已自动补齐或同步 tproxy-port 和 routing-mark（255）",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_store::proxy::load_proxy_meta;

    fn meta() -> ProxyEngineMeta {
        // Empty sysroot fixture: never load the host's saved configuration.
        load_proxy_meta(Some(std::path::Path::new("/dev/null")), "mihomo")
    }

    fn sync(text: &str) -> String {
        sync_tproxy("mihomo", text.into(), &meta()).unwrap().0
    }

    #[test]
    fn inserts_both_after_comments_and_header_preserving_crlf_and_bom() {
        let src = "\u{feff}# Clash\r\n--- # header\r\n\r\nproxies: []\r\n...\r\n";
        let expected = src.replace(
            "proxies:",
            "tproxy-port: 7893\r\nrouting-mark: 255\r\nproxies:",
        );
        assert_eq!(sync(src), expected);
        assert_eq!(sync(&expected), expected);
        assert_eq!(
            sync("mode: rule"),
            "tproxy-port: 7893\nrouting-mark: 255\nmode: rule"
        );
    }

    #[test]
    fn corrects_existing_scalars_without_touching_comments_or_nested_fields() {
        let nested = "proxies:\n  - name: sample\n    routing-mark: 17\ntun:\n  tproxy-port: 88\n";
        let src =
            format!("# comment\n{nested}'tproxy-port' : 12  # keep\n\"routing-mark\": 0xff\n");
        let mut m = meta();
        m.tproxy_port = 9012;
        let (out, msg) = sync_tproxy("mihomo", src, &m).unwrap();
        assert!(msg.contains("同步"));
        assert_eq!(
            out,
            format!("# comment\n{nested}'tproxy-port' : 9012  # keep\n\"routing-mark\": 255\n")
        );
        assert_eq!(
            sync(nested),
            format!("tproxy-port: 7893\nrouting-mark: 255\n{nested}")
        );
    }

    #[test]
    fn correct_values_are_byte_identical_and_partial_config_is_idempotent() {
        let ok = "tproxy-port:   7893  # same\nrouting-mark: 255";
        let (out, msg) = sync_tproxy("mihomo", ok.into(), &meta()).unwrap();
        assert_eq!(out, ok);
        assert!(msg.contains("无需修改"));
        let once = sync("---\nmode: rule\nrouting-mark: 0\n");
        assert_eq!(
            once,
            "---\ntproxy-port: 7893\nmode: rule\nrouting-mark: 255\n"
        );
        assert_eq!(sync(&once), once);
    }

    #[test]
    fn tun_mixed_and_non_mihomo_are_untouched() {
        for (app, mode) in [
            ("mihomo", "tun"),
            ("mihomo", "mixed"),
            ("sing-box", "tproxy"),
            ("xray-core", "tproxy"),
        ] {
            let mut m = meta();
            m.mode = mode.into();
            let src = "mode: rule\nrouting-mark: 42\n";
            assert_eq!(sync_tproxy(app, src.into(), &m).unwrap(), (src.into(), ""));
        }
    }

    #[test]
    fn rejects_ambiguous_documents_and_oversized_results_before_writing() {
        for bad in [
            "mode: rule\n---\nmode: direct",
            "routing-mark: 1\n'routing-mark': 2",
            "tproxy-port:\n  nested: 12",
            "routing-mark: |\n  text",
        ] {
            assert!(sync_tproxy("mihomo", bad.into(), &meta()).is_err());
        }
        let huge = format!("mode: rule\n#{}", "x".repeat(MAX_SUB_CONFIG_BYTES - 12));
        assert!(sync_tproxy("mihomo", huge, &meta()).is_err());
    }
}
