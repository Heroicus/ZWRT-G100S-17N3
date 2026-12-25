#!/usr/bin/env ucode
'use strict';
/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Sync /etc/config/zmesh controller wireless settings to local /etc/config/wireless.
 * Idempotent: only commits and reloads Wi-Fi when at least one UCI option changes.
 *
 * M5-T2 / FG-ZRM-19, 32, 35:
 *  - Deterministic Zero-Wire-Key FT-SAE wildcard R0KH/R1KH derivation:
 *      kh_key = LowerHex32(Trunc128(HMAC-SHA256(passphrase, "ZMESH-FT-KH-v1:" + mdid + ":" + vap_ssid)))
 *  - OpenWrt 25.12 ap.uc / hostapd.sh contract:
 *      ft_over_ds = '0'
 *      pure psk2: ft_psk_generate_local = '1', delete r0kh / r1kh
 *      sae / sae-mixed: ft_psk_generate_local = '0', comma-separated list:
 *        r0kh = [ 'ff:ff:ff:ff:ff:ff,*,' + kh_key ]
 *        r1kh = [ '00:00:00:00:00:00,00:00:00:00:00:00,' + kh_key ]
 *      effective_11r == 0: ieee80211r = '0', delete r0kh / r1kh / ft_psk_generate_local
 */
import { cursor } from 'uci';
import {
	basename, dirname, glob, readfile, realpath, writefile,
	open, mkdir, rename, unlink, stat, error as fs_error
} from 'fs';

const SHA256_K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function str_to_bytes(s) {
	const out = [];
	const n = length(s);
	for (let i = 0; i < n; i++)
		push(out, ord(s, i) & 0xff);
	return out;
}

function rotr32(x, n) {
	const u = x & 0xffffffff;
	return ((u >> n) | ((u << (32 - n)) & 0xffffffff)) & 0xffffffff;
}

function sha256_bytes(msg_bytes) {
	const blk = [];
	const mlen = length(msg_bytes);
	for (let i = 0; i < mlen; i++)
		push(blk, msg_bytes[i] & 0xff);
	push(blk, 0x80);
	while ((length(blk) % 64) != 56)
		push(blk, 0x00);
	const bit_hi = int((mlen * 8) / 4294967296) & 0xffffffff;
	const bit_lo = (mlen * 8) & 0xffffffff;
	push(blk, (bit_hi >> 24) & 0xff, (bit_hi >> 16) & 0xff, (bit_hi >> 8) & 0xff, bit_hi & 0xff);
	push(blk, (bit_lo >> 24) & 0xff, (bit_lo >> 16) & 0xff, (bit_lo >> 8) & 0xff, bit_lo & 0xff);

	let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
	let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
	const w = [];
	for (let i = 0; i < 64; i++)
		push(w, 0);

	const total = length(blk);
	for (let off = 0; off < total; off += 64) {
		for (let i = 0; i < 16; i++) {
			const j = off + i * 4;
			w[i] = (((blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3]) & 0xffffffff);
		}
		for (let i = 16; i < 64; i++) {
			const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ ((w[i - 15] & 0xffffffff) >> 3);
			const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ ((w[i - 2] & 0xffffffff) >> 10);
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
		}
		let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
		for (let i = 0; i < 64; i++) {
			const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
			const ch = ((e & f) ^ ((~e & 0xffffffff) & g)) & 0xffffffff;
			const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) & 0xffffffff;
			const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
			const maj = ((a & b) ^ (a & c) ^ (b & c)) & 0xffffffff;
			const t2 = (S0 + maj) & 0xffffffff;
			h = g; g = f; f = e;
			e = (d + t1) & 0xffffffff;
			d = c; c = b; b = a;
			a = (t1 + t2) & 0xffffffff;
		}
		h0 = (h0 + a) & 0xffffffff; h1 = (h1 + b) & 0xffffffff;
		h2 = (h2 + c) & 0xffffffff; h3 = (h3 + d) & 0xffffffff;
		h4 = (h4 + e) & 0xffffffff; h5 = (h5 + f) & 0xffffffff;
		h6 = (h6 + g) & 0xffffffff; h7 = (h7 + h) & 0xffffffff;
	}

	const hs = [ h0, h1, h2, h3, h4, h5, h6, h7 ];
	const out = [];
	for (let i = 0; i < 8; i++) {
		const v = hs[i];
		push(out, (v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
	}
	return out;
}

function hmac_sha256_trunc128_hex(key_str, msg_str) {
	let kb = str_to_bytes(key_str);
	const mb = str_to_bytes(msg_str);
	if (length(kb) > 64)
		kb = sha256_bytes(kb);
	while (length(kb) < 64)
		push(kb, 0x00);

	const inner_in = [];
	const outer_in = [];
	for (let i = 0; i < 64; i++) {
		push(inner_in, (kb[i] ^ 0x36) & 0xff);
		push(outer_in, (kb[i] ^ 0x5c) & 0xff);
	}
	for (let i = 0; i < length(mb); i++)
		push(inner_in, mb[i]);
	const inner_h = sha256_bytes(inner_in);
	for (let i = 0; i < 32; i++)
		push(outer_in, inner_h[i]);
	const tag = sha256_bytes(outer_in);

	let hex = '';
	for (let i = 0; i < 16; i++)
		hex += sprintf('%02x', tag[i]);
	return hex;
}

function normalize_mdid_hex4(raw_mdid) {
	let m = lc(trim('' + (raw_mdid || '5a4d')));
	if (!match(m, /^[0-9a-f]{4}$/) || m == '0000')
		m = '5a4d';
	return m;
}

function derive_ft_kh_key(passphrase, raw_mdid, vap_ssid) {
	if (!passphrase || length(passphrase) == 0 || !vap_ssid || length(vap_ssid) == 0)
		return '';
	const mdom = normalize_mdid_hex4(raw_mdid);
	return hmac_sha256_trunc128_hex(passphrase, `ZMESH-FT-KH-v1:${mdom}:${vap_ssid}`);
}

/* Built-in test-vector mode for M5-R1 C11 <-> ucode exact equivalence audit */
if (length(ARGV) >= 4 && ARGV[0] == '--derive-kh') {
	print(derive_ft_kh_key(ARGV[1], ARGV[2], ARGV[3]) + '\n');
	exit(0);
}

const force = ('--force' in ARGV);
const do_restore = ('--restore' in ARGV);
const no_reload = ('--no-reload' in ARGV);
const confdir = getenv('ZMESH_UCI_CONFDIR');
const dry_run = (getenv('ZMESH_DRY_RUN') == '1');
const uci = confdir ? cursor(confdir) : cursor();
const orig_path = getenv('ZMESH_ORIG_JSON') ||
	(confdir ? `${confdir}/zmesh_local_wifi_orig.json` : '/etc/zmesh/local_wifi_orig.json');
const wifi7_lock_path = getenv('ZMESH_WIFI7_LOCK') ||
	(confdir ? `${confdir}/zte-wifi7.lock` : '/var/run/zte-wifi7/lock');
const wifi7_pending_path = getenv('ZMESH_SYNC_PENDING') ||
	(confdir ? `${confdir}/zmesh-sync.pending` : '/var/run/zte-wifi7/zmesh-sync.pending');
const sync_action = do_restore ? 'restore' : 'sync';
let wifi7_lock_fh = null;

function ensure_wifi7_state_dir(path) {
	if (!confdir && index(path, '/var/run/zte-wifi7/') == 0 && !stat('/var/run/zte-wifi7'))
		mkdir('/var/run/zte-wifi7', 0700);
}

function record_sync_pending(action) {
	ensure_wifi7_state_dir(wifi7_pending_path);
	const fh = open(wifi7_pending_path, 'we', 0600);
	if (!fh)
		return;
	fh.write(`${action}\n`);
	fh.close();
}

function finish_sync(code) {
	if (wifi7_lock_fh) {
		wifi7_lock_fh.close();
		wifi7_lock_fh = null;
	}
	exit(code);
}

function acquire_wifi7_lock() {
	ensure_wifi7_state_dir(wifi7_lock_path);
	const fh = open(wifi7_lock_path, 'ae', 0600);
	if (!fh || (type(fh.lock) == 'function' && fh.lock('xn') !== true)) {
		if (fh)
			fh.close();
		record_sync_pending(sync_action);
		warn(`sync-local-wifi: zte-wifi7 lock busy, deferring ${sync_action}\n`);
		return false;
	}
	wifi7_lock_fh = fh;
	return true;
}

function is_uci_true(v) {
	const t = lc(trim('' + (v ?? '')));
	return t == '1' || t == 'on' || t == 'true' || t == 'yes';
}

function has_multi_device(dev) {
	if (type(dev) == 'array') {
		if (length(dev) > 1)
			return true;
		if (length(dev) == 1) {
			const s = '' + (dev[0] ?? '');
			return index(s, ' ') >= 0 || index(s, ',') >= 0;
		}
		return false;
	}
	const s = '' + (dev ?? '');
	return index(s, ' ') >= 0 || index(s, ',') >= 0;
}

function is_managed_mlo_iface(sec, sec_name) {
	if (!sec || sec['.type'] != 'wifi-iface')
		return false;
	const sn = (sec_name != null) ? sec_name : (sec['.name'] || '');
	return sn == 'zte_wifi7_mlo' &&
	       sec.zte_owner == 'zte-wifi7-v2' &&
	       sec.ifname == 'zte-mld0' &&
	       sec.mode == 'ap' &&
	       is_uci_true(sec.mlo);
}

function is_third_party_mlo_iface(sec, sec_name) {
	if (!sec || sec['.type'] != 'wifi-iface' || is_managed_mlo_iface(sec, sec_name))
		return false;
	return is_uci_true(sec.mlo) ||
	       (sec.mld != null && length(trim('' + sec.mld)) > 0) ||
	       has_multi_device(sec.device) ||
	       sec.ifname == 'zte-mld0';
}

function detect_managed_mlo() {
	const info = { active: false, disabled: false, radios: {} };
	const mlo = uci.get_all('wireless', 'zte_wifi7_mlo');
	if (!is_managed_mlo_iface(mlo, 'zte_wifi7_mlo'))
		return info;
	info.active = true;
	info.disabled = is_uci_true(mlo.disabled);
	const devs = (type(mlo.device) == 'array') ? mlo.device : (mlo.device ? [ mlo.device ] : []);
	for (let d in devs) {
		for (let tok in split(trim('' + d), /[[:space:],]+/)) {
			if (length(tok) > 0)
				info.radios[tok] = true;
		}
	}
	return info;
}

function list_eq(a, b) {
	const aa = (type(a) == 'array') ? a : (a == null ? [] : [ a ]);
	const bb = (type(b) == 'array') ? b : (b == null ? [] : [ b ]);
	if (length(aa) != length(bb))
		return false;
	for (let i = 0; i < length(aa); i++) {
		if ('' + aa[i] !== '' + bb[i])
			return false;
	}
	return true;
}

function val_eq(a, b) {
	if (a === '__unset__' && b == null)
		return true;
	if (b === '__unset__' && a == null)
		return true;
	if (a == null || b == null)
		return a === b;
	if (type(a) == 'array' || type(b) == 'array')
		return list_eq(a, b);
	return ('' + a) === ('' + b);
}

function is_tracked_sec(sec) {
	return !!sec && index(sec, 'zmesh_guest_') != 0 && index(sec, 'zmesh_iot_') != 0;
}

function load_orig_state() {
	const empty = { version: 2, sections: {} };
	fs_error();
	const st = stat(orig_path);
	if (st == null) {
		const err = '' + (fs_error() || '');
		if (err == 'No such file or directory')
			return { ok: true, exists: false, state: empty };
		return { ok: false, exists: false, error: `stat(${orig_path}) failed: ${err}` };
	}
	if (st.type != 'file')
		return { ok: false, exists: true, error: `${orig_path} is not a regular file` };
	fs_error();
	const raw = readfile(orig_path);
	if (raw == null)
		return { ok: false, exists: true, error: `readfile(${orig_path}) failed: ${fs_error() || 'unknown'}` };
	if (length(raw) == 0)
		return { ok: false, exists: true, error: `${orig_path} is empty` };
	let obj;
	try {
		obj = json(raw);
	} catch (e) {
		return { ok: false, exists: true, error: `invalid JSON in ${orig_path}: ${e}` };
	}
	if (type(obj) != 'object')
		return { ok: false, exists: true, error: `unexpected JSON root type in ${orig_path}` };
	const out = { version: 2, sections: {} };
	if (('version' in obj) && type(obj.version) != 'object') {
		if (obj.version !== 2 || type(obj.sections) != 'object')
			return { ok: false, exists: true, error: `unsupported snapshot schema/version in ${orig_path}` };
		for (let sn in keys(obj.sections)) {
			const ent = obj.sections[sn];
			if (type(ent) != 'object')
				return { ok: false, exists: true, error: `invalid section entry '${sn}' in ${orig_path}` };
			if (!exists(ent, 'orig') || type(ent.orig) != 'object')
				return { ok: false, exists: true, error: `missing or invalid orig map for '${sn}' in ${orig_path}` };
			if (!exists(ent, 'applied') || type(ent.applied) != 'object')
				return { ok: false, exists: true, error: `missing or invalid applied map for '${sn}' in ${orig_path}` };
			if (exists(ent, 'pending') && type(ent.pending) != 'object')
				return { ok: false, exists: true, error: `invalid pending map for '${sn}' in ${orig_path}` };
			out.sections[sn] = {
				orig: ent.orig,
				applied: ent.applied,
				pending: exists(ent, 'pending') ? ent.pending : {}
			};
		}
		return { ok: true, exists: true, state: out };
	}
	/* Legacy v1 flat snapshot: { "<sec>": { "<opt>": <val> } } */
	for (let sn in keys(obj)) {
		const ent = obj[sn];
		if (type(ent) != 'object')
			return { ok: false, exists: true, error: `invalid legacy v1 entry '${sn}' in ${orig_path}` };
		out.sections[sn] = {
			orig: ent,
			applied: {},
			pending: {}
		};
	}
	return { ok: true, exists: true, state: out };
}

function build_persisted_state(state) {
	const out = { version: 2, sections: {} };
	for (let sn in keys(state.sections)) {
		const ent = state.sections[sn];
		const rec = {
			orig: (type(ent.orig) == 'object') ? ent.orig : {},
			applied: (type(ent.applied) == 'object') ? ent.applied : {}
		};
		if (type(ent.pending) == 'object' && length(keys(ent.pending)) > 0)
			rec.pending = ent.pending;
		out.sections[sn] = rec;
	}
	return out;
}

function save_orig_map(m) {
	if (!confdir && index(orig_path, '/etc/zmesh/') == 0) {
		const dst = stat('/etc/zmesh');
		if (!dst) {
			fs_error();
			if (mkdir('/etc/zmesh', 0700) !== true) {
				const dst2 = stat('/etc/zmesh');
				if (!dst2 || dst2.type != 'directory')
					return false;
			}
		} else if (dst.type != 'directory') {
			return false;
		}
	}
	const tmp = `${orig_path}.tmp`;
	fs_error();
	const fh = open(tmp, 'w', 0600);
	if (!fh)
		return false;
	/* OpenWrt ucode fh.error() returns VM-global fs.last_error; drain any stale error before write/flush */
	fs_error();
	const payload = sprintf('%J\n', build_persisted_state(m));
	const written = fh.write(payload);
	const flushed = (type(fh.flush) == 'function') ? fh.flush() : false;
	const fh_err = (type(fh.error) == 'function') ? fh.error() : fs_error();
	const closed = fh.close();
	if (written == null || written !== length(payload) || flushed !== true || fh_err || closed !== true) {
		unlink(tmp);
		return false;
	}
	/* OpenWrt ucode fs.close() ignores fclose() return value; verify readback byte-for-byte before rename */
	const readback = readfile(tmp);
	if (readback == null || readback !== payload) {
		unlink(tmp);
		return false;
	}
	if (rename(tmp, orig_path) !== true) {
		unlink(tmp);
		return false;
	}
	return true;
}

function ensure_sec_entry(state, sec) {
	if (!state.sections[sec])
		state.sections[sec] = { orig: {}, applied: {}, pending: {} };
	if (type(state.sections[sec].pending) != 'object')
		state.sections[sec].pending = {};
	return state.sections[sec];
}

function has_cred_pair(m) {
	return type(m) == 'object' && (exists(m, 'encryption') || exists(m, 'key'));
}

function cred_pair_matches(m, cur_enc_raw, cur_key_raw) {
	return type(m) == 'object' &&
	       exists(m, 'encryption') && exists(m, 'key') &&
	       val_eq(cur_enc_raw, m.encryption) &&
	       val_eq(cur_key_raw, m.key);
}

if (!acquire_wifi7_lock())
	exit(0);

if (do_restore) {
	let rchanged = false;
	if (uci.load('wireless') !== true) {
		warn('sync-local-wifi: uci.load(wireless) failed during restore\n');
		exit(1);
	}
	const mlo_info = detect_managed_mlo();
	let skipped_for_mlo = false;
	const orig_res = load_orig_state();
	if (!orig_res.ok) {
		warn(`sync-local-wifi: failed to load snapshot during restore (${orig_res.error}); aborting without deleting snapshot\n`);
		exit(1);
	}
	const orig_state = orig_res.state;
	const del_secs = [];
	const sec_types = {};
	const legacy_keys = [];
	const applied_restores = [];
	const third_party_mlo_secs = {};
	const managed_mlo_secs = {};

	uci.foreach('wireless', 'wifi-iface', (s) => {
		const sn = s['.name'] || '';
		if (!sn)
			return;
		sec_types[sn] = 'wifi-iface';
		if (is_third_party_mlo_iface(s, sn)) {
			third_party_mlo_secs[sn] = true;
			return;
		}
		if (is_managed_mlo_iface(s, sn) && mlo_info.active) {
			managed_mlo_secs[sn] = true;
			skipped_for_mlo = true;
			return;
		}
		if (index(sn, 'zmesh_guest_') == 0 || index(sn, 'zmesh_iot_') == 0) {
			push(del_secs, sn);
			return;
		}
		for (let k in keys(s)) {
			if (index(k, 'zmesh_set_') == 0 && length(k) > 10) {
				push(legacy_keys, { sec: sn, key: k });
				continue;
			}
			if (index(k, 'zmesh_orig_') == 0 && length(k) > 11) {
				const opt = substr(k, 11);
				const ent = ensure_sec_entry(orig_state, sn);
				if (!(opt in ent.orig))
					ent.orig[opt] = s[k];
				push(legacy_keys, { sec: sn, key: k });
			}
		}
	});
	uci.foreach('wireless', 'wifi-device', (s) => {
		const sn = s['.name'] || '';
		if (!sn)
			return;
		sec_types[sn] = 'wifi-device';
		if (mlo_info.radios[sn]) {
			skipped_for_mlo = true;
			return;
		}
		for (let k in keys(s)) {
			if (index(k, 'zmesh_set_') == 0 && length(k) > 10) {
				push(legacy_keys, { sec: sn, key: k });
				continue;
			}
			if (index(k, 'zmesh_orig_') == 0 && length(k) > 11) {
				const opt = substr(k, 11);
				const ent = ensure_sec_entry(orig_state, sn);
				if (!(opt in ent.orig))
					ent.orig[opt] = s[k];
				push(legacy_keys, { sec: sn, key: k });
			}
		}
	});

	if (!orig_res.exists && length(legacy_keys) == 0 && length(del_secs) == 0)
		finish_sync(0);

	for (let sn in del_secs) {
		uci.delete('wireless', sn);
		rchanged = true;
	}

	/* Atomic per-section restore: recognize both committed applied and in-flight pending values as Mesh-owned */
	for (let sn in keys(orig_state.sections)) {
		const ent = orig_state.sections[sn];
		const opts = (type(ent) == 'object' && type(ent.orig) == 'object') ? ent.orig : null;
		const applied = (type(ent) == 'object' && type(ent.applied) == 'object') ? ent.applied : {};
		const pending = (type(ent) == 'object' && type(ent.pending) == 'object') ? ent.pending : {};
		if (!opts || !sec_types[sn]) {
			if (mlo_info.active)
				skipped_for_mlo = true;
			continue;
		}
		if (third_party_mlo_secs[sn]) {
			skipped_for_mlo = true;
			continue;
		}
		if (managed_mlo_secs[sn] && mlo_info.active) {
			skipped_for_mlo = true;
			continue;
		}
		if (mlo_info.radios[sn]) {
			skipped_for_mlo = true;
			continue;
		}
		const is_iface = (sec_types[sn] == 'wifi-iface');
		const cur_key_raw = is_iface ? uci.get('wireless', sn, 'key') : null;
		const cur_enc_raw = is_iface ? uci.get('wireless', sn, 'encryption') : null;
		const cur_key = is_iface ? trim('' + (cur_key_raw || '')) : '';
		const cur_enc = is_iface ? trim('' + (cur_enc_raw || '')) : '';
		const has_app_pair = is_iface && has_cred_pair(applied);
		const has_pnd_pair = is_iface && has_cred_pair(pending);
		const has_tracked_pair = has_app_pair || has_pnd_pair;
		const pair_is_mesh = (has_app_pair && cred_pair_matches(applied, cur_enc_raw, cur_key_raw)) ||
		                     (has_pnd_pair && cred_pair_matches(pending, cur_enc_raw, cur_key_raw));
		const user_edited_pair = has_tracked_pair && !pair_is_mesh;
		const legacy_keep_user_sec = is_iface && !has_tracked_pair &&
			(opts.key == '__unset__') && length(cur_key) >= 8 && cur_enc != '' && cur_enc != 'none';
		const keep_pair = user_edited_pair || legacy_keep_user_sec;

		for (let opt in keys(opts)) {
			const val = opts[opt];
			if (is_iface && (opt == 'key' || opt == 'encryption') && keep_pair)
				continue;
			const cur = uci.get('wireless', sn, opt);
			if (!is_iface || (opt != 'key' && opt != 'encryption')) {
				const in_applied = (opt in applied);
				const in_pending = (opt in pending);
				if ((in_applied || in_pending) &&
				    !(in_applied && val_eq(cur, applied[opt])) &&
				    !(in_pending && val_eq(cur, pending[opt])))
					continue;
			}
			if (val == '__unset__') {
				if (cur != null) {
					uci.delete('wireless', sn, opt);
					push(applied_restores, { sec: sn, opt, val: '__unset__' });
					rchanged = true;
				}
			} else {
				if (!val_eq(cur, val)) {
					uci.set('wireless', sn, opt, val);
					push(applied_restores, { sec: sn, opt, val });
					rchanged = true;
				}
			}
		}
	}

	for (let lk in legacy_keys) {
		uci.delete('wireless', lk.sec, lk.key);
		rchanged = true;
	}

	if (rchanged) {
		if (uci.commit('wireless') !== true) {
			warn('sync-local-wifi: uci.commit(wireless) failed during restore\n');
			exit(1);
		}
		if (uci.load('wireless') !== true) {
			warn('sync-local-wifi: uci.load(wireless) failed during restore readback\n');
			exit(1);
		}
		for (let sn in del_secs) {
			if (uci.get('wireless', sn) != null) {
				warn(`sync-local-wifi: restore verify failed (${sn} still exists)\n`);
				exit(1);
			}
		}
		for (let lk in legacy_keys) {
			if (uci.get('wireless', lk.sec, lk.key) != null) {
				warn(`sync-local-wifi: restore verify failed (${lk.sec}.${lk.key} still exists)\n`);
				exit(1);
			}
		}
		for (let ar in applied_restores) {
			if (!val_eq(uci.get('wireless', ar.sec, ar.opt), ar.val)) {
				warn(`sync-local-wifi: restore verify failed (${ar.sec}.${ar.opt})\n`);
				exit(1);
			}
		}
	}
	if (orig_res.exists && !skipped_for_mlo && unlink(orig_path) !== true) {
		warn(`sync-local-wifi: failed to unlink snapshot ${orig_path} after restore\n`);
		exit(1);
	}
	if (rchanged && !dry_run && !no_reload)
		system('ubus call network reload >/dev/null 2>&1 || (/sbin/wifi reload >/dev/null 2>&1 &)');
	finish_sync(0);
}

if (uci.load('zmesh') !== true) {
	warn('sync-local-wifi: uci.load(zmesh) failed\n');
	exit(1);
}
const g = uci.get_all('zmesh', 'global') || {};

if (g.enabled != '1' || g.role == 'agent' || g.fttr_slave == '1')
	finish_sync(0);

function is_placeholder_ssid(s) {
	const t = lc(trim('' + (s ?? '')));
	return t == '' || t == 'zmesh' || t == 'zwrt';
}

const ssid = trim('' + (g.ssid || ''));
if (length(ssid) == 0)
	finish_sync(0);

const raw_ssid_5g = '' + (g.ssid_5g ?? '');
const ssid_5g_set = (length(raw_ssid_5g) > 0);
const key = trim('' + (g.passphrase || g.key || ''));
const enc_raw = trim('' + (g.encryption || 'sae-mixed'));

/* Protect factory-default / migrated-placeholder Wi-Fi even with --force or non-empty passphrase */
if (is_placeholder_ssid(ssid) || (ssid_5g_set && is_placeholder_ssid(raw_ssid_5g)))
	finish_sync(0);

if (uci.load('wireless') !== true) {
	warn('sync-local-wifi: uci.load(wireless) failed\n');
	exit(1);
}
const mlo_info = detect_managed_mlo();
const radios = [];
let seen_5g = false;
uci.foreach('wireless', 'wifi-device', (s) => {
	const name = s['.name'];
	if (!name)
		return;
	let band = lc('' + (s.band || ''));
	if (band != '2g' && band != '5g' && band != '6g') {
		const hw = lc('' + (s.hwmode || ''));
		const ch = +(s.channel || 0);
		if (hw == '11a' || ch >= 36)
			band = '5g';
		else
			band = '2g';
	}
	if (band == '5g') {
		if (seen_5g)
			band = '5gh';
		else
			seen_5g = true;
	}
	push(radios, { name, band, sec: s });
});

/* Several radios of one phy on one band: the band does not say whose a channel is */
const base_band = (b) => (b == '5gh') ? '5g' : b;
for (let r in radios)
	r.shared = length(filter(radios, (o) => o != r && base_band(o.band) == base_band(r.band) &&
		o.sec.path == r.sec.path && o.sec.phy == r.sec.phy)) > 0;

if (length(radios) == 0)
	finish_sync(0);

/* Locate optional local node override matching bridge MAC */
const bridge = trim('' + (g.bridge || 'br-lan'));
const local_mac = lc(trim('' + (getenv('ZMESH_LOCAL_MAC') || readfile(`/sys/class/net/${bridge}/address`) || '')));
let local_ov = null;
if (length(local_mac) >= 12) {
	uci.foreach('zmesh', 'node', (s) => {
		if (lc(trim('' + (s.node_id || s.al_mac || ''))) == local_mac)
			local_ov = s;
	});
}

/*
 * Node sections written by older versions: a single 5G radio on channel 100
 * or higher was saved as band_5gh_*, which was never applied here, so it is
 * dropped. An unticked "disabled" was saved as '0', which switched on again a
 * radio the user had switched off.
 */
if (local_ov) {
	const sn = local_ov['.name'];
	const one_5g = length(filter(radios, (r) => r.band == '5g')) == 1 &&
		!length(filter(radios, (r) => r.band == '5gh'));
	let migrated = false;
	for (let k, v in { ...local_ov }) {
		if ((one_5g && index(k, 'band_5gh_') == 0) ||
		    (match(k, /^band_.*_disabled$/) && v != '1')) {
			uci.delete('zmesh', sn, k);
			migrated = true;
		}
	}
	if (migrated) {
		uci.commit('zmesh');
		local_ov = uci.get_all('zmesh', sn);
	}
}

let changed = false;
const orig_res = load_orig_state();
if (!orig_res.ok) {
	warn(`sync-local-wifi: failed to load snapshot (${orig_res.error}); aborting to preserve backup\n`);
	exit(1);
}
const orig_state = orig_res.state;
let orig_dirty = false;
const staged_pending = {};
const sec_type_map = {};

/* Reconcile any previously left-over pending values that actually landed on disk before a post-commit save failure */
for (let sn in keys(orig_state.sections)) {
	const ent = orig_state.sections[sn];
	if (type(ent.pending) != 'object' || length(keys(ent.pending)) == 0)
		continue;
	const stype = uci.get('wireless', sn);
	if (!stype)
		continue;
	const is_iface = (stype == 'wifi-iface');
	if (is_iface) {
		const sec_obj = uci.get_all('wireless', sn);
		if (is_third_party_mlo_iface(sec_obj, sn) || (mlo_info.active && is_managed_mlo_iface(sec_obj, sn)))
			continue;
	}
	if (is_iface && has_cred_pair(ent.pending)) {
		const ce = uci.get('wireless', sn, 'encryption');
		const ck = uci.get('wireless', sn, 'key');
		if (cred_pair_matches(ent.pending, ce, ck)) {
			ent.applied.encryption = ent.pending.encryption;
			ent.applied.key = ent.pending.key;
			delete ent.pending.encryption;
			delete ent.pending.key;
			orig_dirty = true;
		}
	}
	for (let opt in keys(ent.pending)) {
		if (is_iface && (opt == 'encryption' || opt == 'key'))
			continue;
		if (val_eq(uci.get('wireless', sn, opt), ent.pending[opt])) {
			ent.applied[opt] = ent.pending[opt];
			delete ent.pending[opt];
			orig_dirty = true;
		}
	}
}

/* Migrate & scrub legacy zmesh_orig_* keys across ALL wifi-device and wifi-iface sections */
for (let stype in [ 'wifi-device', 'wifi-iface' ]) {
	uci.foreach('wireless', stype, (s) => {
		const sn = s['.name'] || '';
		if (!sn)
			return;
		sec_type_map[sn] = stype;
		if (stype == 'wifi-iface' && (is_third_party_mlo_iface(s, sn) || (mlo_info.active && is_managed_mlo_iface(s, sn))))
			return;
		if (stype == 'wifi-device' && mlo_info.radios[sn])
			return;
		for (let lk in keys(s)) {
			if (index(lk, 'zmesh_set_') == 0 && length(lk) > 10) {
				uci.delete('wireless', sn, lk);
				changed = true;
				continue;
			}
			if (index(lk, 'zmesh_orig_') == 0 && length(lk) > 11) {
				const lopt = substr(lk, 11);
				if (is_tracked_sec(sn)) {
					const ent = ensure_sec_entry(orig_state, sn);
					if (!(lopt in ent.orig)) {
						ent.orig[lopt] = s[lk];
						orig_dirty = true;
					}
				}
				uci.delete('wireless', sn, lk);
				changed = true;
			}
		}
	});
}

function save_orig(sec, opt) {
	if (!is_tracked_sec(sec) || index(opt, 'zmesh_orig_') == 0)
		return;
	const ent = ensure_sec_entry(orig_state, sec);
	if (!(opt in ent.orig)) {
		const cur = uci.get('wireless', sec, opt);
		ent.orig[opt] = (cur == null) ? '__unset__' : cur;
		orig_dirty = true;
	}
}

function record_pending(sec, opt, val) {
	if (!is_tracked_sec(sec) || index(opt, 'zmesh_orig_') == 0)
		return;
	const ent = ensure_sec_entry(orig_state, sec);
	const norm = (val == null) ? '__unset__' : val;
	if (!staged_pending[sec])
		staged_pending[sec] = {};
	staged_pending[sec][opt] = norm;
	if (!(opt in ent.pending) || !val_eq(ent.pending[opt], norm)) {
		ent.pending[opt] = norm;
		orig_dirty = true;
	}
}

function snapshot_pair_partner_pending(sec, opt) {
	if (sec_type_map[sec] != 'wifi-iface')
		return;
	const partner = (opt == 'encryption') ? 'key' : ((opt == 'key') ? 'encryption' : null);
	if (!partner)
		return;
	const ent = ensure_sec_entry(orig_state, sec);
	const pcur = uci.get('wireless', sec, partner);
	const norm = (pcur == null) ? '__unset__' : pcur;
	if (!staged_pending[sec])
		staged_pending[sec] = {};
	staged_pending[sec][partner] = norm;
	if (!(partner in ent.pending) || !val_eq(ent.pending[partner], norm)) {
		ent.pending[partner] = norm;
		orig_dirty = true;
	}
}

function set_if_diff(sec, opt, val) {
	const cur = uci.get('wireless', sec, opt);
	const s = '' + val;
	if (('' + (cur ?? '')) !== s) {
		save_orig(sec, opt);
		uci.set('wireless', sec, opt, s);
		record_pending(sec, opt, s);
		snapshot_pair_partner_pending(sec, opt);
		changed = true;
	}
}

function del_if_set(sec, opt) {
	const cur = uci.get('wireless', sec, opt);
	if (cur != null) {
		save_orig(sec, opt);
		uci.delete('wireless', sec, opt);
		record_pending(sec, opt, '__unset__');
		snapshot_pair_partner_pending(sec, opt);
		changed = true;
	}
}

function set_list_if_diff(sec, opt, arr) {
	const cur = uci.get('wireless', sec, opt);
	if (!list_eq(cur, arr)) {
		save_orig(sec, opt);
		uci.set('wireless', sec, opt, arr);
		record_pending(sec, opt, arr);
		changed = true;
	}
}

/*
 * PR #543 wifi-device radio settings tracked via orig_state v2 snapshot:
 * if the user modified a radio option since our last sync, dev_is_ours() is
 * false so we never clobber the user's edit when a mesh override is cleared.
 */
function dev_is_ours(dev, opt) {
	const ent = orig_state.sections[dev];
	if (!ent)
		return false;
	const cur = uci.get('wireless', dev, opt);
	if (exists(ent.applied, opt) && val_eq(cur, ent.applied[opt]))
		return true;
	if (exists(ent.pending, opt) && val_eq(cur, ent.pending[opt]))
		return true;
	return false;
}

function set_dev(dev, opt, val) {
	const cur = uci.get('wireless', dev, opt);
	const want = (val == null) ? '__unset__' : ('' + val);
	if (val_eq(cur, want))
		return;
	const ent = ensure_sec_entry(orig_state, dev);
	if (!(opt in ent.orig) || !dev_is_ours(dev, opt)) {
		ent.orig[opt] = (cur == null) ? '__unset__' : cur;
		orig_dirty = true;
	}
	if (val == null)
		uci.delete('wireless', dev, opt);
	else
		uci.set('wireless', dev, opt, want);
	record_pending(dev, opt, want);
	changed = true;
}

function restore_dev(dev, opt) {
	const ent = orig_state.sections[dev];
	if (!ent || !(opt in ent.orig))
		return;
	if (dev_is_ours(dev, opt)) {
		const orig_v = ent.orig[opt];
		const cur = uci.get('wireless', dev, opt);
		if (orig_v == '__unset__') {
			if (cur != null) {
				uci.delete('wireless', dev, opt);
				changed = true;
			}
		} else if (!val_eq(cur, orig_v)) {
			uci.set('wireless', dev, opt, orig_v);
			changed = true;
		}
	}
	delete ent.orig[opt];
	delete ent.applied[opt];
	delete ent.pending[opt];
	orig_dirty = true;
}

function base_opt(dev, opt) {
	const ent = orig_state.sections[dev];
	if (!ent || !(opt in ent.orig) || !dev_is_ours(dev, opt))
		return '' + (uci.get('wireless', dev, opt) ?? '');
	return (ent.orig[opt] == '__unset__') ? '' : '' + ent.orig[opt];
}

function read_json(path) {
	try { return json(readfile(path) || 'null'); } catch (e) { return null; }
}

const BOARD_KEY = { '2g': '2G', '5g': '5G', '5gh': '5G', '6g': '6G' };
let hw_cache = null;

function phy_path(name) {
	let p = realpath(`/sys/class/ieee80211/${name}/device`) || '';
	p = replace(p, /^\/sys\/devices\//, '');
	if (match(p, /^platform\/.*\/pci/))
		p = replace(p, /^platform\//, '');
	const idx = (n) => +trim(readfile(`/sys/class/ieee80211/${n}/index`) || '0');
	const all = map(glob(`/sys/class/ieee80211/${name}/device/ieee80211/*`) || [], (x) => basename(x));
	sort(all, (a, b) => idx(a) - idx(b));
	const ofs = index(all, name);
	return (ofs > 0) ? `${p}+${ofs}` : p;
}

function hw_info() {
	if (hw_cache)
		return hw_cache;
	const f = getenv('ZMESH_WIPHY_JSON');
	let w = null;
	if (f) {
		w = read_json(f);
	} else {
		try {
			const nl = require('nl80211');
			w = {
				phys: nl.request(nl.const.NL80211_CMD_GET_WIPHY, nl.const.NLM_F_DUMP, { split_wiphy_dump: true })
			};
		} catch (e) {}
	}
	hw_cache = {
		board: read_json(getenv('ZMESH_BOARD_JSON') || '/etc/board.json')?.wlan || {},
		phys: filter(w?.phys || [], (p) => !!p)
	};
	return hw_cache;
}

function freq_band(f) {
	return (f > 5900) ? '6G' : ((f > 4000) ? '5G' : '2G');
}

function freq_chan(f) {
	return (f == 2484) ? 14 : int((f < 2484) ? (f - 2407) / 5 : ((f < 5950) ? (f - 5000) / 5 : (f - 5950) / 5));
}

function radio_hw(r) {
	const hw = hw_info();
	const bk = BOARD_KEY[r.band];
	const cfg = r.sec;
	let phy = null, entry = null;
	const cand = [];
	for (let p in hw.phys) {
		if (!length(filter(p.wiphy_bands || [], (b) => b?.freqs?.[0] && freq_band(b.freqs[0].freq) == bk)))
			continue;
		push(cand, p);
		if ((cfg.phy && cfg.phy == p.wiphy_name) || (cfg.path && cfg.path == (p.path ?? phy_path(p.wiphy_name))))
			phy = p;
	}
	if (!phy && length(cand) == 1)
		phy = cand[0];
	const known = [];
	for (let name, e in hw.board) {
		if (!e?.info?.bands?.[bk])
			continue;
		push(known, e);
		if ((cfg.path && e.path == cfg.path) || (cfg.phy && cfg.phy == name))
			entry = e;
	}
	if (!entry && length(known) == 1)
		entry = known[0];
	const own = (l) => (cfg.radio == null) ? [] :
		(filter(l || [], (x) => x?.index == +cfg.radio)[0]?.freq_ranges || []);
	let ranges = own(phy?.radios);
	if (!length(ranges))
		ranges = map(own(entry?.info?.radios), (x) => ({ start: x[0], end: x[1] }));
	const in_range = (f) => (!length(ranges) && !r.shared) ||
		length(filter(ranges, (x) => f * 1000 >= x.start && f * 1000 <= x.end)) > 0;
	const freqs = [];
	for (let b in (phy?.wiphy_bands || []))
		for (let f in (b?.freqs || []))
			if (f && !f.disabled && freq_band(f.freq) == bk && in_range(f.freq))
				push(freqs, f);
	return {
		modes: filter(entry?.info?.bands?.[bk]?.modes || [], (m) => m != 'NOHT'),
		freqs
	};
}

function chan_width_ok(band, ch, width) {
	if (band == '2g')
		return ch >= 1 && ch <= 14 && width <= ((ch == 14) ? 20 : 40);
	if (band == '6g')
		return ch >= 1 && ch <= 233 && (ch - 1) % 4 == 0 && (width <= 20 ||
			(width == 40 && ch <= 229) || (width > 40 && width <= 320 && ch <= 221));
	if (!((ch >= 36 && ch <= 64 && ch % 4 == 0) || (ch >= 100 && ch <= 144 && ch % 4 == 0) ||
	      (ch >= 149 && ch <= 177 && ch % 4 == 1)))
		return false;
	if (width <= 20)
		return true;
	if (width <= 80)
		return ch < 165;
	return width == 160 && (ch <= 64 || (ch >= 100 && ch <= 128));
}

function mode_width(ht) {
	const m = match('' + (ht ?? ''), /(320|160|80|40|20)$/);
	return m ? +m[1] : 0;
}

const WAIT_FILE = getenv('ZMESH_WIFI_WAIT_FILE') || '/var/run/zmesh/local_wifi_wait';
let waiting = false;

function radio_cfg_waits(r, hw, ch, ht) {
	const n = +(length(ch) ? ch : base_opt(r.name, 'channel')) || 0;
	return (length(ht) && !length(hw.modes)) || (n > 0 && !length(hw.freqs));
}

function radio_cfg_error(r, hw, ch, ht) {
	if (length(ht) && !(ht in hw.modes))
		return `mode ${ht} not supported`;
	const n = +(length(ch) ? ch : base_opt(r.name, 'channel')) || 0;
	const width = mode_width(length(ht) ? ht : base_opt(r.name, 'htmode')) || 20;
	if (length(ch) && n > 0 && !length(filter(hw.freqs, (f) => freq_chan(f.freq) == n)))
		return `channel ${ch} not available`;
	if (n > 0 && !chan_width_ok((r.band == '5gh') ? '5g' : r.band, n, width))
		return `channel ${n} has no ${width} MHz block`;
	return '';
}

function radio_max_power(hw, ch) {
	const n = +ch || 0;
	let max = 0;
	for (let f in hw.freqs) {
		const p = int((f.max_tx_power || 0) / 100);
		if (p > 0 && (n > 0 ? freq_chan(f.freq) == n : (!max || p < max)))
			max = p;
	}
	return max;
}

function apply_radio(r, ov) {
	const dev = r.name;
	const val = (o) => trim('' + (ov?.[`band_${r.band}_${o}`] ?? ''));
	let ch = val('channel'), ht = val('htmode');
	const txp = val('txpower'), lvl = val('power_level');
	const hw = (length(ch) || length(ht) || length(lvl)) ? radio_hw(r) : null;

	if (ht == 'auto')
		ht = '';
	const wait = (length(ch) || length(ht)) && radio_cfg_waits(r, hw, ch, ht);
	if (wait) {
		warn(`sync-local-wifi: ${dev} (${r.band}): channels or modes not known yet; channel and width wait\n`);
		waiting = true;
	} else if (length(ch) || length(ht)) {
		const why = radio_cfg_error(r, hw, ch, ht);
		if (length(why)) {
			warn(`sync-local-wifi: ${dev} (${r.band}): ${why}; channel and width not changed\n`);
			ch = ht = '';
		}
	}
	if (!wait) {
		length(ch) ? set_dev(dev, 'channel', ch) : restore_dev(dev, 'channel');
		length(ht) ? set_dev(dev, 'htmode', ht) : restore_dev(dev, 'htmode');
	}

	if (+txp > 0) {
		set_dev(dev, 'txpower', int(+txp));
	} else if (lvl == 'high') {
		set_dev(dev, 'txpower', null);
	} else if (lvl == 'middle' || lvl == 'low') {
		const max = radio_max_power(hw, uci.get('wireless', dev, 'channel'));
		if (max > 0) {
			const p = max - ((lvl == 'low') ? 12 : 6);
			set_dev(dev, 'txpower', (p > 1) ? p : 1);
		} else {
			warn(`sync-local-wifi: ${dev} (${r.band}): power limit not known, level '${lvl}' not applied\n`);
			waiting = waiting || !length(hw.freqs);
		}
	} else {
		restore_dev(dev, 'txpower');
	}
	/* Off for this unit, or for the whole mesh */
	(val('disabled') == '1' || g[`band_${base_band(r.band)}_disabled`] == '1') ?
		set_dev(dev, 'disabled', '1') : restore_dev(dev, 'disabled');

	const bi = +val('beacon_int') || +(g.beacon_interval || 0);
	(bi >= 40 && bi <= 1000 && (bi != 100 || +val('beacon_int') > 0)) ?
		set_dev(dev, 'beacon_int', int(bi)) : restore_dev(dev, 'beacon_int');
}

function normalize_sec(req_enc, req_key, band) {
	let e = trim('' + (req_enc || 'sae-mixed'));
	let k = trim('' + (req_key || ''));
	if (e == 'none' || length(k) < 8)
		return { enc: 'none', key: '' };
	if (!(e in [ 'sae-mixed', 'sae-compat', 'sae', 'psk2', 'psk-mixed', 'psk2+ccmp' ]))
		e = 'sae-mixed';
	if (band == '6g' && e != 'sae')
		e = 'sae';
	return { enc: e, key: k };
}

/*
 * M5-T1: Resolve tri-state roam_11r ('auto' | '0' | '1') via live zmeshd
 * ft_runtime.json, falling back to persisted roam_cluster_state.json at boot.
 */
function resolve_effective_11r(raw_mode) {
	const m = lc(trim('' + (raw_mode ?? 'auto')));
	if (m == '0' || m == 'false' || m == 'off')
		return false;
	if (m == '1' || m == 'true' || m == 'on')
		return true;

	const rt_path = getenv('ZMESH_FT_RUNTIME_JSON') || '/var/run/zmesh/ft_runtime.json';
	const rt_txt = readfile(rt_path);
	if (rt_txt) {
		try {
			const rt = json(rt_txt);
			if (type(rt) == 'object' && ('effective_11r' in rt))
				return !!rt.effective_11r;
		} catch (e) {}
	}

	const st_path = getenv('ZMESH_CLUSTER_STATE_JSON') || '/etc/zmesh/roam_cluster_state.json';
	const st_txt = readfile(st_path);
	if (st_txt) {
		try {
			const st = json(st_txt);
			if (type(st) == 'object') {
				if (st.had_hetero_nodes === true || st.last_effective_11r === false)
					return false;
			}
		} catch (e) {}
	}
	return true;
}

const smart_connect = (g.smart_connect != '0');
const sfx = g.essid_suffix || '-5G';
const hidden = (g.hidden == '1') ? '1' : '0';
const r11k = (g.roam_11k != '0') ? '1' : '0';
const r11v = (g.roam_11v != '0') ? '1' : '0';
const r11r = resolve_effective_11r(g.roam_11r);
const mdom = normalize_mdid_hex4(g.mobility_domain);
const acl_mode = trim('' + (g.acl_mode || 'disabled'));
const raw_acl = g.acl_mac;
const acl_list = (type(raw_acl) == 'array') ? raw_acl : (raw_acl ? [ raw_acl ] : []);

const guest_en = (g.guest_enabled == '1' && length(trim('' + (g.guest_ssid || ''))) > 0);
const guest_ssid = trim('' + (g.guest_ssid || 'ZMesh-Guest'));
const guest_key = trim('' + (g.guest_key || g.guest_passphrase || ''));
const iot_en = (g.iot_enabled == '1' && length(trim('' + (g.iot_ssid || ''))) > 0);
const iot_ssid = trim('' + (g.iot_ssid || 'ZMesh-IoT'));
const iot_key = trim('' + (g.iot_key || g.iot_passphrase || ''));

const all_ifaces = [];
uci.foreach('wireless', 'wifi-iface', (s) => {
	push(all_ifaces, s);
});

function is_excluded_primary_name(name) {
	const lower = lc(trim('' + (name ?? '')));
	if (index(lower, 'zmesh_ext') == 0)
		return true;
	const parts = split(lower, /[_-]/);
	for (let p in parts) {
		if (p == 'guest' || p == 'iot' || p == 'extra' || p == 'ext' || p == 'backhaul' || p == 'bh')
			return true;
	}
	return false;
}

const keep_guest = {};
const keep_iot = {};

for (let r in radios) {
	const dev = r.name;
	const band = r.band;

	/* Optional local radio overrides + mesh-wide band switch (never override MLO-owned radios) */
	if (length(local_mac) >= 12 && !mlo_info.radios[dev])
		apply_radio(r, local_ov);

	/* Find active primary LAN AP wifi-iface for this radio (never mutate disabled/suspended or MLO/ext APs) */
	let primary = null;
	let primary_prio = -1;
	let primary_tied = false;
	if (!mlo_info.radios[dev] && !(mlo_info.disabled && length(keys(mlo_info.radios)) == 0)) {
		for (let s in all_ifaces) {
			const sn = s['.name'] || '';
			if (is_managed_mlo_iface(s, sn) || is_third_party_mlo_iface(s, sn) || sn == 'zte_wifi7_mlo')
				continue;
			if (type(s.device) == 'array' || s.device != dev || s.mode != 'ap')
				continue;
			if (is_uci_true(s.disabled) || is_uci_true(s.zmesh_suspended) ||
			    is_uci_true(s.isolate) || is_uci_true(s.guest) ||
			    is_uci_true(s.backhaul) || trim('' + (s.multi_ap ?? '')) == '1')
				continue;
			if (is_excluded_primary_name(sn))
				continue;
			if (s.network != 'lan')
				continue;
			const role = lc(trim('' + (s.zte_role ?? s.zmesh_role ?? '')));
			if (role == 'guest' || role == 'iot' || role == 'extra' || role == 'backhaul')
				continue;
			let prio = 1;
			if (is_uci_true(s.zte_primary) || is_uci_true(s.zmesh_primary) || role == 'primary')
				prio = 4;
			else if (sn == `zmesh_ap_${dev}` || index(sn, 'zmesh_ap_') == 0)
				prio = 3;
			else if (sn == `default_${dev}`)
				prio = 2;
			if (prio > primary_prio) {
				primary = s;
				primary_prio = prio;
				primary_tied = false;
			} else if (prio == primary_prio) {
				primary_tied = true;
			}
		}
		if (primary_tied) {
			warn(`sync-local-wifi: ambiguous primary AP candidates on ${dev}, refusing to overwrite\n`);
			primary = null;
		}
	}

	if (primary) {
		const psec = primary['.name'];
		let t_ssid = ssid;
		let t_enc = enc_raw;
		let t_key = key;
		if (!smart_connect && band == '5g') {
			const psk_5g = trim('' + (g.passphrase_5g || g.key_5g || ''));
			t_ssid = length(trim('' + (g.ssid_5g || ''))) > 0 ? trim('' + g.ssid_5g) : (ssid + sfx);
			t_enc = length(trim('' + (g.encryption_5g || ''))) > 0 ? trim('' + g.encryption_5g) : enc_raw;
			t_key = length(psk_5g) > 0 ? psk_5g : key;
		} else if (!smart_connect && (band == '5gh' || band == '6g')) {
			const psk_5g = trim('' + (g.passphrase_5g || g.key_5g || ''));
			const psk_5gh = trim('' + (g.passphrase_5gh || g.key_5gh || ''));
			const fb5 = length(trim('' + (g.ssid_5g || ''))) > 0 ? trim('' + g.ssid_5g) : (ssid + (band == '6g' ? '-6G' : '-5G2'));
			t_ssid = length(trim('' + (g.ssid_5gh || ''))) > 0 ? trim('' + g.ssid_5gh) : fb5;
			t_enc = length(trim('' + (g.encryption_5gh || ''))) > 0 ? trim('' + g.encryption_5gh) : (g.encryption_5g || enc_raw);
			t_key = length(psk_5gh) > 0 ? psk_5gh : (length(psk_5g) > 0 ? psk_5g : key);
		}
		const ov_ssid = local_ov ? trim('' + (local_ov.ssid_override || '')) : '';
		if (length(ov_ssid) > 0)
			t_ssid = ov_ssid;

		/* Legacy zmesh_orig_* keys were already migrated and scrubbed across all sections above */

		/* Never overwrite working encrypted AP credentials (ssid/encryption/key) when zmesh passphrase is blank */
		const cur_ssid = trim('' + (primary.ssid || ''));
		const cur_enc = trim('' + (primary.encryption || ''));
		const cur_key = trim('' + (primary.key || ''));
		const incomplete_creds = (!force && t_enc != 'none' && length(t_key) < 8 && length(cur_key) >= 8);
		if (incomplete_creds) {
			if (length(cur_ssid) > 0)
				t_ssid = cur_ssid;
			if (cur_enc != '' && cur_enc != 'none')
				t_enc = cur_enc;
			t_key = cur_key;
		}
		const sec_cfg = normalize_sec(t_enc, t_key, band);

		if (!incomplete_creds) {
			set_if_diff(psec, 'ssid', t_ssid);
			set_if_diff(psec, 'encryption', sec_cfg.enc);
			if (sec_cfg.enc == 'none') {
				if (t_enc == 'none' || length(cur_key) < 8)
					del_if_set(psec, 'key');
			} else {
				set_if_diff(psec, 'key', sec_cfg.key);
			}
			set_if_diff(psec, 'hidden', hidden);
			if (sec_cfg.enc == 'sae-compat') {
				set_if_diff(psec, 'ieee80211w', '0');
				set_if_diff(psec, 'gcmp256', '1');
				set_if_diff(psec, 'sae_ext_key', '1');
			} else if (sec_cfg.enc == 'sae') {
				set_if_diff(psec, 'ieee80211w', '2');
				del_if_set(psec, 'gcmp256');
				del_if_set(psec, 'sae_ext_key');
			} else {
				del_if_set(psec, 'ieee80211w');
				del_if_set(psec, 'gcmp256');
				del_if_set(psec, 'sae_ext_key');
			}
		}
		set_if_diff(psec, 'ieee80211k', r11k);
		set_if_diff(psec, 'bss_transition', r11v);
		set_if_diff(psec, 'wnm_sleep_mode', r11v);

		if (r11r && sec_cfg.enc != 'none' && length(sec_cfg.key) >= 8) {
			const is_sae = (sec_cfg.enc == 'sae' || sec_cfg.enc == 'sae-mixed' || sec_cfg.enc == 'sae-compat');
			set_if_diff(psec, 'ieee80211r', '1');
			set_if_diff(psec, 'mobility_domain', mdom);
			set_if_diff(psec, 'ft_over_ds', '0');
			if (is_sae) {
				const kh_key = derive_ft_kh_key(sec_cfg.key, mdom, t_ssid);
				set_if_diff(psec, 'ft_psk_generate_local', '0');
				set_list_if_diff(psec, 'r0kh', [ `ff:ff:ff:ff:ff:ff,*,${kh_key}` ]);
				set_list_if_diff(psec, 'r1kh', [ `00:00:00:00:00:00,00:00:00:00:00:00,${kh_key}` ]);
			} else {
				set_if_diff(psec, 'ft_psk_generate_local', '1');
				del_if_set(psec, 'r0kh');
				del_if_set(psec, 'r1kh');
			}
		} else {
			set_if_diff(psec, 'ieee80211r', '0');
			del_if_set(psec, 'mobility_domain');
			del_if_set(psec, 'ft_over_ds');
			del_if_set(psec, 'ft_psk_generate_local');
			del_if_set(psec, 'r0kh');
			del_if_set(psec, 'r1kh');
			del_if_set(psec, 'pmk_r1_push');
			del_if_set(psec, 'nasid');
			del_if_set(psec, 'r1_key_holder');
			del_if_set(psec, 'r0_key_lifetime');
			del_if_set(psec, 'reassociation_deadline');
			del_if_set(psec, 'ft_iface');
		}

		if ((acl_mode == 'allow' || acl_mode == 'deny') && length(acl_list) > 0) {
			set_if_diff(psec, 'macfilter', acl_mode);
			set_list_if_diff(psec, 'maclist', acl_list);
		} else {
			del_if_set(psec, 'macfilter');
			del_if_set(psec, 'maclist');
		}
	}

	if (guest_en && (band == '2g' || band == '5g')) {
		const gsec = `zmesh_guest_${dev}`;
		keep_guest[gsec] = true;
		if (!uci.get('wireless', gsec)) {
			uci.set('wireless', gsec, 'wifi-iface');
			changed = true;
		}
		const gcfg = normalize_sec(length(guest_key) >= 8 ? 'psk2' : 'none', guest_key, band);
		set_if_diff(gsec, 'device', dev);
		set_if_diff(gsec, 'network', 'lan');
		set_if_diff(gsec, 'mode', 'ap');
		set_if_diff(gsec, 'ssid', guest_ssid);
		set_if_diff(gsec, 'encryption', gcfg.enc);
		if (gcfg.enc == 'none')
			del_if_set(gsec, 'key');
		else
			set_if_diff(gsec, 'key', gcfg.key);
		set_if_diff(gsec, 'isolate', '1');
		set_if_diff(gsec, 'disabled', '0');
	}

	if (iot_en && band == '2g') {
		const isec = `zmesh_iot_${dev}`;
		keep_iot[isec] = true;
		if (!uci.get('wireless', isec)) {
			uci.set('wireless', isec, 'wifi-iface');
			changed = true;
		}
		const icfg = normalize_sec(length(iot_key) >= 8 ? 'psk2' : 'none', iot_key, band);
		set_if_diff(isec, 'device', dev);
		set_if_diff(isec, 'network', 'lan');
		set_if_diff(isec, 'mode', 'ap');
		set_if_diff(isec, 'ssid', iot_ssid);
		set_if_diff(isec, 'encryption', icfg.enc);
		if (icfg.enc == 'none')
			del_if_set(isec, 'key');
		else
			set_if_diff(isec, 'key', icfg.key);
		set_if_diff(isec, 'disabled', '0');
	}
}

for (let s in all_ifaces) {
	const sn = s['.name'] || '';
	if (is_managed_mlo_iface(s, sn) || is_third_party_mlo_iface(s, sn))
		continue;
	if (index(sn, 'zmesh_guest_') == 0 && !keep_guest[sn]) {
		uci.delete('wireless', sn);
		changed = true;
	}
	if (index(sn, 'zmesh_iot_') == 0 && !keep_iot[sn]) {
		uci.delete('wireless', sn);
		changed = true;
	}
}

if (orig_dirty && !save_orig_map(orig_state)) {
	warn('sync-local-wifi: failed to save original Wi-Fi snapshot, aborting wireless commit\n');
	exit(1);
}

if (changed) {
	if (uci.commit('wireless') !== true) {
		warn('sync-local-wifi: uci.commit(wireless) failed\n');
		exit(1);
	}
	if (length(keys(staged_pending)) > 0) {
		for (let sn in keys(staged_pending)) {
			const ent = ensure_sec_entry(orig_state, sn);
			const stg = staged_pending[sn];
			const is_iface = (sec_type_map[sn] == 'wifi-iface');
			for (let opt in keys(stg))
				ent.applied[opt] = stg[opt];
			if (is_iface && (exists(stg, 'encryption') || exists(stg, 'key'))) {
				if (!exists(stg, 'encryption')) {
					const ce = uci.get('wireless', sn, 'encryption');
					ent.applied.encryption = (ce == null) ? '__unset__' : ce;
				}
				if (!exists(stg, 'key')) {
					const ck = uci.get('wireless', sn, 'key');
					ent.applied.key = (ck == null) ? '__unset__' : ck;
				}
			}
			for (let opt in keys(ent.pending)) {
				if (!exists(stg, opt) && !(is_iface && (opt == 'encryption' || opt == 'key'))) {
					if (val_eq(uci.get('wireless', sn, opt), ent.pending[opt]))
						ent.applied[opt] = ent.pending[opt];
				}
				delete ent.pending[opt];
			}
			ent.pending = {};
		}
		if (!save_orig_map(orig_state)) {
			warn('sync-local-wifi: failed to promote pending snapshot after commit\n');
			exit(1);
		}
	}
}
if (waiting) {
	mkdir(dirname(WAIT_FILE), 0700);
	writefile(WAIT_FILE, '');
} else {
	unlink(WAIT_FILE);
}
if (changed && !dry_run && !no_reload)
	system('ubus call network reload >/dev/null 2>&1 || (/sbin/wifi reload >/dev/null 2>&1 &)');
finish_sync(0);
