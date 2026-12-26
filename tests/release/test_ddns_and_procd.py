# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic host tests for FerroOS DDNS providers, ddns-scripts fixes, and procd patch."""
import base64
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
ALIDNS_PKG = ROOT / 'package/zte/ddns-scripts-alidns'
ALIDNS_SCRIPT = ALIDNS_PKG / 'files/usr/lib/ddns/update_alidns_com.sh'
ALIDNS_JSON = ALIDNS_PKG / 'files/usr/share/ddns/default/alidns.com.json'
ALIYUN_JSON = ALIDNS_PKG / 'files/usr/share/ddns/default/aliyun.com.json'
PREPARE_DDNS = ROOT / 'tools/g100s-17n3/prepare-ddns.sh'
PROCD_PATCH = ROOT / 'package/system/procd/patches/901-service-fix-crash-loop-log-typo.patch'

# Minimal POSIX jshn.sh shim powered by Python for offline host testing on macOS/Linux.
JSHN_SHIM = r'''
JSHN_FILE=""
JSHN_STACK=""
json_init() { JSHN_FILE=""; JSHN_STACK=""; }
json_cleanup() { JSHN_FILE=""; JSHN_STACK=""; }
json_load_file() {
	[ -s "$1" ] || return 1
	python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$1" 2>/dev/null || return 1
	JSHN_FILE="$1"
	JSHN_STACK=""
	return 0
}
json_select() {
	local key="$1"
	if [ "$key" = ".." ]; then
		case "$JSHN_STACK" in
			*/*) JSHN_STACK="${JSHN_STACK%/*}" ;;
			*)   JSHN_STACK="" ;;
		esac
		return 0
	fi
	local next="${JSHN_STACK:+${JSHN_STACK}/}${key}"
	python3 - "$JSHN_FILE" "$next" <<'PY' || return 1
import json, sys
cur = json.load(open(sys.argv[1]))
for part in sys.argv[2].split('/'):
    if isinstance(cur, list):
        idx = int(part) - 1
        if idx < 0 or idx >= len(cur): sys.exit(1)
        cur = cur[idx]
    elif isinstance(cur, dict):
        if part not in cur: sys.exit(1)
        cur = cur[part]
    else:
        sys.exit(1)
PY
	JSHN_STACK="$next"
	return 0
}
json_is_a() {
	local key="$1" want="$2"
	local next="${JSHN_STACK:+${JSHN_STACK}/}${key}"
	python3 - "$JSHN_FILE" "$next" "$want" <<'PY'
import json, sys
cur = json.load(open(sys.argv[1]))
for part in sys.argv[2].split('/'):
    if isinstance(cur, list):
        idx = int(part) - 1
        if idx < 0 or idx >= len(cur): sys.exit(1)
        cur = cur[idx]
    elif isinstance(cur, dict):
        if part not in cur: sys.exit(1)
        cur = cur[part]
    else:
        sys.exit(1)
want = sys.argv[3]
ok = (want == 'object' and isinstance(cur, dict)) or (want == 'array' and isinstance(cur, list))
sys.exit(0 if ok else 1)
PY
}
json_get_var() {
	local var="$1" key="$2"
	local val
	val=$(python3 - "$JSHN_FILE" "$JSHN_STACK" "$key" <<'PY'
import json, sys
cur = json.load(open(sys.argv[1]))
if sys.argv[2]:
    for part in sys.argv[2].split('/'):
        cur = cur[int(part) - 1] if isinstance(cur, list) else cur[part]
if isinstance(cur, dict) and sys.argv[3] in cur and cur[sys.argv[3]] is not None:
    print(cur[sys.argv[3]], end='')
PY
)
	eval "$var=\"\$val\""
}
'''

# Faithful excerpt of stock OpenWrt ddns-scripts 2.8.4/2.8.7 dynamic_dns_functions.sh
# containing the exact buggy get_service_data() and missing stop_section_processes().
STOCK_DDNS_FUNCTIONS = r'''#!/bin/sh
ddns_rundir="/tmp"
use_ipv6=0
write_log() {
	local lvl="$1"; shift
	printf '%s: %s\n' "$lvl" "$*" >&2
	[ "$lvl" -ge 10 ] && exit 1
}

# extract url or script for given DDNS Provider from
get_service_data() {
	local provider="$1"
	shift
	local dir="$1"
	shift

	. "${JSHN_SH:-/usr/share/libubox/jshn.sh}"
	local name data url answer script

	[ $# -ne 3 ] && write_log 12 "Error calling 'get_service_data()' - wrong number of parameters"

	[ -f "${dir}/${provider}.json" ] || {
		eval "$1=\"\""
		eval "$2=\"\""
		eval "$3=\"\""
		return 1
	}

	json_load_file "${dir}/${provider}.json"
	json_get_var name "name"
	if [ "$use_ipv6" -eq "1" ]; then
		json_select "ipv6"
	else
		json_select "ipv4"
	fi
	json_get_var data "url"
	json_get_var answer "answer"
	json_select ".."
	json_cleanup

	# check if URL or SCRIPT is given
	url=$(echo "$data" | grep "^http")
	[ -z "$url" ] && script="/usr/lib/ddns/${data}"

	eval "$1=\"$url\""
	eval "$2=\"$script\""
	eval "$3=\"$answer\""
	return 0
}
'''


def rfc3986_encode(s: str) -> str:
    return urllib.parse.quote(s, safe='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~')


def expected_aliyun_signature(secret: str, params: dict) -> tuple[str, str]:
    encoded = sorted((rfc3986_encode(k), rfc3986_encode(v)) for k, v in params.items())
    canon = '&'.join(f'{k}={v}' for k, v in encoded)
    sts = f'GET&%2F&{rfc3986_encode(canon)}'
    digest = hmac.new((secret + '&').encode('utf-8'), sts.encode('utf-8'), hashlib.sha1).digest()
    sig = base64.b64encode(digest).decode('ascii')
    return canon, sig


def extract_make_postinst(makefile_path: Path, pkg: str) -> str:
    text = makefile_path.read_text(encoding='utf-8')
    m = re.search(rf'define Package/{re.escape(pkg)}/postinst\n(.*?)\nendef', text, re.S)
    if not m:
        raise AssertionError(f'postinst block not found for {pkg}')
    raw = m.group(1)
    # Emulate GNU Make variable unescaping inside define block ($$ -> $, fail on stray single $)
    out = []
    i = 0
    while i < len(raw):
        if raw[i] == '$':
            if i + 1 < len(raw) and raw[i + 1] == '$':
                out.append('$')
                i += 2
                continue
            raise AssertionError(f'Unescaped single $ in Make postinst near: {raw[max(0, i-20):i+20]!r}')
        out.append(raw[i])
        i += 1
    return ''.join(out) + '\n'


class MockAliDnsServer:
    """In-process mock Aliyun DNS RPC v1.0 server that validates HMAC-SHA1 on every call."""

    def __init__(self, access_key_id: str, access_key_secret: str):
        self.ak = access_key_id
        self.sk = access_key_secret
        self.records: list[dict] = []
        self.next_id = 1000
        self.calls: list[dict] = []
        self.empty_update_body = False
        self.drop_update_mutation = False
        self.duplicate_add_once = False
        self.duplicate_hidden_record: dict | None = None
        self._server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), self._make_handler())
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f'http://127.0.0.1:{self.port}/'

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def _make_handler(self):
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                raw_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
                params = dict(raw_pairs)
                got_sig = params.pop('Signature', '')
                _, want_sig = expected_aliyun_signature(mock.sk, params)
                if params.get('AccessKeyId') != mock.ak or got_sig != want_sig:
                    self._send_json(400, {'Code': 'SignatureDoesNotMatch', 'Message': 'Bad signature'})
                    return

                action = params.get('Action', '')
                mock.calls.append({'action': action, 'params': dict(params)})

                if action == 'DescribeDomainRecords':
                    dom = params.get('DomainName', '')
                    rr_kw = params.get('RRKeyWord', '').lower()
                    type_kw = params.get('TypeKeyWord', '').lower()
                    matched = [
                        r for r in mock.records
                        if r['DomainName'] == dom
                        and (not rr_kw or rr_kw in r['RR'].lower())
                        and (not type_kw or r['Type'].lower() == type_kw)
                    ]
                    self._send_json(200, {
                        'RequestId': 'req-desc',
                        'TotalCount': len(matched),
                        'DomainRecords': {'Record': matched},
                    })
                elif action == 'UpdateDomainRecord':
                    rid = params.get('RecordId', '')
                    if not mock.drop_update_mutation:
                        for r in mock.records:
                            if r['RecordId'] == rid:
                                r['RR'] = params['RR']
                                r['Type'] = params['Type']
                                r['Value'] = params['Value']
                                if 'TTL' in params:
                                    r['TTL'] = int(params['TTL'])
                                if 'Line' in params:
                                    r['Line'] = params['Line']
                                break
                        else:
                            self._send_json(400, {'Code': 'DomainRecordNotBelongToUser', 'Message': 'Not found'})
                            return
                    if mock.empty_update_body:
                        self.send_response(200)
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                    else:
                        self._send_json(200, {'RequestId': 'req-upd', 'RecordId': rid})
                elif action == 'AddDomainRecord':
                    if mock.duplicate_add_once:
                        mock.duplicate_add_once = False
                        if mock.duplicate_hidden_record is not None:
                            mock.records.append(mock.duplicate_hidden_record)
                            mock.duplicate_hidden_record = None
                        self._send_json(400, {
                            'RequestId': 'req-dup',
                            'Code': 'DomainRecordDuplicate',
                            'Message': 'The DNS record already exists.',
                        })
                        return
                    mock.next_id += 1
                    rec = {
                        'RecordId': str(mock.next_id),
                        'DomainName': params['DomainName'],
                        'RR': params['RR'],
                        'Type': params['Type'],
                        'Value': params['Value'],
                        'TTL': int(params.get('TTL', '600')),
                        'Line': params.get('Line', 'default'),
                    }
                    mock.records.append(rec)
                    self._send_json(200, {'RequestId': 'req-add', 'RecordId': rec['RecordId']})
                else:
                    self._send_json(400, {'Code': 'UnsupportedOperation', 'Message': action})

            def _send_json(self, status: int, payload: dict):
                body = json.dumps(payload).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


class DdnsAndProcdTests(unittest.TestCase):
    def test_provider_json_descriptors_and_script_syntax(self):
        for path, expected_name in ((ALIDNS_JSON, 'alidns.com'), (ALIYUN_JSON, 'aliyun.com')):
            data = json.loads(path.read_text(encoding='utf-8'))
            self.assertEqual(data['name'], expected_name)
            self.assertEqual(data['ipv4']['url'], 'update_alidns_com.sh')
            self.assertEqual(data['ipv6']['url'], 'update_alidns_com.sh')
        for script in (ALIDNS_SCRIPT, PREPARE_DDNS):
            self.assertTrue(os.access(script, os.X_OK), f'{script} must be executable')
            subprocess.run(['sh', '-n', str(script)], check=True)

    def test_alidns_rfc3986_percent_encode(self):
        raw = "aZ09-_.~ !*'();:@&=+$,/?#[]%\\\"中国"
        expected = rfc3986_encode(raw)
        cmd = f'ALIDNS_LIB_ONLY=1 . "{ALIDNS_SCRIPT}" && alidns_percent_encode "$TEST_IN"'
        out = subprocess.check_output(
            ['sh', '-c', cmd],
            env={**os.environ, 'TEST_IN': raw},
            text=True,
        )
        self.assertEqual(out, expected)

    def test_alidns_hmac_sha1_canonical_signing_vector(self):
        ak = 'testid'
        sk = 'testsecret+special/key='
        ts = '2016-03-24T16:41:54Z'
        nonce = 'f59ed6a9-83fc-473b-9cc6-99c95df3856e'
        action_params = {
            'Action': 'DescribeDomainRecords',
            'DomainName': 'example.com',
            'RRKeyWord': '@',
            'TypeKeyWord': 'AAAA',
            'Value': '2001:db8::1',
        }
        all_params = {
            'AccessKeyId': ak,
            'Format': 'JSON',
            'SignatureMethod': 'HMAC-SHA1',
            'SignatureNonce': nonce,
            'SignatureVersion': '1.0',
            'Timestamp': ts,
            'Version': '2015-01-09',
            **action_params,
        }
        want_canon, want_sig = expected_aliyun_signature(sk, all_params)
        want_query = f'{want_canon}&Signature={rfc3986_encode(want_sig)}'

        cmd = (
            f'ALIDNS_LIB_ONLY=1 . "{ALIDNS_SCRIPT}" && '
            'alidns_build_signed_query "$AK" "$SK" "$TS" "$NONCE" '
            '"Action=DescribeDomainRecords" "DomainName=example.com" '
            '"RRKeyWord=@" "TypeKeyWord=AAAA" "Value=2001:db8::1"'
        )
        got = subprocess.check_output(
            ['sh', '-c', cmd],
            env={**os.environ, 'AK': ak, 'SK': sk, 'TS': ts, 'NONCE': nonce},
            text=True,
        )
        self.assertEqual(got, want_query)

    def test_alidns_parse_domain_variants(self):
        cases = [
            ('heroicus.cn', '', '@', 'heroicus.cn'),
            ('home.example.com', '', 'home', 'example.com'),
            ('a.b.example.com', '', 'a.b', 'example.com'),
            ('home.example.com.', '', 'home', 'example.com'),
            ('example.com.cn', '', '@', 'example.com.cn'),
            ('nas.example.com.cn', '', 'nas', 'example.com.cn'),
            ('@example.com', '', '@', 'example.com'),
            ('@.example.com', '', '@', 'example.com'),
            ('home@example.com', '', 'home', 'example.com'),
            ('a.b@example.com', '', 'a.b', 'example.com'),
            ('home.sub.example.org', 'example.org', 'home.sub', 'example.org'),
            ('Home.EXAMPLE.ORG', 'example.org', 'Home', 'example.org'),
            ('example.org', 'example.org', '@', 'example.org'),
            ('@', 'example.org', '@', 'example.org'),
        ]
        for dom, zone, want_rr, want_dom in cases:
            with self.subTest(domain=dom, zone=zone):
                cmd = (
                    f'ALIDNS_LIB_ONLY=1 . "{ALIDNS_SCRIPT}" && '
                    'alidns_parse_domain "$DOM" "$ZONE" && '
                    'printf "%s|%s" "$__ALIDNS_RR" "$__ALIDNS_DOMAIN"'
                )
                got = subprocess.check_output(
                    ['sh', '-c', cmd],
                    env={**os.environ, 'DOM': dom, 'ZONE': zone},
                    text=True,
                )
                self.assertEqual(got, f'{want_rr}|{want_dom}')

    def _run_alidns_script(self, tmp: Path, server: MockAliDnsServer, env_vars: dict) -> subprocess.CompletedProcess:
        jshn_path = tmp / 'jshn.sh'
        jshn_path.write_text(JSHN_SHIM, encoding='utf-8')
        datfile = tmp / 'ddns.dat'
        errfile = tmp / 'ddns.err'
        logfile = tmp / 'ddns.log'
        logfile.write_text('', encoding='utf-8')

        harness = f'''
set -u
DATFILE="{datfile}"
ERRFILE="{errfile}"
LOGFILE="{logfile}"
JSHN_SH="{jshn_path}"
ALIDNS_API_ENDPOINT="{server.url}"
CURL="$(command -v curl)"
CURL_SSL="https"
cacert="${{cacert:-}}"
bind_network="${{bind_network:-}}"
force_ipversion="${{force_ipversion:-0}}"
proxy="${{proxy:-}}"
param_opt="${{param_opt:-}}"
param_enc="${{param_enc:-}}"
zone="${{zone:-}}"
line="${{line:-}}"
ttl="${{ttl:-}}"
record_id="${{record_id:-}}"
lookup_host="${{lookup_host:-}}"
write_log() {{
	local lvl="$1"; shift
	printf '%s: %s\\n' "$lvl" "$*" >> "$LOGFILE"
	[ "$lvl" -ge 10 ] && exit 1
}}
expand_ipv6() {{
	local out
	out=$(python3 -c 'import ipaddress,sys; print(ipaddress.IPv6Address(sys.argv[1]).exploded)' "$1") || return 1
	eval "$2=\\"\\$out\\""
}}
run_update() {{
	. "{ALIDNS_SCRIPT}"
}}
run_update
rc=$?
if [ -n "${{GET_REGISTERED_IP:-}}" ]; then
	printf 'REGISTERED_IP=%s\\n' "${{REGISTERED_IP:-}}"
fi
exit $rc
'''
        full_env = {**os.environ, **{k: str(v) for k, v in env_vars.items()}}
        return subprocess.run(['sh', '-c', harness], env=full_env, capture_output=True, text=True)

    def test_alidns_end_to_end_update_empty_body_add_duplicate_and_ipv6(self):
        ak = 'AKID_TEST_123'
        sk = 'SECRET_SUPER_DO_NOT_LOG'
        server = MockAliDnsServer(ak, sk)
        try:
            with tempfile.TemporaryDirectory(prefix='alidns-e2e-') as td:
                tmp = Path(td)

                # 1. Exact RR match amid fuzzy RRKeyWord siblings + Update + Read-back + No secret leak
                server.records = [
                    {'RecordId': '101', 'DomainName': 'example.com', 'RR': 'home2', 'Type': 'A', 'Value': '9.9.9.9', 'TTL': 600, 'Line': 'default'},
                    {'RecordId': '102', 'DomainName': 'example.com', 'RR': 'home', 'Type': 'A', 'Value': '1.1.1.1', 'TTL': 600, 'Line': 'default'},
                ]
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'home.example.com',
                    '__IP': '2.2.2.2', 'use_ipv6': '0',
                })
                self.assertEqual(res.returncode, 0, res.stderr + (tmp / 'ddns.log').read_text())
                self.assertEqual([c['action'] for c in server.calls], [
                    'DescribeDomainRecords', 'UpdateDomainRecord', 'DescribeDomainRecords',
                ])
                self.assertEqual(server.records[0]['Value'], '9.9.9.9')  # sibling untouched
                self.assertEqual(server.records[1]['Value'], '2.2.2.2')
                log_txt = (tmp / 'ddns.log').read_text()
                self.assertNotIn(sk, log_txt)
                self.assertNotIn(ak, log_txt)
                self.assertNotIn('Signature=', log_txt)

                # 2. Empty UpdateDomainRecord response body succeeds iff read-back confirms target IP
                server.calls.clear()
                server.empty_update_body = True
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'home.example.com',
                    '__IP': '3.3.3.3', 'use_ipv6': '0',
                })
                self.assertEqual(res.returncode, 0, (tmp / 'ddns.log').read_text())
                self.assertEqual(server.records[1]['Value'], '3.3.3.3')

                # 3. Empty UpdateDomainRecord body where update did NOT take effect MUST FAIL read-back
                server.calls.clear()
                server.drop_update_mutation = True
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'home.example.com',
                    '__IP': '4.4.4.4', 'use_ipv6': '0',
                })
                self.assertNotEqual(res.returncode, 0)
                self.assertIn('read-back verification failed', (tmp / 'ddns.log').read_text())
                server.empty_update_body = False
                server.drop_update_mutation = False

                # 4. IPv6 AddDomainRecord with zone/line/ttl + canonical IPv6 no-op on 2nd run
                server.calls.clear()
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'v6.example.com',
                    'zone': 'example.com', 'line': 'telecom', 'ttl': '300',
                    '__IP': '2001:db8::42', 'use_ipv6': '1',
                })
                self.assertEqual(res.returncode, 0, (tmp / 'ddns.log').read_text())
                self.assertEqual([c['action'] for c in server.calls], [
                    'DescribeDomainRecords', 'AddDomainRecord', 'DescribeDomainRecords',
                ])
                add_p = server.calls[1]['params']
                self.assertEqual(add_p['Type'], 'AAAA')
                self.assertEqual(add_p['Line'], 'telecom')
                self.assertEqual(add_p['TTL'], '300')

                # Store expanded form on server and re-run with compressed IPv6 -> should skip update
                server.records[-1]['Value'] = '2001:0db8:0000:0000:0000:0000:0000:0042'
                server.calls.clear()
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'v6.example.com',
                    'zone': 'example.com', 'line': 'telecom', 'ttl': '300',
                    '__IP': '2001:db8::42', 'use_ipv6': '1',
                })
                self.assertEqual(res.returncode, 0, (tmp / 'ddns.log').read_text())
                self.assertEqual([c['action'] for c in server.calls], ['DescribeDomainRecords'])

                # 5. AddDomainRecord -> HTTP 400 DomainRecordDuplicate -> re-query -> Update -> Read-back
                server.calls.clear()
                server.duplicate_add_once = True
                server.duplicate_hidden_record = {
                    'RecordId': '777', 'DomainName': 'example.com', 'RR': 'dup',
                    'Type': 'A', 'Value': '5.5.5.5', 'TTL': 600, 'Line': 'default',
                }
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'dup.example.com',
                    '__IP': '6.6.6.6', 'use_ipv6': '0',
                })
                self.assertEqual(res.returncode, 0, (tmp / 'ddns.log').read_text())
                self.assertEqual([c['action'] for c in server.calls], [
                    'DescribeDomainRecords', 'AddDomainRecord',
                    'DescribeDomainRecords', 'UpdateDomainRecord', 'DescribeDomainRecords',
                ])
                dup_rec = next(r for r in server.records if r['RecordId'] == '777')
                self.assertEqual(dup_rec['Value'], '6.6.6.6')

                # 6. GET_REGISTERED_IP=1 returns existing record IP without mutating
                server.calls.clear()
                res = self._run_alidns_script(tmp, server, {
                    'username': ak, 'password': sk, 'domain': 'dup.example.com',
                    '__IP': '', 'use_ipv6': '0', 'GET_REGISTERED_IP': '1',
                })
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn('REGISTERED_IP=6.6.6.6', res.stdout)
                self.assertEqual([c['action'] for c in server.calls], ['DescribeDomainRecords'])
        finally:
            server.close()

    def _verify_patched_ddns_functions(self, fn_path: Path, tmp: Path):
        jshn_path = tmp / 'jshn.sh'
        jshn_path.write_text(JSHN_SHIM, encoding='utf-8')
        default_dir = tmp / 'default'
        default_dir.mkdir(exist_ok=True)
        (default_dir / 'alidns.com.json').write_text(ALIDNS_JSON.read_text(), encoding='utf-8')
        (default_dir / 'v4only.json').write_text(
            json.dumps({'name': 'v4only', 'ipv4': {'url': 'https://example.com/?ip=[IP]'}}),
            encoding='utf-8',
        )

        # Bug #2a: missing service JSON MUST preserve explicit update_url & update_script
        out = subprocess.check_output(['sh', '-c', f'''
JSHN_SH="{jshn_path}"
. "{fn_path}"
update_url="https://user.example/update"
update_script="/usr/lib/ddns/my_custom.sh"
UPD_ANSWER="GOOD"
get_service_data "missing_provider" "{default_dir}" update_url update_script UPD_ANSWER
rc=$?
printf "%s|%s|%s|%s" "$rc" "$update_url" "$update_script" "$UPD_ANSWER"
'''], text=True)
        self.assertEqual(out, '1|https://user.example/update|/usr/lib/ddns/my_custom.sh|GOOD')

        # Bug #2b: existing service JSON populates update_script cleanly
        out = subprocess.check_output(['sh', '-c', f'''
JSHN_SH="{jshn_path}"
. "{fn_path}"
update_url="https://stale"
update_script=""
UPD_ANSWER=""
get_service_data "alidns.com" "{default_dir}" update_url update_script UPD_ANSWER
rc=$?
printf "%s|%s|%s" "$rc" "$update_url" "$update_script"
'''], text=True)
        self.assertEqual(out, '0||/usr/lib/ddns/update_alidns_com.sh')

        # Bug #2c: IPv4-only provider with use_ipv6=1 returns 1 and preserves user fallback
        out = subprocess.check_output(['sh', '-c', f'''
JSHN_SH="{jshn_path}"
. "{fn_path}"
use_ipv6=1
update_url=""
update_script="/usr/lib/ddns/v6_fallback.sh"
UPD_ANSWER=""
get_service_data "v4only" "{default_dir}" update_url update_script UPD_ANSWER
rc=$?
printf "%s|%s" "$rc" "$update_script"
'''], text=True)
        self.assertEqual(out, '1|/usr/lib/ddns/v6_fallback.sh')

        # Bug #3: stop_section_processes handles absent, corrupt, self, stale, and live PIDs
        rundir = tmp / 'rundir'
        rundir.mkdir(exist_ok=True)
        # Missing pidfile -> rc=0
        r0 = subprocess.run(['sh', '-c', f'. "{fn_path}"; ddns_rundir="{rundir}"; stop_section_processes "sec0"'])
        self.assertEqual(r0.returncode, 0)
        # Corrupt pidfile -> rc=0
        (rundir / 'sec_bad.pid').write_text('not-a-pid\n')
        rb = subprocess.run(['sh', '-c', f'. "{fn_path}"; ddns_rundir="{rundir}"; stop_section_processes "sec_bad"'])
        self.assertEqual(rb.returncode, 0)
        # Self PID -> rc=0 (must never self-kill)
        rs = subprocess.run(['sh', '-c', f'. "{fn_path}"; ddns_rundir="{rundir}"; echo $$ > "{rundir}/sec_self.pid"; stop_section_processes "sec_self"'])
        self.assertEqual(rs.returncode, 0)
        # Live dummy process -> sends SIGTERM and returns 1 (> 0)
        victim = subprocess.Popen(['sleep', '30'])
        try:
            (rundir / 'sec_live.pid').write_text(f'{victim.pid}\n')
            rl = subprocess.run(['sh', '-c', f'. "{fn_path}"; ddns_rundir="{rundir}"; stop_section_processes "sec_live"'])
            if not Path(f'/proc/{victim.pid}/cmdline').exists():
                # On macOS (no /proc), kill -0 fallback terminates the dummy child and returns 1
                self.assertEqual(rl.returncode, 1)
                victim.wait(timeout=5)
                self.assertNotEqual(victim.returncode, 0)
            else:
                # On Linux (/proc exists), cmdline doesn't match dynamic_dns_updater so unrelated process is spared!
                self.assertEqual(rl.returncode, 0)
        finally:
            if victim.poll() is None:
                victim.terminate()
                victim.wait(timeout=5)

    def test_prepare_ddns_script_is_idempotent_and_fixes_bugs_2_and_3(self):
        with tempfile.TemporaryDirectory(prefix='prepare-ddns-') as td:
            tmp = Path(td)
            fn = tmp / 'dynamic_dns_functions.sh'
            fn.write_text(STOCK_DDNS_FUNCTIONS, encoding='utf-8')
            subprocess.run([str(PREPARE_DDNS), str(fn)], check=True)
            patched_once = fn.read_text(encoding='utf-8')
            # Second invocation is an idempotent no-op
            subprocess.run([str(PREPARE_DDNS), str(fn)], check=True)
            self.assertEqual(fn.read_text(encoding='utf-8'), patched_once)
            self._verify_patched_ddns_functions(fn, tmp)

    def test_alidns_package_postinst_safety_net_is_valid_and_idempotent(self):
        postinst = extract_make_postinst(ALIDNS_PKG / 'Makefile', 'ddns-scripts-alidns')
        with tempfile.TemporaryDirectory(prefix='postinst-ddns-') as td:
            tmp = Path(td)
            post_sh = tmp / 'postinst.sh'
            post_sh.write_text(postinst, encoding='utf-8')
            subprocess.run(['sh', '-n', str(post_sh)], check=True)

            instroot = tmp / 'rootfs'
            ddns_dir = instroot / 'usr/lib/ddns'
            ddns_dir.mkdir(parents=True)
            fn = ddns_dir / 'dynamic_dns_functions.sh'
            fn.write_text(STOCK_DDNS_FUNCTIONS, encoding='utf-8')

            subprocess.run(['sh', str(post_sh)], env={**os.environ, 'IPKG_INSTROOT': str(instroot)}, check=True)
            patched_once = fn.read_text(encoding='utf-8')
            subprocess.run(['sh', str(post_sh)], env={**os.environ, 'IPKG_INSTROOT': str(instroot)}, check=True)
            self.assertEqual(fn.read_text(encoding='utf-8'), patched_once)
            self._verify_patched_ddns_functions(fn, tmp)

    def test_procd_crash_loop_typo_patch_applies_zero_fuzz(self):
        patch_text = PROCD_PATCH.read_text(encoding='utf-8')
        self.assertIn('Instance %s::%s s in a crash loop', patch_text)
        self.assertIn('Instance %s::%s is in a crash loop', patch_text)
        with tempfile.TemporaryDirectory(prefix='procd-patch-') as td:
            src = Path(td) / 'service/instance.c'
            src.parent.mkdir(parents=True)
            # Build exact line-numbered minimal context matching commit 58eb263d5abe03f8c1280bdfa65a3b052614215d
            prefix = '\n' * 871
            body = (
                '\t\t\tin->respawn_count++;\n'
                '\t\telse\n'
                '\t\t\tin->respawn_count = 0;\n'
                '\t\tif (in->respawn_count > in->respawn_retry && in->respawn_retry > 0 ) {\n'
                '\t\t\tLOG("Instance %s::%s s in a crash loop %d crashes, %ld seconds since last crash\\n",\n'
                '\t\t\t\t\t\t\t\tin->srv->name, in->name, in->respawn_count, runtime);\n'
                '\t\t\tin->restart = in->respawn = 0;\n'
                '\t\t\tin->halt = 1;\n'
            )
            src.write_text(prefix + body, encoding='utf-8')
            subprocess.run(
                ['patch', '-d', td, '-p1', '-f', '-F', '0'],
                input=patch_text,
                text=True,
                check=True,
            )
            patched = src.read_text(encoding='utf-8')
            self.assertIn('Instance %s::%s is in a crash loop', patched)
            self.assertNotIn('Instance %s::%s s in a crash loop', patched)

    def test_all_three_defconfigs_enable_builtin_ddns_providers_identically(self):
        configs = [
            ROOT / 'configs/g100s-17n3-istoreos-25.12.defconfig',
            ROOT / 'configs/g100p-17n6-istoreos-25.12.defconfig',
            ROOT / 'configs/g100p-17n3-256m-istoreos-25.12.defconfig',
        ]
        normalized = []
        for cfg in configs:
            lines = cfg.read_text(encoding='utf-8').splitlines()
            for required in (
                'CONFIG_PACKAGE_ddns-scripts=y',
                'CONFIG_PACKAGE_ddns-scripts-alidns=y',
                'CONFIG_PACKAGE_ddns-scripts-cloudflare=y',
                'CONFIG_PACKAGE_ddns-scripts-dnspod=y',
                'CONFIG_PACKAGE_ddns-scripts-dnspod-v3=y',
                'CONFIG_PACKAGE_ddns-scripts-noip=y',
                'CONFIG_PACKAGE_ddns-scripts-services=y',
                'CONFIG_PACKAGE_openssl-util=y',
            ):
                self.assertIn(required, lines, f'{cfg.name} missing {required}')
            self.assertNotIn('CONFIG_PACKAGE_ddns-scripts-aliyun=y', lines)
            normalized.append([l for l in lines if not l.startswith('CONFIG_TARGET_zte_zx279133_DEVICE_')])
        self.assertEqual(normalized[0], normalized[1])
        self.assertEqual(normalized[0], normalized[2])

    def test_dnsmasq_init_load_features_multiline_version_and_cache_guard(self):
        dnsmasq_init = ROOT / 'package/network/services/dnsmasq/files/dnsmasq.init'
        subprocess.run(['sh', '-n', str(dnsmasq_init)], check=True)

        version_out = (
            'Dnsmasq version 2.93\n'
            'Compile time options: IPv6 GNU-getopt no-DBus UBus no-i18n no-IDN '
            'DHCP DHCPv6 no-Lua TFTP conntrack no-ipset nftset auth cryptohash '
            'DNSSEC loop-detect inotify dumpfile\n'
        )
        with tempfile.TemporaryDirectory(prefix='dnsmasq-features-') as td:
            td_path = Path(td)
            mock_prog = td_path / 'mock-dnsmasq'
            mock_prog.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = "--version" ]; then\n'
                f'  cat <<\'EOF\'\n{version_out}EOF\n'
                'fi\n',
                encoding='utf-8',
            )
            mock_prog.chmod(0o755)
            cache_file = td_path / 'features.cache'

            # 1) Cold load from multiline `dnsmasq --version` must parse line 2 and populate cache
            probe_script = (
                '. "$1"\n'
                'PROG="$2"\n'
                'DNSMASQ_FEATURES_CACHE="$3"\n'
                'dnsmasq_load_features\n'
                'dnsmasq_ignore_opt dhcp-range && ign_dhcp=1 || ign_dhcp=0\n'
                'dnsmasq_ignore_opt dhcp-duid && ign_dhcp6=1 || ign_dhcp6=0\n'
                'dnsmasq_ignore_opt ipset && ign_ipset=1 || ign_ipset=0\n'
                'printf "dhcp=%s dhcp6=%s nftset=%s dnssec=%s tftp=%s ipset=%s ign_dhcp=%s ign_dhcp6=%s ign_ipset=%s\\n" '
                '"${dnsmasq_has_dhcp:-0}" "${dnsmasq_has_dhcp6:-0}" "${dnsmasq_has_nftset:-0}" '
                '"${dnsmasq_has_dnssec:-0}" "${dnsmasq_has_tftp:-0}" "${dnsmasq_has_ipset:-0}" '
                '"$ign_dhcp" "$ign_dhcp6" "$ign_ipset"\n'
            )
            res = subprocess.run(
                ['sh', '-c', probe_script, 'sh', str(dnsmasq_init), str(mock_prog), str(cache_file)],
                capture_output=True,
                text=True,
                check=True,
            )
            expected = 'dhcp=1 dhcp6=1 nftset=1 dnssec=1 tftp=1 ipset=0 ign_dhcp=0 ign_dhcp6=0 ign_ipset=1'
            self.assertEqual(res.stdout.strip(), expected)
            self.assertTrue(cache_file.is_file())
            self.assertIn(' DHCP ', cache_file.read_text(encoding='utf-8'))

            # 2) Warm load from cache without executing PROG must preserve flags
            res_cached = subprocess.run(
                ['sh', '-c', probe_script, 'sh', str(dnsmasq_init), '/nonexistent/dnsmasq', str(cache_file)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res_cached.stdout.strip(), expected)

            # 3) Corrupt/blank cache must be discarded and healed via PROG, and broken PROG must never write bad cache
            cache_file.write_text(' \n', encoding='utf-8')
            res_healed = subprocess.run(
                ['sh', '-c', probe_script, 'sh', str(dnsmasq_init), str(mock_prog), str(cache_file)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res_healed.stdout.strip(), expected)
            self.assertIn(' DHCP ', cache_file.read_text(encoding='utf-8'))

            broken_cache = td_path / 'broken.cache'
            subprocess.run(
                ['sh', '-c', probe_script, 'sh', str(dnsmasq_init), '/nonexistent/dnsmasq', str(broken_cache)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertFalse(broken_cache.exists())


if __name__ == '__main__':
    unittest.main()
