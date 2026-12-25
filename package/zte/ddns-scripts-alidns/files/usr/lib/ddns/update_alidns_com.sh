#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Aliyun DNS (alidns.com / aliyun.com) DDNS update script for OpenWrt ddns-scripts.
# Sourced by dynamic_dns_functions.sh inside send_update() / get_registered_ip().
#
# UCI / environment inputs:
#   username  - Aliyun AccessKeyId
#   password  - Aliyun AccessKeySecret
#   domain    - FQDN ("home.example.com", "example.com") or "rr@zone" / "@zone"
#   __IP      - Target IPv4 or IPv6 address (set by send_update)
#   use_ipv6  - 0 for A record, 1 for AAAA record
#   zone      - (optional) Explicit apex zone (e.g. "example.com"), or zone=... in param_opt
#   line      - (optional) Aliyun DNS line (e.g. "default"), or line=... in param_opt
#   ttl       - (optional) Record TTL in seconds, or ttl=... in param_opt
#   record_id - (optional) Pin specific RecordId, or record_id=... in param_opt / RecordId=... in param_enc

alidns_percent_encode() {
	printf '%sx' "$1" | LC_ALL=C awk '
		BEGIN {
			for (i = 0; i < 256; i++) ord[sprintf("%c", i)] = i
			out = ""
		}
		{
			if (NR > 1) out = out "%0A"
			out = out $0
		}
		END {
			n = length(out) - 1
			res = ""
			for (i = 1; i <= n; i++) {
				c = substr(out, i, 1)
				if (c ~ /^[A-Za-z0-9._~-]$/) res = res c
				else res = res sprintf("%%%02X", ord[c])
			}
			printf "%s", res
		}
	'
}

alidns_lower() {
	printf '%s' "$1" | LC_ALL=C tr 'A-Z' 'a-z'
}

alidns_nonce() {
	local __n=""
	if [ -r /dev/urandom ] && command -v hexdump >/dev/null 2>&1; then
		__n=$(hexdump -n 16 -e '16/1 "%02x"' /dev/urandom 2>/dev/null)
	fi
	if [ -z "$__n" ]; then
		__ALIDNS_NONCE_SEQ=$(( ${__ALIDNS_NONCE_SEQ:-0} + 1 ))
		__n="$(date -u +%Y%m%d%H%M%S)-$$-${__ALIDNS_NONCE_SEQ}"
	fi
	printf '%s' "$__n"
}

# Parse domain + optional explicit zone into:
#   __ALIDNS_RR     - host record (e.g. "@", "home", "a.b")
#   __ALIDNS_DOMAIN - apex zone   (e.g. "example.com", "example.com.cn")
alidns_parse_domain() {
	local __raw="$1"
	local __z="$2"
	local __norm_raw __norm_z __tail __suf __rest

	__raw="${__raw%.}"
	__z="${__z%.}"
	__ALIDNS_RR=""
	__ALIDNS_DOMAIN=""

	[ -z "$__raw" ] && return 1

	if [ -n "$__z" ]; then
		__norm_raw=$(alidns_lower "$__raw")
		__norm_z=$(alidns_lower "$__z")
		case "$__raw" in
			"@")
				__ALIDNS_RR="@"
				__ALIDNS_DOMAIN="$__z"
				return 0
				;;
			*@*)
				__ALIDNS_RR="${__raw%%@*}"
				__ALIDNS_DOMAIN="${__raw#*@}"
				__ALIDNS_DOMAIN="${__ALIDNS_DOMAIN#.}"
				[ -z "$__ALIDNS_RR" ] && __ALIDNS_RR="@"
				[ -z "$__ALIDNS_DOMAIN" ] && __ALIDNS_DOMAIN="$__z"
				return 0
				;;
		esac
		if [ "$__norm_raw" = "$__norm_z" ]; then
			__ALIDNS_RR="@"
			__ALIDNS_DOMAIN="$__z"
			return 0
		fi
		case "$__norm_raw" in
			*."$__norm_z")
				__ALIDNS_RR=$(printf '%s' "$__raw" | LC_ALL=C awk -v zlen="${#__z}" '{
					print substr($0, 1, length($0) - zlen - 1)
				}')
				__ALIDNS_DOMAIN="$__z"
				return 0
				;;
			*)
				__ALIDNS_RR="$__raw"
				__ALIDNS_DOMAIN="$__z"
				return 0
				;;
		esac
	fi

	case "$__raw" in
		*@*)
			__ALIDNS_RR="${__raw%%@*}"
			__ALIDNS_DOMAIN="${__raw#*@}"
			__ALIDNS_DOMAIN="${__ALIDNS_DOMAIN#.}"
			[ -z "$__ALIDNS_RR" ] && __ALIDNS_RR="@"
			[ -n "$__ALIDNS_DOMAIN" ] || return 1
			return 0
			;;
	esac

	# Plain FQDN without '@' and without explicit zone
	case "$__raw" in
		*.*) ;;
		*) return 1 ;;
	esac

	__norm_raw=$(alidns_lower "$__raw")
	__tail="${__norm_raw#*.}"
	__suf=""
	case "$__norm_raw" in
		*.com.cn|*.net.cn|*.org.cn|*.gov.cn|*.edu.cn|*.ac.cn|*.mil.cn|\
		*.com.hk|*.org.hk|*.net.hk|*.com.tw|*.org.tw|*.net.tw|\
		*.co.uk|*.org.uk|*.ac.uk|*.co.jp|*.ne.jp|*.or.jp|\
		*.com.au|*.net.au|*.org.au|*.com.sg|*.co.kr|*.com.br)
			__suf="2"
			;;
	esac

	if [ "$__suf" = "2" ]; then
		# Apex has 3 labels (e.g. example.com.cn)
		__ALIDNS_DOMAIN=$(printf '%s' "$__raw" | awk -F. 'NF>=3 { print $(NF-2)"."$(NF-1)"."$NF }')
		__rest=$(printf '%s' "$__raw" | awk -F. 'NF>3 { for (i=1; i<=NF-3; i++) printf "%s%s", (i>1?".":""), $i }')
	else
		# Apex has 2 labels (e.g. example.com)
		__ALIDNS_DOMAIN=$(printf '%s' "$__raw" | awk -F. 'NF>=2 { print $(NF-1)"."$NF }')
		__rest=$(printf '%s' "$__raw" | awk -F. 'NF>2 { for (i=1; i<=NF-2; i++) printf "%s%s", (i>1?".":""), $i }')
	fi

	[ -n "$__ALIDNS_DOMAIN" ] || return 1
	[ -n "$__rest" ] && __ALIDNS_RR="$__rest" || __ALIDNS_RR="@"
	return 0
}

# Build canonical Aliyun RPC v1.0 HMAC-SHA1 signed query string.
# Args: <access_key_id> <access_key_secret> <timestamp_utc> <nonce> <Key=RawVal>...
alidns_build_signed_query() {
	local __ak="$1"
	local __sk="$2"
	local __ts="$3"
	local __nonce="$4"
	local __openssl_bin="${OPENSSL:-openssl}"
	local __kv __k __v __ek __ev __pairs __canon __sts __sig
	shift 4

	__pairs=""
	for __kv in \
		"AccessKeyId=$__ak" \
		"Format=JSON" \
		"SignatureMethod=HMAC-SHA1" \
		"SignatureNonce=$__nonce" \
		"SignatureVersion=1.0" \
		"Timestamp=$__ts" \
		"Version=2015-01-09" \
		"$@"; do
		__k="${__kv%%=*}"
		__v="${__kv#*=}"
		__ek=$(alidns_percent_encode "$__k")
		__ev=$(alidns_percent_encode "$__v")
		if [ -z "$__pairs" ]; then
			__pairs="${__ek}=${__ev}"
		else
			__pairs="${__pairs}
${__ek}=${__ev}"
		fi
	done

	__canon=$(printf '%s\n' "$__pairs" | LC_ALL=C sort -t '=' -k 1,1 | awk 'NR>1{printf "&"} {printf "%s", $0}')
	__sts="GET&%2F&$(alidns_percent_encode "$__canon")"
	__sig=$(printf '%s' "$__sts" | "$__openssl_bin" dgst -sha1 -hmac "${__sk}&" -binary | "$__openssl_bin" base64 | tr -d '\r\n')
	[ -n "$__sig" ] || return 1

	printf '%s&Signature=%s' "$__canon" "$(alidns_percent_encode "$__sig")"
}

alidns_ip_equals() {
	local __a="$1"
	local __b="$2"
	local __ea __eb

	[ -n "$__a" ] && [ -n "$__b" ] || return 1
	if [ "${use_ipv6:-0}" -eq 1 ]; then
		expand_ipv6 "$__a" __ea || return 1
		expand_ipv6 "$__b" __eb || return 1
		[ "$__ea" = "$__eb" ]
	else
		[ "$__a" = "$__b" ]
	fi
}

alidns_http_call() {
	local __action="$1"
	local __curl_bin="${CURL:-$(command -v curl)}"
	local __endpoint="${ALIDNS_API_ENDPOINT:-https://alidns.aliyuncs.com/}"
	local __ts __nonce __query __device __err
	shift

	__ALIDNS_HTTP_CODE=""
	__ALIDNS_ERR_CODE=""
	__ALIDNS_ERR_MSG=""
	__ALIDNS_BODY_EMPTY=0

	__ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
	__nonce=$(alidns_nonce)
	__query=$(alidns_build_signed_query "$username" "$password" "$__ts" "$__nonce" "Action=$__action" "$@") || {
		write_log 3 "AliDNS failed to sign request for Action=$__action"
		return 1
	}

	case "$__endpoint" in
		*\?*) __endpoint="${__endpoint}&${__query}" ;;
		*)    __endpoint="${__endpoint}?${__query}" ;;
	esac

	set -- -sS --connect-timeout 15 --max-time 30 -o "$DATFILE" --stderr "$ERRFILE" -w '%{http_code}'

	if [ -n "$bind_network" ]; then
		__device=""
		network_get_device __device "$bind_network" || \
			write_log 13 "Can not detect local device using 'network_get_device $bind_network' - Error: '$?'"
		set -- "$@" --interface "$__device"
	fi
	if [ "${force_ipversion:-0}" -eq 1 ]; then
		[ "${use_ipv6:-0}" -eq 0 ] && set -- "$@" -4 || set -- "$@" -6
	fi
	if [ "$cacert" = "IGNORE" ]; then
		set -- "$@" --insecure
	elif [ -f "$cacert" ]; then
		set -- "$@" --cacert "$cacert"
	elif [ -d "$cacert" ]; then
		set -- "$@" --capath "$cacert"
	elif [ -n "$cacert" ]; then
		write_log 14 "No valid certificate(s) found at '$cacert' for HTTPS communication"
	fi
	if [ -z "$proxy" ]; then
		set -- "$@" --noproxy '*'
	fi

	: > "$DATFILE"
	: > "$ERRFILE"
	write_log 7 "AliDNS request: Action=$__action Domain=$__ALIDNS_DOMAIN RR=$__ALIDNS_RR Type=$__ALIDNS_TYPE"
	__ALIDNS_HTTP_CODE=$("$__curl_bin" "$@" "$__endpoint")
	__err=$?
	if [ "$__err" -ne 0 ]; then
		write_log 3 "AliDNS curl error ($__err) on Action=$__action: $(cat "$ERRFILE" 2>/dev/null)"
		return 1
	fi

	if [ ! -s "$DATFILE" ]; then
		__ALIDNS_BODY_EMPTY=1
		write_log 7 "AliDNS Action=$__action returned HTTP $__ALIDNS_HTTP_CODE with empty body"
		[ "$__ALIDNS_HTTP_CODE" = "200" ] && return 0
		return 1
	fi

	json_cleanup 2>/dev/null || true
	json_init
	if ! json_load_file "$DATFILE" 2>/dev/null; then
		write_log 3 "AliDNS Action=$__action returned non-JSON body (HTTP $__ALIDNS_HTTP_CODE)"
		return 1
	fi
	json_get_var __ALIDNS_ERR_CODE Code
	json_get_var __ALIDNS_ERR_MSG Message
	json_cleanup

	if [ -n "$__ALIDNS_ERR_CODE" ]; then
		write_log 7 "AliDNS Action=$__action API error: HTTP=$__ALIDNS_HTTP_CODE Code=$__ALIDNS_ERR_CODE Message=$__ALIDNS_ERR_MSG"
		return 2
	fi

	if [ "$__ALIDNS_HTTP_CODE" != "200" ]; then
		write_log 3 "AliDNS Action=$__action unexpected HTTP status $__ALIDNS_HTTP_CODE"
		return 1
	fi
	return 0
}

# Query DescribeDomainRecords and find the exact matching record.
# Sets: __ALIDNS_FOUND (0/1), __ALIDNS_REC_ID, __ALIDNS_REC_VAL, __ALIDNS_REC_LINE, __ALIDNS_REC_TTL
alidns_describe_record() {
	local __want_id="$1"
	local __page=1
	local __page_size=500
	local __total=0
	local __want_rr_l __want_type_l __idx __rid __rrr __rtype __rval __rline __rttl
	local __rrr_l __rtype_l __fallback_id __fallback_val __fallback_line __fallback_ttl

	__ALIDNS_FOUND=0
	__ALIDNS_REC_ID=""
	__ALIDNS_REC_VAL=""
	__ALIDNS_REC_LINE=""
	__ALIDNS_REC_TTL=""
	__fallback_id=""
	__fallback_val=""
	__fallback_line=""
	__fallback_ttl=""
	__want_rr_l=$(alidns_lower "$__ALIDNS_RR")
	__want_type_l=$(alidns_lower "$__ALIDNS_TYPE")

	while :; do
		alidns_http_call "DescribeDomainRecords" \
			"DomainName=$__ALIDNS_DOMAIN" \
			"RRKeyWord=$__ALIDNS_RR" \
			"TypeKeyWord=$__ALIDNS_TYPE" \
			"PageNumber=$__page" \
			"PageSize=$__page_size" || {
			write_log 3 "AliDNS DescribeDomainRecords failed (${__ALIDNS_ERR_CODE:-HTTP $__ALIDNS_HTTP_CODE}: ${__ALIDNS_ERR_MSG:-transport error})"
			return 1
		}

		[ "$__ALIDNS_BODY_EMPTY" -eq 1 ] && {
			write_log 3 "AliDNS DescribeDomainRecords returned empty response body"
			return 1
		}

		json_cleanup 2>/dev/null || true
		json_init
		json_load_file "$DATFILE" 2>/dev/null || return 1
		json_get_var __total TotalCount
		[ -n "$__total" ] || __total=0

		if json_select DomainRecords 2>/dev/null && json_select Record 2>/dev/null; then
			__idx=1
			while json_is_a "$__idx" object; do
				json_select "$__idx"
				__rid=""; __rrr=""; __rtype=""; __rval=""; __rline=""; __rttl=""
				json_get_var __rid RecordId
				json_get_var __rrr RR
				json_get_var __rtype Type
				json_get_var __rval Value
				json_get_var __rline Line
				json_get_var __rttl TTL
				json_select ..

				__rrr_l=$(alidns_lower "$__rrr")
				__rtype_l=$(alidns_lower "$__rtype")
				if [ "$__rrr_l" = "$__want_rr_l" ] && [ "$__rtype_l" = "$__want_type_l" ]; then
					if [ -n "$__want_id" ]; then
						if [ "$__rid" = "$__want_id" ]; then
							__ALIDNS_FOUND=1
							__ALIDNS_REC_ID="$__rid"
							__ALIDNS_REC_VAL="$__rval"
							__ALIDNS_REC_LINE="$__rline"
							__ALIDNS_REC_TTL="$__rttl"
							break
						fi
					elif [ -n "$__ALIDNS_LINE" ]; then
						if [ "$__rline" = "$__ALIDNS_LINE" ]; then
							__ALIDNS_FOUND=1
							__ALIDNS_REC_ID="$__rid"
							__ALIDNS_REC_VAL="$__rval"
							__ALIDNS_REC_LINE="$__rline"
							__ALIDNS_REC_TTL="$__rttl"
							break
						fi
					else
						if [ "$__rline" = "default" ] || [ -z "$__rline" ]; then
							__ALIDNS_FOUND=1
							__ALIDNS_REC_ID="$__rid"
							__ALIDNS_REC_VAL="$__rval"
							__ALIDNS_REC_LINE="$__rline"
							__ALIDNS_REC_TTL="$__rttl"
							break
						elif [ -z "$__fallback_id" ]; then
							__fallback_id="$__rid"
							__fallback_val="$__rval"
							__fallback_line="$__rline"
							__fallback_ttl="$__rttl"
						fi
					fi
				fi
				__idx=$((__idx + 1))
			done
		fi
		json_cleanup

		[ "$__ALIDNS_FOUND" -eq 1 ] && return 0
		[ $((__page * __page_size)) -ge "$__total" ] && break
		__page=$((__page + 1))
	done

	if [ -n "$__fallback_id" ]; then
		__ALIDNS_FOUND=1
		__ALIDNS_REC_ID="$__fallback_id"
		__ALIDNS_REC_VAL="$__fallback_val"
		__ALIDNS_REC_LINE="$__fallback_line"
		__ALIDNS_REC_TTL="$__fallback_ttl"
	fi
	return 0
}

alidns_call_update() {
	local __rec_id="$1"
	local __use_line="$2"
	local __rc=0

	set -- "RecordId=$__rec_id" "RR=$__ALIDNS_RR" "Type=$__ALIDNS_TYPE" "Value=$__IP"
	[ -n "$__ALIDNS_TTL" ] && set -- "$@" "TTL=$__ALIDNS_TTL"
	[ -n "$__use_line" ] && set -- "$@" "Line=$__use_line"

	alidns_http_call "UpdateDomainRecord" "$@"
	__rc=$?
	if [ "$__rc" -eq 0 ]; then
		return 0
	elif [ "$__rc" -eq 2 ] && [ "$__ALIDNS_ERR_CODE" = "DomainRecordDuplicate" ]; then
		write_log 7 "AliDNS UpdateDomainRecord reported DomainRecordDuplicate; verifying via read-back"
		return 0
	fi
	write_log 3 "AliDNS UpdateDomainRecord failed (${__ALIDNS_ERR_CODE:-HTTP $__ALIDNS_HTTP_CODE}: ${__ALIDNS_ERR_MSG:-transport error})"
	return 1
}

alidns_call_add() {
	local __rc=0

	set -- "DomainName=$__ALIDNS_DOMAIN" "RR=$__ALIDNS_RR" "Type=$__ALIDNS_TYPE" "Value=$__IP"
	[ -n "$__ALIDNS_TTL" ] && set -- "$@" "TTL=$__ALIDNS_TTL"
	[ -n "$__ALIDNS_LINE" ] && set -- "$@" "Line=$__ALIDNS_LINE"

	alidns_http_call "AddDomainRecord" "$@"
	__rc=$?
	if [ "$__rc" -eq 0 ]; then
		if [ "$__ALIDNS_BODY_EMPTY" -eq 0 ]; then
			json_cleanup 2>/dev/null || true
			json_init
			if json_load_file "$DATFILE" 2>/dev/null; then
				json_get_var __ALIDNS_REC_ID RecordId
			fi
			json_cleanup
		fi
		return 0
	elif [ "$__rc" -eq 2 ] && [ "$__ALIDNS_ERR_CODE" = "DomainRecordDuplicate" ]; then
		write_log 6 "AliDNS AddDomainRecord hit DomainRecordDuplicate; re-querying to update existing record"
		return 3
	fi
	write_log 3 "AliDNS AddDomainRecord failed (${__ALIDNS_ERR_CODE:-HTTP $__ALIDNS_HTTP_CODE}: ${__ALIDNS_ERR_MSG:-transport error})"
	return 1
}

alidns_run() {
	local __jshn="${JSHN_SH:-/usr/share/libubox/jshn.sh}"
	local __curl_bin="${CURL:-$(command -v curl)}"
	local __openssl_bin="${OPENSSL:-$(command -v openssl)}"
	local __pair __k __v __target_domain __use_line __rc __verify_id

	[ -n "$__curl_bin" ] || write_log 14 "AliDNS requires cURL with SSL support. Please install curl"
	[ -n "$CURL" ] && [ -z "$CURL_SSL" ] && [ -z "${ALIDNS_API_ENDPOINT:-}" ] && \
		write_log 14 "AliDNS requires cURL with SSL support. Please install curl"
	[ -n "$__openssl_bin" ] || write_log 14 "AliDNS requires openssl-util for HMAC-SHA1 signing"
	[ -f "$__jshn" ] || write_log 14 "AliDNS requires libubox jshn.sh at $__jshn"
	[ -n "$username" ] || write_log 14 "Service section not configured correctly! Missing AccessKeyId as 'username'"
	[ -n "$password" ] || write_log 14 "Service section not configured correctly! Missing AccessKeySecret as 'password'"

	. "$__jshn"

	__ALIDNS_ZONE="${zone:-}"
	__ALIDNS_LINE="${line:-}"
	__ALIDNS_TTL="${ttl:-}"
	__ALIDNS_SPEC_ID="${record_id:-}"

	if [ -n "$param_opt" ]; then
		for __pair in $param_opt; do
			case "$__pair" in
				*=*)
					__k="${__pair%%=*}"
					__v="${__pair#*=}"
					case "$__k" in
						zone|Zone)             __ALIDNS_ZONE="$__v" ;;
						line|Line)             __ALIDNS_LINE="$__v" ;;
						ttl|TTL)               __ALIDNS_TTL="$__v" ;;
						record_id|RecordId)    __ALIDNS_SPEC_ID="$__v" ;;
					esac
					;;
			esac
		done
	fi
	if [ -z "$__ALIDNS_SPEC_ID" ] && [ -n "$param_enc" ]; then
		case "&${param_enc}&" in
			*"&RecordId="*)
				__v="${param_enc#*RecordId=}"
				__ALIDNS_SPEC_ID="${__v%%&*}"
				;;
		esac
	fi

	if [ -n "$__ALIDNS_TTL" ]; then
		case "$__ALIDNS_TTL" in
			''|*[!0-9]*) write_log 14 "AliDNS invalid ttl '$__ALIDNS_TTL' (expected positive integer)" ;;
		esac
	fi

	__target_domain="${domain:-$lookup_host}"
	alidns_parse_domain "$__target_domain" "$__ALIDNS_ZONE" || \
		write_log 14 "AliDNS could not parse domain '$__target_domain' (use FQDN or 'rr@zone' or set 'zone')"

	[ "${use_ipv6:-0}" -eq 0 ] && __ALIDNS_TYPE="A" || __ALIDNS_TYPE="AAAA"

	# 1. Query current record via DescribeDomainRecords
	alidns_describe_record "$__ALIDNS_SPEC_ID" || return 1

	# Support ddns-scripts use_api_check (GET_REGISTERED_IP=1)
	if [ -n "${GET_REGISTERED_IP:-}" ]; then
		if [ "$__ALIDNS_FOUND" -eq 1 ] && [ -n "$__ALIDNS_REC_VAL" ]; then
			REGISTERED_IP="$__ALIDNS_REC_VAL"
			return 0
		fi
		return 127
	fi

	# 2. Skip mutation if already matching target IP (and requested TTL if set)
	if [ "$__ALIDNS_FOUND" -eq 1 ] && alidns_ip_equals "$__ALIDNS_REC_VAL" "$__IP"; then
		if [ -z "$__ALIDNS_TTL" ] || [ "$__ALIDNS_REC_TTL" = "$__ALIDNS_TTL" ]; then
			write_log 7 "AliDNS $__ALIDNS_TYPE record '$__ALIDNS_RR.$__ALIDNS_DOMAIN' already up to date ($__IP)"
			return 0
		fi
	fi

	# 3. Update existing record or add new record (+ DomainRecordDuplicate retry)
	__verify_id=""
	if [ "$__ALIDNS_FOUND" -eq 1 ]; then
		__use_line="${__ALIDNS_LINE:-$__ALIDNS_REC_LINE}"
		alidns_call_update "$__ALIDNS_REC_ID" "$__use_line" || return 1
		__verify_id="$__ALIDNS_REC_ID"
	else
		alidns_call_add
		__rc=$?
		if [ "$__rc" -eq 3 ]; then
			# DomainRecordDuplicate: re-query without RecordId pin to locate colliding record
			alidns_describe_record "" || return 1
			if [ "$__ALIDNS_FOUND" -ne 1 ] || [ -z "$__ALIDNS_REC_ID" ]; then
				write_log 3 "AliDNS DomainRecordDuplicate but DescribeDomainRecords found no matching record"
				return 1
			fi
			if alidns_ip_equals "$__ALIDNS_REC_VAL" "$__IP"; then
				write_log 6 "AliDNS verified $__ALIDNS_TYPE record '$__ALIDNS_RR.$__ALIDNS_DOMAIN' -> $__IP (RecordId=$__ALIDNS_REC_ID)"
				return 0
			fi
			__use_line="${__ALIDNS_LINE:-$__ALIDNS_REC_LINE}"
			alidns_call_update "$__ALIDNS_REC_ID" "$__use_line" || return 1
			__verify_id="$__ALIDNS_REC_ID"
		elif [ "$__rc" -ne 0 ]; then
			return 1
		else
			__verify_id="$__ALIDNS_REC_ID"
		fi
	fi

	# 4. Mandatory read-back verification via DescribeDomainRecords
	alidns_describe_record "${__verify_id:-$__ALIDNS_SPEC_ID}" || return 1
	if [ "$__ALIDNS_FOUND" -eq 1 ] && alidns_ip_equals "$__ALIDNS_REC_VAL" "$__IP"; then
		write_log 6 "AliDNS verified $__ALIDNS_TYPE record '$__ALIDNS_RR.$__ALIDNS_DOMAIN' -> $__IP (RecordId=$__ALIDNS_REC_ID)"
		return 0
	fi

	write_log 3 "AliDNS read-back verification failed for '$__ALIDNS_RR.$__ALIDNS_DOMAIN' ($__ALIDNS_TYPE): expected '$__IP', got '${__ALIDNS_REC_VAL:-<none>}'"
	return 1
}

if [ -z "${ALIDNS_LIB_ONLY:-}" ]; then
	alidns_run
	return $?
fi
