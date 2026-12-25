# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=ddns-scripts-alidns
PKG_VERSION:=1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/ddns-scripts-alidns
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  PKGARCH:=all
  TITLE:=Extension for Aliyun DNS (alidns.com / aliyun.com) RPC v1.0 API
  DEPENDS:=ddns-scripts +curl +openssl-util +ca-bundle
  CONFLICTS:=ddns-scripts-aliyun
  PROVIDES:=ddns-scripts_alidns.com
endef

define Package/ddns-scripts-alidns/description
  Dynamic DNS Client scripts extension for Aliyun DNS (alidns.com and aliyun.com).
  Supports IPv4 (A) and IPv6 (AAAA), RFC 3986 HMAC-SHA1 signing, automatic
  AddDomainRecord / UpdateDomainRecord with DomainRecordDuplicate recovery,
  optional zone/line/ttl/record_id, and mandatory DescribeDomainRecords read-back.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/ddns-scripts-alidns/install
	$(INSTALL_DIR) $(1)/usr/lib/ddns $(1)/usr/share/ddns/default
	$(INSTALL_BIN) ./files/usr/lib/ddns/update_alidns_com.sh $(1)/usr/lib/ddns/
	$(INSTALL_DATA) ./files/usr/share/ddns/default/alidns.com.json $(1)/usr/share/ddns/default/
	$(INSTALL_DATA) ./files/usr/share/ddns/default/aliyun.com.json $(1)/usr/share/ddns/default/
endef

define Package/ddns-scripts-alidns/postinst
#!/bin/sh
# Idempotent safety net: ensure ddns-scripts dynamic_dns_functions.sh defines
# stop_section_processes() and preserves user update_url/update_script when
# get_service_data() cannot find a provider JSON (no-op if prepare-ddns.sh
# already patched the feed).
fn="$${IPKG_INSTROOT}/usr/lib/ddns/dynamic_dns_functions.sh"
[ -f "$$fn" ] || exit 0
has_stop=0
has_preserve=0
has_empty_guard=0
grep -q '^stop_section_processes()' "$$fn" && has_stop=1
grep -Fq '[ -f "$${dir}/$${provider}.json" ] || return 1' "$$fn" && has_preserve=1
grep -Fq '[ -n "$$data" ] || return 1' "$$fn" && has_empty_guard=1
[ "$$has_stop" -eq 1 ] && [ "$$has_preserve" -eq 1 ] && [ "$$has_empty_guard" -eq 1 ] && exit 0

tmp="$${fn}.ferro-ddns.tmp.$$$$"
awk -v add_stop="$$((1 - has_stop))" -v fix_gsd="$$((1 - has_preserve))" -v fix_empty="$$((1 - has_empty_guard))" '
	add_stop == 1 && /^get_service_data\(\)/ {
		print "# stop section process if still running"
		print "# $$1 = section"
		print "stop_section_processes() {"
		print "\tlocal __PID=0"
		print "\tlocal __PIDFILE=\"$$ddns_rundir/$$1.pid\""
		print "\t[ $$# -ne 1 ] && write_log 12 \"Error calling '\''stop_section_processes()'\'' - wrong number of parameters\""
		print ""
		print "\tif [ -r \"$$__PIDFILE\" ]; then"
		print "\t\t__PID=$$(cat \"$$__PIDFILE\" 2>/dev/null)"
		print "\t\tcase \"$$__PID\" in"
		print "\t\t\t'\'''\''|*[!0-9]*) __PID=0 ;;"
		print "\t\tesac"
		print "\t\tif [ \"$$__PID\" -gt 0 ] && [ \"$$__PID\" != \"$$$$\" ]; then"
		print "\t\t\tif [ -r \"/proc/$$__PID/cmdline\" ]; then"
		print "\t\t\t\tif tr '\''\\0'\'' '\'' '\'' < \"/proc/$$__PID/cmdline\" 2>/dev/null | grep -Fq \"dynamic_dns_updater\"; then"
		print "\t\t\t\t\tkill \"$$__PID\" 2>/dev/null || __PID=0"
		print "\t\t\t\telse"
		print "\t\t\t\t\t__PID=0"
		print "\t\t\t\tfi"
		print "\t\t\telif kill -0 \"$$__PID\" 2>/dev/null; then"
		print "\t\t\t\tkill \"$$__PID\" 2>/dev/null || __PID=0"
		print "\t\t\telse"
		print "\t\t\t\t__PID=0"
		print "\t\t\tfi"
		print "\t\telse"
		print "\t\t\t__PID=0"
		print "\t\tfi"
		print "\tfi"
		print "\t[ \"$$__PID\" -eq 0 ] # return 0 if no old process, 1 if SIGTERM sent"
		print "}"
		print ""
		add_stop = 0
	}
	fix_gsd == 1 && $$0 == "\t[ -f \"$${dir}/$${provider}.json\" ] || {" {
		if ((getline l1) == 1 && l1 == "\t\teval \"$$1=\\\"\\\"\"" &&
		    (getline l2) == 1 && l2 == "\t\teval \"$$2=\\\"\\\"\"" &&
		    (getline l3) == 1 && l3 == "\t\teval \"$$3=\\\"\\\"\"" &&
		    (getline l4) == 1 && l4 == "\t\treturn 1" &&
		    (getline l5) == 1 && l5 == "\t}") {
			print "\t[ -f \"$${dir}/$${provider}.json\" ] || return 1"
			fix_gsd = 0
			next
		}
		exit 1
	}
	fix_empty == 1 && $$0 == "\t# check if URL or SCRIPT is given" {
		print "\t[ -n \"$$data\" ] || return 1"
		print ""
		print
		fix_empty = 0
		next
	}
	{ print }
	END { if (add_stop != 0 || fix_gsd != 0 || fix_empty != 0) exit 1 }
' "$$fn" > "$$tmp" || { rm -f "$$tmp"; exit 1; }

sh -n "$$tmp" || { rm -f "$$tmp"; exit 1; }
chmod 0644 "$$tmp"
mv -f "$$tmp" "$$fn"
exit 0
endef

define Package/ddns-scripts-alidns/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	[ -x /etc/init.d/ddns ] && /etc/init.d/ddns stop
fi
exit 0
endef

$(eval $(call BuildPackage,ddns-scripts-alidns))
