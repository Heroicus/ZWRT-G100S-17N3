include $(TOPDIR)/rules.mk

PKG_NAME:=istoreos-files
PKG_VERSION:=1.0
PKG_RELEASE:=$(COMMITCOUNT)
PKG_FLAGS:=hold essential nonshared

PKG_LICENSE:=CC0-1.0
PKG_MAINTAINER:=jjm2473 <jjm2473@gmail.com>

include $(INCLUDE_DIR)/package.mk

define Package/ferro-base-defaults
  SECTION:=base
  CATEGORY:=Base system
  TITLE:=FerroOS 4.0 Headless Base System & Storage Runtime Defaults (zero LuCI)
  PKGARCH:=all
endef

define Package/ferro-base-defaults/description
  Headless base runtime defaults decoupled from istoreos-files (P0-02): owns
  board defaults, 1200 MHz fixed-rail cpufreq init/config, FullCone/UPnP/system
  uci-defaults, blockmount/storage hotplug, odhcpd-state/io_uring/debug/wan_drop/
  zprintk init scripts, sysctl tuning, preinit failsafe dropbear helper, and
  curl wrapper without any LuCI or iStoreOS branding.
endef

define Package/ferro-base-defaults/conffiles
/etc/config/cpufreq
endef

define Package/ferro-base-defaults/postinst
#!/bin/sh

HOST_SED="$(subst ${STAGING_DIR_HOST},$${STAGING_DIR_HOST},$(SED))"

[ -n "$${IPKG_INSTROOT}" ] && {
	[ -s "$${IPKG_INSTROOT}/etc/apk/arch" ] && grep -q '^aarch64_' "$${IPKG_INSTROOT}/etc/apk/arch" && {
		grep -Fxq "aarch64_generic" "$${IPKG_INSTROOT}/etc/apk/arch" || {
			echo "add aarch64_generic to /etc/apk/arch"
			echo "aarch64_generic" >> "$${IPKG_INSTROOT}/etc/apk/arch"
		}
	}
	[ -f "$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list" ] && \
		$${HOST_SED} '\#/\(base\|kmods/.*\|packages\|routing\|telephony\|video\)/packages\.adb$$#!d' "$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list"
}
true
endef

define Package/$(PKG_NAME)
  SECTION:=base
  CATEGORY:=Base system
  TITLE:=iStoreOS files
  MAINTAINER:=jjm2473 <jjm2473@gmail.com>
  HIDDEN:=y
  DEPENDS:=+ferro-base-defaults +luci-theme-zwrt
endef

define Package/$(PKG_NAME)/description
 The iStoreOS branding and LuCI compatibility glue (runtime defaults owned by ferro-base-defaults).
endef

define Package/istoreos-intl
  SECTION:=base
  CATEGORY:=Base system
  TITLE:=iStoreOS intl
  MAINTAINER:=jjm2473 <jjm2473@gmail.com>
  DEPENDS:=$(PKG_NAME)
endef

define Package/istoreos-intl/description
 iStoreOS internationalization.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile/Default

endef
Build/Compile = $(Build/Compile/Default)

define Package/ferro-base-defaults/install
	$(INSTALL_DIR) $(1)/etc/board.d $(1)/etc/config $(1)/etc/crontabs $(1)/etc/dropbear \
		$(1)/etc/hotplug.d/block $(1)/etc/hotplug.d/iface \
		$(1)/etc/init.d $(1)/etc/sysctl.d $(1)/etc/uci-defaults \
		$(1)/lib/preinit $(1)/usr/libexec $(1)/usr/sbin
	$(INSTALL_BIN) ./files/etc/board.d/10_system $(1)/etc/board.d/10_system
	$(INSTALL_CONF) ./files/etc/config/cpufreq $(1)/etc/config/cpufreq
	$(INSTALL_DATA) ./files/etc/crontabs/root $(1)/etc/crontabs/root
	$(INSTALL_DATA) ./files/etc/dropbear/dropbear_failsafe_host_key $(1)/etc/dropbear/dropbear_failsafe_host_key
	$(INSTALL_DATA) ./files/etc/hotplug.d/block/09-blockmount $(1)/etc/hotplug.d/block/09-blockmount
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/19-fw-wan-input $(1)/etc/hotplug.d/iface/19-fw-wan-input
	$(INSTALL_BIN) ./files/etc/init.d/blockmount $(1)/etc/init.d/blockmount
	$(INSTALL_BIN) ./files/etc/init.d/cpufreq $(1)/etc/init.d/cpufreq
	$(INSTALL_BIN) ./files/etc/init.d/debug $(1)/etc/init.d/debug
	$(INSTALL_BIN) ./files/etc/init.d/io_uring $(1)/etc/init.d/io_uring
	$(INSTALL_BIN) ./files/etc/init.d/odhcpd-state $(1)/etc/init.d/odhcpd-state
	$(INSTALL_BIN) ./files/etc/init.d/wan_drop $(1)/etc/init.d/wan_drop
	$(INSTALL_BIN) ./files/etc/init.d/zprintk $(1)/etc/init.d/zprintk
	$(INSTALL_DATA) ./files/etc/sysctl.d/12-nf-conntrack-max.conf $(1)/etc/sysctl.d/12-nf-conntrack-max.conf
	$(INSTALL_DATA) ./files/etc/sysctl.d/30-quic-go-buffer-size.conf $(1)/etc/sysctl.d/30-quic-go-buffer-size.conf
	$(INSTALL_DATA) ./files/etc/uci-defaults/09_istoreos $(1)/etc/uci-defaults/09_istoreos
	$(INSTALL_DATA) ./files/etc/uci-defaults/41_upnp_force $(1)/etc/uci-defaults/41_upnp_force
	$(INSTALL_BIN) ./files/etc/uci-defaults/94-ferro-cpufreq-defaults $(1)/etc/uci-defaults/94-ferro-cpufreq-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/95-ferro-mem-slim $(1)/etc/uci-defaults/95-ferro-mem-slim
	$(INSTALL_BIN) ./files/etc/uci-defaults/99_fullcone_nat_fw4 $(1)/etc/uci-defaults/99_fullcone_nat_fw4
	$(INSTALL_DATA) ./files/lib/preinit/99_11_failsafe_dropbear_quick $(1)/lib/preinit/99_11_failsafe_dropbear_quick
	$(INSTALL_BIN) ./files/usr/libexec/blockmount.sh $(1)/usr/libexec/blockmount.sh
	$(INSTALL_BIN) ./files/usr/libexec/blockphy.sh $(1)/usr/libexec/blockphy.sh
	$(INSTALL_BIN) ./files/usr/sbin/curl $(1)/usr/sbin/curl
endef

# P0-02: istoreos-files installs only legacy branding/LuCI glue; all 24 headless runtime
# files are owned exclusively by ferro-base-defaults (zero file collision).
define Package/$(PKG_NAME)/install
	$(CP) ./files/* $(1)/
	rm -f \
		$(1)/etc/board.d/10_system \
		$(1)/etc/config/cpufreq \
		$(1)/etc/crontabs/root \
		$(1)/etc/dropbear/dropbear_failsafe_host_key \
		$(1)/etc/hotplug.d/block/09-blockmount \
		$(1)/etc/hotplug.d/iface/19-fw-wan-input \
		$(1)/etc/init.d/blockmount \
		$(1)/etc/init.d/cpufreq \
		$(1)/etc/init.d/debug \
		$(1)/etc/init.d/io_uring \
		$(1)/etc/init.d/odhcpd-state \
		$(1)/etc/init.d/wan_drop \
		$(1)/etc/init.d/zprintk \
		$(1)/etc/sysctl.d/12-nf-conntrack-max.conf \
		$(1)/etc/sysctl.d/30-quic-go-buffer-size.conf \
		$(1)/etc/uci-defaults/09_istoreos \
		$(1)/etc/uci-defaults/41_upnp_force \
		$(1)/etc/uci-defaults/94-ferro-cpufreq-defaults \
		$(1)/etc/uci-defaults/95-ferro-mem-slim \
		$(1)/etc/uci-defaults/99_fullcone_nat_fw4 \
		$(1)/lib/preinit/99_11_failsafe_dropbear_quick \
		$(1)/usr/libexec/blockmount.sh \
		$(1)/usr/libexec/blockphy.sh \
		$(1)/usr/sbin/curl
	rmdir $(1)/etc/board.d $(1)/etc/config $(1)/etc/crontabs $(1)/etc/dropbear \
		$(1)/etc/hotplug.d/block $(1)/etc/hotplug.d/iface $(1)/etc/hotplug.d \
		$(1)/etc/sysctl.d $(1)/lib/preinit $(1)/lib \
		$(1)/usr/libexec $(1)/usr/sbin 2>/dev/null || true
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh

HOST_SED="$(subst ${STAGING_DIR_HOST},$${STAGING_DIR_HOST},$(SED))"
HOST_LN="$(subst ${STAGING_DIR_HOST},$${STAGING_DIR_HOST},$(LN))"

[ -n "$${IPKG_INSTROOT}" ] && {
	[ -s "$${IPKG_INSTROOT}/etc/apk/arch" ] && grep -q '^aarch64_' "$${IPKG_INSTROOT}/etc/apk/arch" && {
		grep -Fxq "aarch64_generic" "$${IPKG_INSTROOT}/etc/apk/arch" || {
			echo "add aarch64_generic to /etc/apk/arch"
			echo "aarch64_generic" >> "$${IPKG_INSTROOT}/etc/apk/arch"
		}
	}
	$${HOST_SED} 's,^src/gz istoreos_,src/gz openwrt_,g' -e '/^src\/gz openwrt_\(core\|base\|kmods\|luci\|packages\|routing\|telephony\) /!d' "$${IPKG_INSTROOT}/etc/opkg/distfeeds.conf"
	$${HOST_SED} '\#/\(base\|kmods/.*\|luci\|packages\|routing\|telephony\|video\)/packages\.adb$$#!d' "$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list"

	$${HOST_SED} 's/"192.168.1.1"/"192.168.100.1"/' \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/controller/admin/system.lua" \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/controller/admin/ota.lua" \
		"$${IPKG_INSTROOT}/bin/config_generate"

	$${HOST_SED} "s/'192\\.168\\.1\\.1'/'192.168.100.1'/; s/'openwrt\\.lan'/window.location.host/" "$${IPKG_INSTROOT}/www/luci-static/resources/view/system/flash.js"

	$${HOST_SED} 's/s\.anonymous = true/s\.anonymous = true\ns\.addremove = true/' "$${IPKG_INSTROOT}/usr/lib/lua/luci/model/cbi/hd_idle.lua"

	$${HOST_SED} 's#"/opt"#"/overlay/upper/opt/docker"#' "$${IPKG_INSTROOT}/usr/lib/lua/luci/model/cbi/admin_system/fstab/mount.lua"

	for h in \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/view/themes/argon/header.htm" \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/view/themes/argon_dark/header.htm" \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/view/themes/argon_light/header.htm" \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/view/themes/argon_dark_purple/header.htm" \
		"$${IPKG_INSTROOT}/usr/lib/lua/luci/view/themes/argon_light_green/header.htm"; do
		[ -f "$$h" ] && $${HOST_SED} '/<link rel="shortcut icon" href="<%=media%>\/favicon.ico">/a         <link rel="stylesheet" href="<%=resource%>/easepi/easeicon.css?t=1749538073338">' "$$h"
	done

	rm -f "$${IPKG_INSTROOT}/etc/uci-defaults/luci-argon-config"

}
true

endef

define Package/istoreos-intl/install
	$(CP) ./intl/* $(1)/
endef

$(eval $(call BuildPackage,ferro-base-defaults))
$(eval $(call BuildPackage,istoreos-files))
$(eval $(call BuildPackage,istoreos-intl))
