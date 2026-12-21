# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI Support for ZTE ZX279133 Native PON v4.0 (SHM & Precision UI)
LUCI_DEPENDS:=+luci-base +zte-pon-runtime +zte-pon-tools +zte-core +kmod-macvlan
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-pon
PKG_VERSION:=4.0.0
PKG_RELEASE:=16
PKG_LICENSE:=GPL-2.0-only

# P0-02: Strip headless runtime files from LuCI staging root so zte-pon-runtime
# owns all non-UI configs, init scripts, uci-defaults, and CLI symlinks without overlap.
define Build/Prepare/luci-app-zte-pon
	rm -f $(PKG_BUILD_DIR)/root/usr/sbin/zte-pon-mgr \
		$(PKG_BUILD_DIR)/root/etc/config/multidial \
		$(PKG_BUILD_DIR)/root/etc/config/zwrt-olt \
		$(PKG_BUILD_DIR)/root/etc/init.d/zwrt-olt \
		$(PKG_BUILD_DIR)/root/etc/uci-defaults/99-zte-pon-wan-proto
	rmdir $(PKG_BUILD_DIR)/root/usr/sbin \
		$(PKG_BUILD_DIR)/root/etc/config \
		$(PKG_BUILD_DIR)/root/etc/init.d \
		$(PKG_BUILD_DIR)/root/etc/uci-defaults \
		$(PKG_BUILD_DIR)/root/etc 2>/dev/null || true
endef

define Package/luci-app-zte-pon/postinst
chmod 0755 "$${IPKG_INSTROOT}/usr/libexec/rpcd/luci.zte-pon" 2>/dev/null || true
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/ucitrack reload 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

define Package/zte-pon-runtime
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZTE ZX279133 Headless PON Multi-Dial & Mini-OLT Runtime (zero LuCI)
  DEPENDS:=+zte-pon-core +zte-core +kmod-macvlan
  PKGARCH:=all
endef

define Package/zte-pon-runtime/description
  Headless execution runtime decoupled from luci-app-zte-pon: owns /etc/config/multidial,
  /etc/config/zwrt-olt, /etc/init.d/zwrt-olt, /etc/uci-defaults/99-zte-pon-wan-proto,
  and /usr/sbin/zte-pon-mgr without requiring LuCI.
endef

define Package/zte-pon-runtime/conffiles
/etc/config/zwrt-olt
/etc/config/multidial
endef

define Package/zte-pon-runtime/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/usr/sbin
	$(INSTALL_CONF) ./root/etc/config/multidial $(1)/etc/config/multidial
	$(INSTALL_CONF) ./root/etc/config/zwrt-olt $(1)/etc/config/zwrt-olt
	$(INSTALL_BIN) ./root/etc/init.d/zwrt-olt $(1)/etc/init.d/zwrt-olt
	$(INSTALL_BIN) ./root/etc/uci-defaults/99-zte-pon-wan-proto $(1)/etc/uci-defaults/99-zte-pon-wan-proto
	$(LN) zte-core $(1)/usr/sbin/zte-pon-mgr
endef

$(eval $(call BuildPackage,zte-pon-runtime))

# call BuildPackage - OpenWrt buildroot signature
