# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=ZTE FTTR Seamless Roaming (802.11k/v + MLD + FDB)
LUCI_DESCRIPTION:=OEM-aligned 802.11k/11v bidirectional MLD steering, anti-bounce protection, kernel-FDB-verified cross-AP stale STA eviction, and live roaming telemetry
LUCI_DEPENDS:=+luci-base +zte-roam-runtime +usteer
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-roam
PKG_VERSION:=1.0.0
PKG_RELEASE:=5
PKG_LICENSE:=GPL-2.0-only

# P0-02: Strip headless roaming UCI config from LuCI staging root so zte-roam-runtime
# owns /etc/config/zte_roam without requiring LuCI.
define Build/Prepare/luci-app-zte-roam
	rm -f $(PKG_BUILD_DIR)/root/etc/config/zte_roam
	rmdir $(PKG_BUILD_DIR)/root/etc/config \
		$(PKG_BUILD_DIR)/root/etc 2>/dev/null || true
endef

define Package/luci-app-zte-roam/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/ucitrack reload 2>/dev/null
	/etc/init.d/rpcd reload 2>/dev/null
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

define Package/zte-roam-runtime
  SECTION:=net
  CATEGORY:=Network
  TITLE:=ZTE Seamless Roaming Headless Config Runtime (zero LuCI)
  DEPENDS:=+usteer
  PKGARCH:=all
endef

define Package/zte-roam-runtime/description
  Headless roaming UCI config runtime decoupled from luci-app-zte-roam: owns
  /etc/config/zte_roam without requiring LuCI.
endef

define Package/zte-roam-runtime/conffiles
/etc/config/zte_roam
endef

define Package/zte-roam-runtime/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/zte_roam $(1)/etc/config/zte_roam
endef

$(eval $(call BuildPackage,zte-roam-runtime))

# call BuildPackage - OpenWrt buildroot signature
