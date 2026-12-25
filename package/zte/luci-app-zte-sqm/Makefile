# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=智能流量管理
LUCI_DESCRIPTION:=按设备查看应用流量、使用时长和定时上网策略
LUCI_DEPENDS:=@TARGET_zte_zx279133 +luci-base +zte-sqm-runtime +zte-wifi7-runtime +sqm-npu-policy +zte-core
PKG_VERSION:=3.3.1
PKG_RELEASE:=22
PKG_LICENSE:=GPL-2.0-only

# P0-02: Strip headless SQM/Wi-Fi 7 CLI symlinks & sysupgrade keep.d from LuCI staging root
# so zte-sqm-runtime and zte-wifi7-runtime own all non-UI execution files without overlap.
define Build/Prepare/luci-app-zte-sqm
	rm -f $(PKG_BUILD_DIR)/root/usr/sbin/zte-npu-status \
		$(PKG_BUILD_DIR)/root/usr/sbin/zte-mru \
		$(PKG_BUILD_DIR)/root/usr/sbin/zte-wifi7 \
		$(PKG_BUILD_DIR)/root/lib/upgrade/keep.d/zte-wifi7
	rmdir $(PKG_BUILD_DIR)/root/usr/sbin \
		$(PKG_BUILD_DIR)/root/lib/upgrade/keep.d \
		$(PKG_BUILD_DIR)/root/lib/upgrade \
		$(PKG_BUILD_DIR)/root/lib 2>/dev/null || true
endef

define Package/luci-app-zte-sqm/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/ucitrack reload 2>/dev/null
	/etc/init.d/rpcd reload 2>/dev/null
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

define Package/zte-sqm-runtime
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZTE ZX279133 Headless SQM & NPU Status Runtime (zero LuCI)
  DEPENDS:=@TARGET_zte_zx279133 +sqm-npu-policy +zte-core
  PKGARCH:=all
endef

define Package/zte-sqm-runtime/description
  Headless SQM/NPU CLI runtime decoupled from luci-app-zte-sqm: owns /usr/sbin/zte-npu-status
  symlink to zte-core without requiring LuCI.
endef

define Package/zte-sqm-runtime/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(LN) zte-core $(1)/usr/sbin/zte-npu-status
endef

define Package/zte-wifi7-runtime
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZTE ZX279133 Headless Wi-Fi 7 MLO/MRU Runtime & Sysupgrade Keep (zero LuCI)
  DEPENDS:=@TARGET_zte_zx279133 +zte-core
  PKGARCH:=all
endef

define Package/zte-wifi7-runtime/description
  Headless Wi-Fi 7 MLO/MRU runtime decoupled from luci-app-zte-sqm: owns /usr/sbin/zte-mru,
  /usr/sbin/zte-wifi7, and /lib/upgrade/keep.d/zte-wifi7 without requiring LuCI.
endef

define Package/zte-wifi7-runtime/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/lib/upgrade/keep.d
	$(LN) zte-core $(1)/usr/sbin/zte-mru
	$(LN) zte-core $(1)/usr/sbin/zte-wifi7
	$(INSTALL_DATA) ./root/lib/upgrade/keep.d/zte-wifi7 $(1)/lib/upgrade/keep.d/zte-wifi7
endef

$(eval $(call BuildPackage,zte-sqm-runtime))
$(eval $(call BuildPackage,zte-wifi7-runtime))

# call BuildPackage - OpenWrt buildroot signature
