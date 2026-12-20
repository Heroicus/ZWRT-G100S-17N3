# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI Support for ZTE Dedicated IPTV (Bridge / Pure-fw4 OMCProxy / MSD Hub)
LUCI_DEPENDS:=+luci-base +zte-iptv-runtime +zte-iptv-omcproxy +zte-iptv-msd +zte-core
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-iptv
PKG_VERSION:=2.0.0
PKG_RELEASE:=13
PKG_LICENSE:=GPL-2.0-only

# P0-02: Strip headless IPTV runtime files from LuCI staging root so zte-iptv-runtime
# owns all configs, init/hotplug/udhcpc hooks, CLI symlink, and prerm teardown cleanly.
define Build/Prepare/luci-app-zte-iptv
	rm -f $(PKG_BUILD_DIR)/root/usr/sbin/zte-iptv-ctl \
		$(PKG_BUILD_DIR)/root/etc/config/zte_iptv \
		$(PKG_BUILD_DIR)/root/etc/init.d/zte-iptv \
		$(PKG_BUILD_DIR)/root/etc/hotplug.d/iface/96-zte-iptv \
		$(PKG_BUILD_DIR)/root/etc/hotplug.d/net/96-zte-iptv \
		$(PKG_BUILD_DIR)/root/etc/udhcpc.user.d/50-zte-iptv
	rmdir $(PKG_BUILD_DIR)/root/usr/sbin \
		$(PKG_BUILD_DIR)/root/etc/config \
		$(PKG_BUILD_DIR)/root/etc/init.d \
		$(PKG_BUILD_DIR)/root/etc/hotplug.d/iface \
		$(PKG_BUILD_DIR)/root/etc/hotplug.d/net \
		$(PKG_BUILD_DIR)/root/etc/hotplug.d \
		$(PKG_BUILD_DIR)/root/etc/udhcpc.user.d \
		$(PKG_BUILD_DIR)/root/etc 2>/dev/null || true
endef

include $(TOPDIR)/feeds/luci/luci.mk

define Package/zte-iptv-runtime
  SECTION:=net
  CATEGORY:=Network
  TITLE:=ZTE Dedicated IPTV Headless Runtime (Bridge / OMCProxy / MSD, zero LuCI)
  DEPENDS:=+zte-iptv-omcproxy +zte-iptv-msd +zte-core
  PKGARCH:=all
endef

define Package/zte-iptv-runtime/description
  Headless IPTV execution runtime decoupled from luci-app-zte-iptv: owns /etc/config/zte_iptv,
  /etc/init.d/zte-iptv, iface/net hotplugs, udhcpc hook, /usr/sbin/zte-iptv-ctl, and prerm cleanup.
endef

define Package/zte-iptv-runtime/conffiles
/etc/config/zte_iptv
endef

define Package/zte-iptv-runtime/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" != "1" ]; then
	if [ -x /usr/sbin/zte-iptv-ctl ]; then
		/usr/sbin/zte-iptv-ctl disable-all >/dev/null 2>&1 || true
	fi
fi
exit 0
endef

define Package/zte-iptv-runtime/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d \
		$(1)/etc/hotplug.d/iface $(1)/etc/hotplug.d/net \
		$(1)/etc/udhcpc.user.d $(1)/usr/sbin
	$(INSTALL_CONF) ./root/etc/config/zte_iptv $(1)/etc/config/zte_iptv
	$(INSTALL_BIN) ./root/etc/init.d/zte-iptv $(1)/etc/init.d/zte-iptv
	$(INSTALL_BIN) ./root/etc/hotplug.d/iface/96-zte-iptv $(1)/etc/hotplug.d/iface/96-zte-iptv
	$(INSTALL_BIN) ./root/etc/hotplug.d/net/96-zte-iptv $(1)/etc/hotplug.d/net/96-zte-iptv
	$(INSTALL_BIN) ./root/etc/udhcpc.user.d/50-zte-iptv $(1)/etc/udhcpc.user.d/50-zte-iptv
	$(LN) zte-core $(1)/usr/sbin/zte-iptv-ctl
endef

$(eval $(call BuildPackage,zte-iptv-runtime))

# call BuildPackage - OpenWrt buildroot signature
