# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=ferro-ipsec-gw
PKG_VERSION:=1.0.0
PKG_RELEASE:=6
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/ferro-ipsec-gw
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=FerroOS 4.0 Hardware-Accelerated IPsec Split-Tunnel Gateway (ZX279133 SEC + xfrm0)
  DEPENDS:=+strongswan +strongswan-charon +strongswan-swanctl +xfrm +kmod-ipsec +kmod-ipsec4 +kmod-nft-xfrm +nftables-json +ip-full
  PKGARCH:=all
endef

define Package/ferro-ipsec-gw/description
  Generic headless hardware-accelerated IPsec split-tunnel gateway controller
  using strongSwan swanctl, xfrm0 policy routing, and nftables GeoIP/DNS split
  sets. Disabled by default (enabled=0) with zero embedded credentials or private
  endpoints; preserves existing user /etc/ipsec-gw and /etc/swanctl trees across
  sysupgrade.
endef

define Package/ferro-ipsec-gw/conffiles
/etc/config/ipsec_gw
/etc/ipsec-gw/ipsec_gw.nft
/etc/ipsec-gw/fw-hook.sh
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/ferro-ipsec-gw/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/config $(1)/etc/hotplug.d/iface $(1)/etc/uci-defaults
	$(INSTALL_DIR) $(1)/etc/ipsec-gw $(1)/etc/ipsec-gw/dnsmasq.d $(1)/lib/upgrade/keep.d $(1)/usr/share/ferro-ipsec-gw
	$(INSTALL_BIN) ./files/ipsec-gw-ctl $(1)/usr/sbin/ipsec-gw-ctl
	$(INSTALL_BIN) ./files/ipsec-gw-update $(1)/usr/sbin/ipsec-gw-update
	$(INSTALL_BIN) ./files/98-ipsec-gw.hotplug $(1)/etc/hotplug.d/iface/98-ipsec-gw
	$(INSTALL_BIN) ./files/95-ferro-ipsec-gw-dns-compact $(1)/etc/uci-defaults/95-ferro-ipsec-gw-dns-compact
	$(INSTALL_BIN) ./files/fw-hook.sh $(1)/etc/ipsec-gw/fw-hook.sh
	$(INSTALL_DATA) ./files/ipsec_gw.nft $(1)/etc/ipsec-gw/ipsec_gw.nft
	$(INSTALL_DATA) ./files/geoip_cn.nft $(1)/etc/ipsec-gw/geoip_cn.nft
	$(INSTALL_DATA) ./files/geoip6_cn.nft $(1)/etc/ipsec-gw/geoip6_cn.nft
	$(INSTALL_DATA) ./files/cn-domains-compact.list $(1)/usr/share/ferro-ipsec-gw/cn-domains-compact.list
	$(INSTALL_DATA) ./files/ferro-ipsec-gw.keep $(1)/lib/upgrade/keep.d/ferro-ipsec-gw
	$(INSTALL_CONF) ./files/ipsec_gw.config $(1)/etc/config/ipsec_gw
	chmod 0600 $(1)/etc/config/ipsec_gw
endef

$(eval $(call BuildPackage,ferro-ipsec-gw))
