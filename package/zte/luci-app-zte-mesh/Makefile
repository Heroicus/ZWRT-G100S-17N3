# SPDX-License-Identifier: GPL-2.0-only
# P0-02: UI + LuCI rpcd shim only (headless Mesh daemon owned by zte-meshd; ferro-apid serves FerroOS 4.0 natively).
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for ZWRT Mesh
LUCI_DEPENDS:=+luci-base +rpcd-mod-ucode +zte-meshd
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-mesh
PKG_VERSION:=3.0.0
PKG_RELEASE:=11
PKG_LICENSE:=GPL-2.0-only

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
