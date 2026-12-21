# SPDX-License-Identifier: GPL-2.0-only
# P0-02: UI + LuCI rpcd shim only (headless OLT runtime owned by zte-fttrd/zwrt-olt & zte-pon-runtime; ferro-apid serves FerroOS 4.0 natively).
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI 25.12 Support for ZTE ZX279201 FTTR Downlink & Optical Topology
LUCI_DEPENDS:=@TARGET_zte +luci-base +rpcd-mod-ucode +zte-fttrd +zte-pon-runtime
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-fttr
PKG_VERSION:=1.0.0
PKG_RELEASE:=6
PKG_LICENSE:=GPL-2.0-only

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
