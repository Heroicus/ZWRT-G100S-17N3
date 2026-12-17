# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=ferro4-rpc
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/ferro4-rpc
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Authenticated FerroOS management reads
  DEPENDS:=+rpcd +ubus +jsonfilter
endef

define Package/ferro4-rpc/description
 A small RPC object exposing fixed, read-only device observations. Access must
 be explicitly assigned by the existing rpcd session administrator.
endef

define Build/Compile
endef

define Package/ferro4-rpc/install
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd $(1)/usr/share/rpcd/acl.d
	$(INSTALL_BIN) ./files/ferro4 $(1)/usr/libexec/rpcd/ferro4
	$(INSTALL_DATA) ./files/ferro4.json $(1)/usr/share/rpcd/acl.d/ferro4.json
endef

$(eval $(call BuildPackage,ferro4-rpc))
