# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=ferro-web
PKG_VERSION:=4.0.1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(CURDIR)/index.html $(CURDIR)/src $(CURDIR)/scripts $(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/ferro-web
  SECTION:=net
  CATEGORY:=Network
  TITLE:=FerroOS 4.0 Iron-Core Workbench Static Web Assets
  DEPENDS:=+uhttpd
  PKGARCH:=all
endef

define Package/ferro-web/description
  FerroOS 4.0 decoupled zero-dependency ES2022 web workbench (Ferro Cockpit)
  with pre-compressed gzip assets installed directly to /www/ferro for uhttpd
  static delivery and HTTP-over-UDS API proxying. Zero LuCI runtime dependency.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/dist
endef

define Build/Compile
	if command -v node >/dev/null 2>&1; then \
		node $(CURDIR)/scripts/build.mjs --out $(PKG_BUILD_DIR)/dist; \
	elif [ -d "$(CURDIR)/dist" ] && [ -f "$(CURDIR)/dist/index.html" ]; then \
		$(CP) $(CURDIR)/dist/. $(PKG_BUILD_DIR)/dist/; \
	else \
		$(CP) $(CURDIR)/index.html $(PKG_BUILD_DIR)/dist/; \
		$(CP) $(CURDIR)/src/. $(PKG_BUILD_DIR)/dist/; \
	fi
endef

define Package/ferro-web/install
	$(INSTALL_DIR) $(1)/www $(1)/www/ferro
	$(INSTALL_DATA) ./files/www-root-index.html $(1)/www/index.html
	$(CP) $(PKG_BUILD_DIR)/dist/. $(1)/www/ferro/
	$(INSTALL_DIR) $(1)/www/ferro/help
	$(INSTALL_DATA) $(CURDIR)/files/wizard-help.json $(1)/www/ferro/help/wizard-help.json
	rm -f $(1)/www/ferro/build-manifest.json
endef

$(eval $(call BuildPackage,ferro-web))
