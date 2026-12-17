# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=ferro-cockpit-static
PKG_VERSION:=4.0.0_pre1
PKG_RELEASE:=3
PKG_LICENSE:=GPL-2.0-only
PKGARCH:=all
COCKPIT_SOURCE:=$(TOPDIR)/package/zte/zte-rs/crates/zwrt-cockpit
PKG_FILE_DEPENDS:=$(COCKPIT_SOURCE)/web $(COCKPIT_SOURCE)/tools/stage_static_cockpit.py $(COCKPIT_SOURCE)/tools/cockpit_asset_inventory.py
PKG_BUILD_DEPENDS:=python3/host

# Use the checked-out commit for both the prepared stamp and exact raw assets.
ifeq ($(DUMP),)
  override FERRO_COCKPIT_SOURCE_COMMIT := $(shell git -C "$(TOPDIR)" rev-parse --verify 'HEAD^{commit}' 2>/dev/null)
  ifeq ($(FERRO_COCKPIT_SOURCE_COMMIT),)
    $(error Ferro Cockpit requires a frozen Git checkout at TOPDIR)
  endif
  PKG_PREPARED_DEPENDS += FERRO_COCKPIT_SOURCE_COMMIT
endif

include $(INCLUDE_DIR)/package.mk

define Package/ferro-cockpit-static
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=FerroOS Cockpit independent static assets
  DEPENDS:=@TARGET_zte_zx279133 +uhttpd
  DEFAULT:=n
endef

define Package/ferro-cockpit-static/description
  Candidate-bound raw Cockpit files for the future native uhttpd handoff.
  Installs one inert uncompressed copy of each web asset and its manifest.
  This package does not enable a listener, authenticate a session or select
  itself in any stock board profile.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
	python3 -B "$(TOPDIR)/package/zte/zte-rs/crates/zwrt-cockpit/tools/stage_static_cockpit.py" \
		--repository "$(TOPDIR)" \
		--source-commit "$(FERRO_COCKPIT_SOURCE_COMMIT)" \
		--output "$(PKG_BUILD_DIR)/stage"
endef

define Package/ferro-cockpit-static/install
	$(INSTALL_DIR) $(1)/usr/share/ferro-cockpit/site
	$(CP) $(PKG_BUILD_DIR)/stage/site/. $(1)/usr/share/ferro-cockpit/site/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/stage/asset-manifest.json $(1)/usr/share/ferro-cockpit/
endef

$(eval $(call BuildPackage,ferro-cockpit-static))
