# SPDX-License-Identifier: GPL-2.0-only
# Copy this file and the two source subdirectories as documented in the plan.
include $(TOPDIR)/rules.mk

PKG_NAME:=zx279133-voice
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/kernel.mk
include $(INCLUDE_DIR)/package.mk

define KernelPackage/zx279133-tdm
  SUBMENU:=Other modules
  TITLE:=ZX279133 TDM1 isolated digital loopback
  DEPENDS:=@TARGET_zte_zx279133
  FILES:=$(PKG_BUILD_DIR)/zx279133-tdm/zx279133_tdm.ko
endef

define KernelPackage/zx279133-fxs-probe
  SUBMENU:=Other modules
  TITLE:=ZX279133 passive offline SLIC identification
  DEPENDS:=@TARGET_zte_zx279133
  FILES:=$(PKG_BUILD_DIR)/zx279133-fxs-probe/zx279133_fxs_id.ko
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/zx279133-tdm ./src/zx279133-fxs-probe $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/zx279133-tdm" CONFIG_ZX279133_TDM=m modules
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/zx279133-fxs-probe" CONFIG_ZX279133_FXS_PROBE=m modules
endef

# No AUTOLOAD, no firmware payload and no duplicate SSP module.
$(eval $(call KernelPackage,zx279133-tdm))
$(eval $(call KernelPackage,zx279133-fxs-probe))
