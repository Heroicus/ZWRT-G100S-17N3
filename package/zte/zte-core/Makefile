# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=zte-core
PKG_VERSION:=1.3
PKG_RELEASE:=10
PKG_LICENSE:=GPL-2.0-only

PKG_CONFIG_DEPENDS := \
	CONFIG_PACKAGE_zte-pon-tools \
	CONFIG_PACKAGE_zte-fwslot

PKG_FILE_DEPENDS := \
	$(CURDIR)/src \
	$(TOPDIR)/package/zte/sqm-npu-policy/src \
	$(TOPDIR)/package/zte/zte-pon-tools/src \
	$(TOPDIR)/package/zte/zte-fwslot/src

include $(INCLUDE_DIR)/package.mk

define Package/zte-core
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=ZTE ZX279133/ZX279132 unified C11 multi-call control binary
  DEPENDS:=@TARGET_zte_zx279133 +kmod-zte-npu +kmod-zte-fnoffload
endef

define Package/zte-core/description
  Unified C11 multi-call control binary (/usr/sbin/zte-core) driving
  /dev/zx279133-ctl and /dev/zte-pon with per-board Kconfig isolation
  across NPU QoS, WAN topology sync, Smart SQM v5 / ZOAF v2 / MAC telemetry,
  PON ONU stack, SeqLock mmap telemetry, and SR1010 firmware slot tools.
endef

ZTE_CORE_ENABLE_PON := $(if $(CONFIG_PACKAGE_zte-pon-tools),1,0)
ZTE_CORE_ENABLE_FWSLOT := $(if $(CONFIG_PACKAGE_zte-fwslot),1,0)

TARGET_CPPFLAGS += -I$(PKG_BUILD_DIR)/include

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/include/linux \
		$(PKG_BUILD_DIR)/sqm_ext \
		$(PKG_BUILD_DIR)/pon_ext \
		$(PKG_BUILD_DIR)/fwslot_ext
	$(CP) ./src/* $(PKG_BUILD_DIR)/
	$(CP) $(TOPDIR)/package/zte/sqm-npu-policy/src/sqm-npu-autorate.c $(PKG_BUILD_DIR)/sqm_ext/
	$(CP) $(TOPDIR)/package/zte/zte-pon-tools/src/*.c $(PKG_BUILD_DIR)/pon_ext/
	$(CP) $(TOPDIR)/package/zte/zte-pon-tools/src/*.h $(PKG_BUILD_DIR)/pon_ext/
	$(CP) $(TOPDIR)/package/zte/zte-fwslot/src/zte-fwslot.c $(PKG_BUILD_DIR)/fwslot_ext/
	$(CP) $(LINUX_DIR)/include/uapi/linux/zte_npu_ctl.h $(PKG_BUILD_DIR)/include/linux/zte_npu_ctl.h
	$(CP) $(LINUX_DIR)/include/uapi/linux/zte_pon.h $(PKG_BUILD_DIR)/include/linux/zte_pon.h
endef

define Build/Configure
	rm -f $(PKG_BUILD_DIR)/*.o $(PKG_BUILD_DIR)/zte-core
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" \
		LD_CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS)" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		ENABLE_PON="$(ZTE_CORE_ENABLE_PON)" \
		ENABLE_FWSLOT="$(ZTE_CORE_ENABLE_FWSLOT)"
endef

define Package/zte-core/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/zte-core $(1)/usr/sbin/zte-core
	$(LN) ../sbin/zte-core $(1)/usr/libexec/zx279133-wan-ports
endef

$(eval $(call BuildPackage,zte-core))
