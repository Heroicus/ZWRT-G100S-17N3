# SPDX-License-Identifier: GPL-2.0-only

define Package/base-files/postinst
#!/bin/sh

HOST_SED="$(subst ${STAGING_DIR_HOST},$${STAGING_DIR_HOST},$(SED))"

[ -n "$${IPKG_INSTROOT}" ] && [ -f "$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list" ] && {
	$${HOST_SED} '/\/targets\/zte\/zx279133\//d' \
		"$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list"
}
true

endef

define Package/base-files/install-target
	if [ -f "$(TOPDIR)/package/firmware/zte/flies/zx279133-npu.bin" ]; then \
		$(INSTALL_DIR) $(1)/etc/firmware/zte/zx279133 $(1)/lib/upgrade/keep.d; \
		$(INSTALL_DATA) $(TOPDIR)/package/firmware/zte/flies/zx279133-npu.bin \
			$(1)/etc/firmware/zte/zx279133/mcode_intel.bin; \
		printf '%s\n' '/etc/firmware/zte/zx279133/mcode_intel.bin' \
			> $(1)/lib/upgrade/keep.d/zte-npu-firmware; \
	fi
endef
