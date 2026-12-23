# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

BOARD:=zte
BOARDNAME:=ZTE SoCs
SUBTARGETS:=zx279133
FEATURES:=dt gpio ramdisk cpiogz squashfs usb nand pci pcie
KERNEL_PATCHVER:=7.3
# mt7996e imports the paired per-link WOE API and PS handoff epoch helpers
# from npu.ko; zx279201.ko enforces the FPP GPON 0x030400 laser-safety
# interlock; v1.4.4 adds BCM-NAT fullcone IPv4 UDP flowtable offload
# coexistence (984) on top of v1.4.3 (767/768/USB hardening); v2.0.0 bumps
# to r11 with 259/769/770 kernel fixes cleanly separated from v1.5.0 (-r10).
# v2.0.1 refreshes the complete kernel/kmod ABI (offload, thermal and crypto).
# v2.1.0 adds 775 WOE reorder lock/BA hardening and 765 Mini-OLT UX3326 fixes.
# v2.1.1 adds 776 sw flowtable direct-xmit encap accounting and 766 FTTR hardening.
# v2.2.0 hardens 765 TOP CRM ioctl write-block and adds 777 explicit-only Wi-Fi WMM QoS gate.
# v2.2.1 adds 778 MLD retire diagnostics/rearm and 765 readback-failure hardening.
# v2.3.0 adds the G100P-17N6 device trees and port mapping (779).
# v3.0.0 rebases onto upstream ZFP V4.0 (735..738/740, O(1) zcam, native mcast,
# #228/#266) with consolidated G100S/17N6/FTTR/MLO/TCF/PS/Dual-WAN patches (742..749).
# v3.3.1 adds CO-RE eBPF/BTF/kprobes and signed feed kmods (sched-bpf, netlink-diag, xdp-sockets-diag).
# v4.0.1 adds 759 zx279133 HW Wi-Fi BA reorder window alignment & read-only reorder debugfs (#371/#373).
# v4.0.6 adds upstream 260 PHY/mt76/mac80211 hardening & 757 FTTR Width-1 SDT 0x0c + pure-L2 keepalive (Issue #33).
# v4.2.1 bumps Linux 7.3.8 -> 7.3.10, adds software-only kernel tunnel flowtable offload (14f245b501/2fcd4bdb1d) & zmesh r7/r4.
# v4.3: Phase 1 memory optimization (IPsec bpool reclaim fix, no BTF_MODULES, NR_CPUS=4, no NUMA, on-demand CIFS/NETFS/NTFS3, LZ4 ZRAM default).
# v4.6.2: 760 MLO/WOE throughput opt (IDM lock coalesce, 23 MLD vports, MBB in-place skip topology_reset, lazy CPU_DMAD_RD) & 17N6 dedicated EEPROM DTS.
LINUX_RELEASE:=31

DEVICE_TYPE:=basic

define Target/Description
	Build images for the ZTE ZX279133 SoC family (routers and XGPON/10G-EPON ONUs).
endef

include $(INCLUDE_DIR)/target.mk
include $(TOPDIR)/target/linux/zte/sr1010.mk

ifneq ($(DUMP),1)
  ifneq ($(call qstrip,$(CONFIG_EXTERNAL_KERNEL_TREE))$(call qstrip,$(CONFIG_KERNEL_GIT_CLONE_URI)),)
    $(error The ZTE target uses its Linux 7.3 patch series. Clear CONFIG_EXTERNAL_KERNEL_TREE and CONFIG_KERNEL_GIT_CLONE_URI)
  endif
endif

KERNEL_FILE_DEPENDS += $(SR1010_FIRMWARE_DIR)/zx279133-npu.bin

define Kernel/Prepare
	$(call Kernel/Prepare/Default)
	$(INSTALL_DIR) $(LINUX_DIR)/firmware/zte/zx279133
	$(CP) $(SR1010_FIRMWARE_DIR)/zx279133-npu.bin \
		$(LINUX_DIR)/firmware/zte/zx279133/mcode_intel.bin
endef

$(eval $(call BuildTarget))
