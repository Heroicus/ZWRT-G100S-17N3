#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
[ -f /etc/ipsec-gw/enabled ] || exit 0
if ! nft list chain inet fw4 forward 2>/dev/null | head -n 6 | grep -q "skip_ft_xfrm0"; then
	nft insert rule inet fw4 forward iifname "xfrm0" ct state established,related counter accept comment \"skip_ft_xfrm0\"
	nft insert rule inet fw4 forward oifname "xfrm0" ct state established,related counter accept comment \"skip_ft_xfrm0\"
fi
