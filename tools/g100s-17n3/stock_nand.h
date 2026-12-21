/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef G100_STOCK_NAND_H
#define G100_STOCK_NAND_H

#include <stdio.h>

/* Standalone stock helpers must enforce the same 128 KiB PEB allowlist
 * even when invoked without the migration script. Read-only dump/scan
 * and the 512 MiB boards (256 KiB PEB) never need this stock interface. */
static int stock_nand_writable(unsigned int erasesize)
{
	char line[128];
	unsigned int vendor, dev, ext;
	int end = 0, ok = 0;
	FILE *fp;

	if (erasesize != 0x20000)
		return 1;
	fp = fopen("/proc/capability/flashid", "r");
	if (!fp)
		return 0;
	if (fgets(line, sizeof(line), fp) &&
	    sscanf(line, "flashid: %2x,%2x,%2x%n", &vendor, &dev, &ext, &end) == 3 &&
	    (line[end] == ',' || line[end] == '\n' || line[end] == '\r' || !line[end]) &&
	    vendor == 0xef && dev == 0xaa && ext == 0x22)
		ok = 1;
	fclose(fp);
	return ok;
}

#endif
