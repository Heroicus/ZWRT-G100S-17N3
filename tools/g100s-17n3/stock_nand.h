/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef G100_STOCK_NAND_H
#define G100_STOCK_NAND_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* HYF2GQ4UTACAE writes stay opt-in even for the strict helpers, so a stray
 * invocation on a stock device cannot touch flash until G100P_HYF_WRITE=1
 * is exported by the validated migration flow. */
static int stock_hyf_write_enabled(void)
{
	const char *env = getenv("G100P_HYF_WRITE");
	char line[128];
	FILE *fp;
	int ok = 0;

	if (!env || strcmp(env, "1"))
		return 0;
	fp = fopen("/proc/capability/flashtype", "r");
	if (!fp)
		return 0;
	if (fgets(line, sizeof(line), fp) && strstr(line, "HYF2GQ4UTACAE"))
		ok = 1;
	fclose(fp);
	return ok;
}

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
	    (line[end] == ',' || line[end] == '\n' || line[end] == '\r' || !line[end])) {
		if (vendor == 0xef && dev == 0xaa && ext == 0x22)
			ok = 1;
		else if (vendor == 0x01 && dev == 0x25 && ext == 0x01 &&
			 stock_hyf_write_enabled())
			ok = 1;
	}
	fclose(fp);
	return ok;
}

#endif
