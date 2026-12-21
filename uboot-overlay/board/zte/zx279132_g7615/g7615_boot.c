// SPDX-License-Identifier: GPL-2.0+
/*
 * ZTE ZXHN G7615 V1 (ZX279132) Direct-Boot Engine (M6)
 *
 * - Captures & SHA-256-verifies ZX279132 EL3 PSCI 0.2 + GICv3 + 4-core BootROM
 *   wakeup runtime (11,984 B @ 0x88060f50 -> on-chip SRAM 0x00200000)
 * - Validates self-verifying G76B Boot Bundles (CRC32 + full-payload SHA-256 + DTB magic)
 * - Decompresses Image.gz -> 0x80200000, copies DTB -> 0x83f00000, stops NPU/Ethernet,
 *   disables caches/MMU, executes SRAM PSCI init (waking CPU1..3), and transitions
 *   EL3 -> EL2 directly into Linux 7.3.4 without stock 4.19 or kexec!
 */

#include <command.h>
#include <cpu_func.h>
#include <errno.h>
#include <gzip.h>
#include <net.h>
#include <stdio.h>
#include <time.h>
#include <vsprintf.h>
#include <asm/io.h>
#include <linux/delay.h>
#include <linux/string.h>
#include <linux/libfdt.h>
#ifdef CONFIG_LZMA
#include <lzma/LzmaTools.h>
#endif
#include <u-boot/crc.h>
#include <u-boot/sha256.h>
#include "g7615_boot.h"
#include "g7615_spinand.h"

#define ZX279132_STOCK_PSCI_SRC		0x88060f50UL
#define ZX279132_PSCI_SRAM_DST		0x00200000UL
#define ZX279132_PSCI_SIZE		0x2ed0U		/* 11,984 B */

/* Verified SHA-256 whitelist of stock G7615 V1 ZX279132 EL3 PSCI SRAM runtimes */
static const u8 g_psci_expected_shas[][SHA256_SUM_LEN] = {
	/* 2023-v1: CT V2.0.0P1N50 / CU V2.0.5P1N11 / U02 V2.0.0P1N24 */
	{
		0x65, 0xc8, 0xda, 0x73, 0x96, 0xfb, 0x9f, 0x88,
		0xdb, 0x3f, 0x68, 0x46, 0xe4, 0x96, 0x50, 0xce,
		0x3c, 0x65, 0x85, 0x73, 0x7e, 0x88, 0x1f, 0x44,
		0x72, 0xc4, 0x67, 0x01, 0x07, 0x99, 0x8e, 0x66,
	},
	/* 2024-v2: CU V2.0.5P1N14 (Aug 21 2024, adds MPIDR spinlock on core-count) */
	{
		0xee, 0x87, 0x1d, 0x3c, 0xb9, 0x8c, 0x62, 0x4e,
		0x71, 0xd0, 0xc5, 0xec, 0x72, 0x28, 0x2a, 0x40,
		0xbc, 0x42, 0xed, 0xdd, 0x2c, 0x97, 0xa5, 0xdb,
		0x7d, 0x3d, 0xa4, 0xb4, 0x9b, 0xe8, 0xda, 0xae,
	},
};

static u8 g_psci_backup[ZX279132_PSCI_SIZE] __aligned(64);
static bool g_psci_ready;
static char g_psci_sha_hex[65];

static void bytes_to_hex(const u8 *in, size_t n, char *out)
{
	static const char hx[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) {
		out[i * 2] = hx[in[i] >> 4];
		out[i * 2 + 1] = hx[in[i] & 0xf];
	}
	out[n * 2] = '\0';
}

#define ZX279132_PSCI_SCAN_START	0x00050000U
#define ZX279132_PSCI_SCAN_END		0x00078000U

/* First 16 bytes of verified ZX279132 EL3 PSCI runtime (entry prologue) */
static const u8 g_psci_prologue[16] = {
	0xff, 0x03, 0x04, 0xd1, 0xe0, 0x07, 0x00, 0xa9,
	0xe2, 0x0f, 0x01, 0xa9, 0xe4, 0x17, 0x02, 0xa9,
};

/* Known Stage 2 PSCI offsets across G7615 V1 / HX5-FM1Pro firmware builds */
static const u32 g_psci_known_offs[] = {
	0x00061750U,	/* CT V2.0.0P1N50 */
	0x00061570U,	/* CU V2.0.5P1N11 */
	0x000616b0U,	/* U02 V2.0.0P1N24 */
	0x00061610U,	/* CU V2.0.5P1N14 (Aug 2024) */
	0x000615b0U,	/* CMDC HX5-FM1Pro V2.0.0P1N5 (Feb 2025) */
};

static bool g7615_psci_try_offset(u32 start_off)
{
	u8 page_buf[G7615_NAND_PAGE_SIZE];
	u8 digest[SHA256_SUM_LEN];
	u32 off = start_off;
	u32 got = 0;

	while (got < ZX279132_PSCI_SIZE) {
		u32 page = off / G7615_NAND_PAGE_SIZE;
		u32 p_off = off % G7615_NAND_PAGE_SIZE;
		u32 chunk = G7615_NAND_PAGE_SIZE - p_off;
		u8 ecc_sts = 0;

		if (chunk > ZX279132_PSCI_SIZE - got)
			chunk = ZX279132_PSCI_SIZE - got;
		if (g7615_nand_read_page(page, page_buf, 0, G7615_NAND_PAGE_SIZE, &ecc_sts) ||
		    ecc_sts == 2)
			return false;
		memcpy(g_psci_backup + got, page_buf + p_off, chunk);
		off += chunk;
		got += chunk;
	}

	sha256_csum_wd(g_psci_backup, ZX279132_PSCI_SIZE, digest, CHUNKSZ_SHA256);
	bytes_to_hex(digest, SHA256_SUM_LEN, g_psci_sha_hex);
	for (size_t k = 0; k < ARRAY_SIZE(g_psci_expected_shas); k++) {
		if (memcmp(digest, g_psci_expected_shas[k], SHA256_SUM_LEN) == 0) {
			g_psci_ready = true;
			printf("PSCI SRAM runtime: VERIFIED (%u B from Flash 0x%08x, sha256=%.16s...)\n",
			       ZX279132_PSCI_SIZE, start_off, g_psci_sha_hex);
			return true;
		}
	}
	return false;
}

void g7615_psci_capture(void)
{
	u8 win[16 + G7615_NAND_PAGE_SIZE];
	u32 page_start = ZX279132_PSCI_SCAN_START / G7615_NAND_PAGE_SIZE;
	u32 page_end = ZX279132_PSCI_SCAN_END / G7615_NAND_PAGE_SIZE;
	u32 i, page;
	bool has_prev = false;

	g_psci_ready = false;
	g_psci_sha_hex[0] = '\0';

	/* Fast path: probe known firmware offsets first */
	for (i = 0; i < ARRAY_SIZE(g_psci_known_offs); i++) {
		if (g7615_psci_try_offset(g_psci_known_offs[i]))
			return;
	}

	/* Universal fallback: 4-byte aligned page-by-page scan with 16B overlap */
	for (page = page_start; page < page_end; page++) {
		u8 ecc_sts = 0;
		u32 scan_from, scan_to, pos;

		if ((page & 7U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_read_page(page, win + 16, 0, G7615_NAND_PAGE_SIZE, &ecc_sts) ||
		    ecc_sts == 2) {
			has_prev = false;
			continue;
		}
		scan_from = has_prev ? 4U : 16U;
		scan_to = G7615_NAND_PAGE_SIZE; /* inclusive of 16B tail starting at <=2048 */
		for (pos = scan_from; pos <= scan_to; pos += 4U) {
			if (memcmp(win + pos, g_psci_prologue, sizeof(g_psci_prologue)) == 0) {
				u32 cand_off = page * G7615_NAND_PAGE_SIZE + pos - 16U;

				if (g7615_psci_try_offset(cand_off))
					return;
			}
		}
		memcpy(win, win + G7615_NAND_PAGE_SIZE, 16);
		has_prev = true;
	}

	printf("PSCI SRAM runtime: NOT FOUND in [0x%08x..0x%08x) -> direct-boot disabled\n",
	       ZX279132_PSCI_SCAN_START, ZX279132_PSCI_SCAN_END);
}

bool g7615_psci_is_ready(void)
{
	return g_psci_ready;
}

const char *g7615_psci_sha256_str(void)
{
	return g_psci_sha_hex;
}


/* ==================== Universal Multi-Format Image Engine (M6.13) ==================== */
#define G7615_FDT_MAGIC_BE	0xd00dfeedU
#define G7615_ZXBOOT_MAGIC	0x99999999U
#define G7615_UIMAGE_MAGIC_BE	0x27051956U
#define G7615_ARM64_IMG_MAGIC	0x644d5241U /* "ARMd" at +0x38 */

struct g7615_parsed_boot {
	const char *kind;	/* "FIT", "ZXBOOT", "UIMAGE" */
	const u8 *k_data;
	u32 k_len;
	const char *k_comp;	/* "none", "gzip", "lzma" */
	const u8 *fdt_data;
	u32 fdt_len;
	const u8 *rd_data;
	u32 rd_len;
	u32 total_len;
	char desc[64];
};

static void sanitize_desc(char *dst, const char *src, size_t dst_sz)
{
	size_t i = 0;

	if (!dst || dst_sz == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	for (; src[i] && i + 1 < dst_sz; i++) {
		unsigned char ch = (unsigned char)src[i];
		dst[i] = (ch >= 0x20 && ch <= 0x7e && ch != '"' && ch != '\\') ? (char)ch : '_';
	}
	dst[i] = '\0';
}

static inline u32 rd_be32_u(const u8 *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static inline u64 rd_be64_u(const u8 *p)
{
	return ((u64)rd_be32_u(p) << 32) | (u64)rd_be32_u(p + 4);
}

static inline u16 rd_be16_u(const u8 *p)
{
	return (u16)(((u16)p[0] << 8) | (u16)p[1]);
}

static bool fit_verify_node_hashes(const void *fit, int img_node, const u8 *data, u32 len, const char **err_out)
{
	int sub;

	for (sub = fdt_first_subnode(fit, img_node); sub >= 0; sub = fdt_next_subnode(fit, sub)) {
		const char *name = fdt_get_name(fit, sub, NULL);
		const char *algo;
		const u8 *val;
		int vlen = 0;

		if (!name || strncmp(name, "hash", 4) != 0)
			continue;
		algo = fdt_getprop(fit, sub, "algo", NULL);
		val = fdt_getprop(fit, sub, "value", &vlen);
		if (!algo || !val || vlen <= 0)
			continue;
		if (!strcmp(algo, "crc32") && vlen == 4) {
			u32 calc = crc32(0, data, len);
			if (calc != rd_be32_u(val)) {
				if (err_out) *err_out = "fit-crc32-mismatch";
				return false;
			}
		} else if (!strcmp(algo, "sha256") && vlen == SHA256_SUM_LEN) {
			u8 digest[SHA256_SUM_LEN];
			g7615_wdt_kick();
			sha256_csum_wd(data, len, digest, CHUNKSZ_SHA256);
			if (memcmp(digest, val, SHA256_SUM_LEN) != 0) {
				if (err_out) *err_out = "fit-sha256-mismatch";
				return false;
			}
		}
	}
	return true;
}

static int fit_find_image_by_type(const void *fit, int imgs_node, const char *want_type)
{
	int sub;

	for (sub = fdt_first_subnode(fit, imgs_node); sub >= 0; sub = fdt_next_subnode(fit, sub)) {
		const char *t = fdt_getprop(fit, sub, "type", NULL);
		if (!t)
			continue;
		if (!strcmp(t, want_type) ||
		    (!strcmp(want_type, "kernel") && !strcmp(t, "kernel_noload")))
			return sub;
	}
	return -FDT_ERR_NOTFOUND;
}

static bool fit_get_img_data(const u8 *fit, u32 buf_len, int node,
			     const u8 **out_ptr, u32 *out_len, u32 *max_end)
{
	int len = 0;
	const u8 *p = fdt_getprop(fit, node, "data", &len);

	if (p && len > 0) {
		*out_ptr = p;
		*out_len = (u32)len;
		return true;
	}
	/* Support mkimage -E external-data FIT (data-position or data-offset + data-size) */
	const fdt32_t *dsz_p = fdt_getprop(fit, node, "data-size", &len);
	if (!dsz_p || len != 4)
		return false;
	u32 dsz = fdt32_to_cpu(*dsz_p);
	u32 off = 0;
	const fdt32_t *pos_p = fdt_getprop(fit, node, "data-position", &len);
	if (pos_p && len == 4) {
		off = fdt32_to_cpu(*pos_p);
	} else {
		const fdt32_t *doff_p = fdt_getprop(fit, node, "data-offset", &len);
		if (!doff_p || len != 4)
			return false;
		off = ALIGN(fdt_totalsize(fit), 4) + fdt32_to_cpu(*doff_p);
	}
	if (dsz == 0 || (u64)off + dsz > buf_len)
		return false;
	if (max_end && off + dsz > *max_end)
		*max_end = off + dsz;
	*out_ptr = fit + off;
	*out_len = dsz;
	return true;
}

static u32 fit_total_span(const u8 *fit, u32 avail_len)
{
	u32 tot, max_end;
	int imgs, sub;

	if (avail_len < 64 || fdt_check_header(fit) != 0)
		return 0;
	tot = fdt_totalsize(fit);
	if (tot < 64 || tot > avail_len)
		return tot;
	max_end = tot;
	imgs = fdt_path_offset(fit, "/images");
	if (imgs < 0)
		return tot;
	for (sub = fdt_first_subnode(fit, imgs); sub >= 0; sub = fdt_next_subnode(fit, sub)) {
		int l1 = 0, l2 = 0;
		const fdt32_t *dsz = fdt_getprop(fit, sub, "data-size", &l1);
		if (!dsz || l1 != 4)
			continue;
		const fdt32_t *pos = fdt_getprop(fit, sub, "data-position", &l2);
		u32 off = 0;
		if (pos && l2 == 4) {
			off = fdt32_to_cpu(*pos);
		} else {
			const fdt32_t *doff = fdt_getprop(fit, sub, "data-offset", &l2);
			if (!doff || l2 != 4)
				continue;
			off = ALIGN(tot, 4) + fdt32_to_cpu(*doff);
		}
		u64 end = (u64)off + (u64)fdt32_to_cpu(*dsz);
		if (end <= G7615_FLASH_STAGE_MAX && (u32)end > max_end)
			max_end = (u32)end;
	}
	return max_end;
}

static bool g7615_parse_fit(const u8 *buf, u32 buf_len, bool verify_hash,
			    struct g7615_parsed_boot *pb, const char **err_out)
{
	u32 tot, max_end;
	int imgs_node, cfg_node, k_node = -1, f_node = -1, r_node = -1;
	const char *k_name = NULL, *f_name = NULL, *r_name = NULL;
	const char *comp = NULL, *desc = NULL;

	memset(pb, 0, sizeof(*pb));
	if (buf_len < 64 || rd_be32_u(buf) != G7615_FDT_MAGIC_BE) {
		if (err_out) *err_out = "not-fit";
		return false;
	}
	if (fdt_check_header(buf) != 0) {
		if (err_out) *err_out = "bad-fdt-hdr";
		return false;
	}
	tot = fdt_totalsize(buf);
	if (tot < 64 || tot > buf_len) {
		if (err_out) *err_out = "truncated-fit";
		return false;
	}
	max_end = tot;
	imgs_node = fdt_path_offset(buf, "/images");
	if (imgs_node < 0) {
		if (err_out) *err_out = "no-fit-images-node";
		return false;
	}

	/* Resolve default configuration if present */
	cfg_node = fdt_path_offset(buf, "/configurations");
	if (cfg_node >= 0) {
		const char *def_cfg = fdt_getprop(buf, cfg_node, "default", NULL);
		int csub = -1;

		if (def_cfg && def_cfg[0])
			csub = fdt_subnode_offset(buf, cfg_node, def_cfg);
		if (csub < 0)
			csub = fdt_first_subnode(buf, cfg_node);
		if (csub >= 0) {
			k_name = fdt_getprop(buf, csub, "kernel", NULL);
			f_name = fdt_getprop(buf, csub, "fdt", NULL);
			r_name = fdt_getprop(buf, csub, "ramdisk", NULL);
		}
	}

	if (k_name && k_name[0])
		k_node = fdt_subnode_offset(buf, imgs_node, k_name);
	if (k_node < 0)
		k_node = fit_find_image_by_type(buf, imgs_node, "kernel");
	if (k_node < 0) {
		if (err_out) *err_out = "fit-no-kernel";
		return false;
	}

	if (f_name && f_name[0])
		f_node = fdt_subnode_offset(buf, imgs_node, f_name);
	if (f_node < 0)
		f_node = fit_find_image_by_type(buf, imgs_node, "flat_dt");
	if (f_node < 0) {
		if (err_out) *err_out = "fit-no-fdt";
		return false;
	}

	if (r_name && r_name[0])
		r_node = fdt_subnode_offset(buf, imgs_node, r_name);

	if (!fit_get_img_data(buf, buf_len, k_node, &pb->k_data, &pb->k_len, &max_end)) {
		if (err_out) *err_out = "fit-empty-kernel";
		return false;
	}
	comp = fdt_getprop(buf, k_node, "compression", NULL);
	pb->k_comp = (comp && comp[0]) ? comp : "none";
	if (strcmp(pb->k_comp, "none") != 0 && strcmp(pb->k_comp, "gzip") != 0
#ifdef CONFIG_LZMA
	    && strcmp(pb->k_comp, "lzma") != 0
#endif
	   ) {
		if (err_out) *err_out = "fit-unsupported-comp";
		return false;
	}

	if (!fit_get_img_data(buf, buf_len, f_node, &pb->fdt_data, &pb->fdt_len, &max_end) ||
	    pb->fdt_len < 64 || pb->fdt_len > G7615_DTB_MAX_SIZE ||
	    fdt_check_header(pb->fdt_data) != 0 ||
	    fdt_totalsize(pb->fdt_data) > pb->fdt_len) {
		if (err_out) *err_out = "fit-bad-fdt";
		return false;
	}

	if (r_node >= 0) {
		if (fit_get_img_data(buf, buf_len, r_node, &pb->rd_data, &pb->rd_len, &max_end)) {
			if (pb->rd_len > G7615_RAMDISK_MAX_SIZE) {
				if (err_out) *err_out = "fit-ramdisk-too-large";
				return false;
			}
		}
	}

	if (verify_hash) {
		if (!fit_verify_node_hashes(buf, k_node, pb->k_data, pb->k_len, err_out))
			return false;
		if (!fit_verify_node_hashes(buf, f_node, pb->fdt_data, pb->fdt_len, err_out))
			return false;
		if (r_node >= 0 && pb->rd_data && pb->rd_len > 0 &&
		    !fit_verify_node_hashes(buf, r_node, pb->rd_data, pb->rd_len, err_out))
			return false;
	}

	{
		int dlen = 0;
		desc = fdt_getprop(buf, 0, "description", &dlen);
		if (!desc || dlen <= 0 || !desc[0])
			desc = fdt_getprop(buf, k_node, "description", &dlen);
		if (!desc || dlen <= 0 || !desc[0] || desc[dlen - 1] != '\0')
			desc = "Standard FIT Image";
		sanitize_desc(pb->desc, desc, sizeof(pb->desc));
	}
	pb->kind = "FIT";
	pb->total_len = max_end;
	return true;
}

static bool g7615_parse_zxboot(const u8 *buf, u32 buf_len, bool verify_hash,
			       struct g7615_parsed_boot *pb, const char **err_out)
{
	u32 off, max_scan;

	if (buf_len < 0x280 || rd_be32_u(buf) != G7615_ZXBOOT_MAGIC)
		return false;
	/* Standard ZTE zxboot / zte-onu-mkfw puts FIT right at 0x240 */
	if (g7615_parse_fit(buf + 0x240, buf_len - 0x240, verify_hash, pb, err_out)) {
		pb->kind = "ZXBOOT";
		pb->total_len = 0x240 + pb->total_len;
		return true;
	}
	max_scan = (buf_len < 0x1000) ? buf_len : 0x1000;
	for (off = 0x40; off + 64 <= max_scan; off += 4) {
		if (rd_be32_u(buf + off) == G7615_FDT_MAGIC_BE &&
		    g7615_parse_fit(buf + off, buf_len - off, verify_hash, pb, err_out)) {
			pb->kind = "ZXBOOT";
			pb->total_len = off + pb->total_len;
			return true;
		}
	}
	if (err_out) *err_out = "zxboot-no-fit";
	return false;
}

static bool g7615_parse_legacy_uimage(const u8 *buf, u32 buf_len, bool verify_hash,
				      struct g7615_parsed_boot *pb, const char **err_out)
{
	u32 dsize, hcrc, dcrc, end_off, scan_end, off;
	u8 arch, type, comp, hdr[64];

	memset(pb, 0, sizeof(*pb));
	if (buf_len < 128 || rd_be32_u(buf) != G7615_UIMAGE_MAGIC_BE)
		return false;
	hcrc = rd_be32_u(buf + 4);
	dsize = rd_be32_u(buf + 12);
	dcrc = rd_be32_u(buf + 24);
	arch = buf[29];
	type = buf[30];
	comp = buf[31];
	if (arch != 22 || (type != 2 && type != 1) || dsize == 0 || (u64)64 + dsize > buf_len) {
		if (err_out) *err_out = "bad-uimage-hdr";
		return false;
	}
	memcpy(hdr, buf, 64);
	memset(hdr + 4, 0, 4);
	if (crc32(0, hdr, 64) != hcrc) {
		if (err_out) *err_out = "bad-uimage-hcrc";
		return false;
	}
	if (verify_hash) {
		g7615_wdt_kick();
		if (crc32(0, buf + 64, dsize) != dcrc) {
			if (err_out) *err_out = "bad-uimage-dcrc";
			return false;
		}
	}
	if (comp == 0) pb->k_comp = "none";
	else if (comp == 1) pb->k_comp = "gzip";
#ifdef CONFIG_LZMA
	else if (comp == 3) pb->k_comp = "lzma";
#endif
	else {
		if (err_out) *err_out = "uimage-unsupported-comp";
		return false;
	}

	/* Locate appended DTB at exact end_off (raw cat) or 4B-aligned within +4096 B (pad-to 2048/4096) */
	end_off = 64 + dsize;
	if (end_off + 64 <= buf_len && rd_be32_u(buf + end_off) == G7615_FDT_MAGIC_BE &&
	    fdt_check_header(buf + end_off) == 0) {
		u32 fsz = fdt_totalsize(buf + end_off);
		if (fsz >= 64 && fsz <= G7615_DTB_MAX_SIZE && (u64)end_off + fsz <= buf_len) {
			pb->fdt_data = buf + end_off;
			pb->fdt_len = fsz;
			pb->total_len = end_off + fsz;
		}
	}
	if (!pb->fdt_data) {
		u32 aoff = ALIGN(end_off, 4);
		scan_end = ((u64)end_off + 4096ULL < buf_len) ? (end_off + 4096U) : buf_len;
		for (off = aoff; off + 64 <= scan_end; off += 4) {
			if (rd_be32_u(buf + off) == G7615_FDT_MAGIC_BE && fdt_check_header(buf + off) == 0) {
				u32 fsz = fdt_totalsize(buf + off);
				if (fsz >= 64 && fsz <= G7615_DTB_MAX_SIZE && (u64)off + fsz <= buf_len) {
					pb->fdt_data = buf + off;
					pb->fdt_len = fsz;
					pb->total_len = off + fsz;
					break;
				}
			}
		}
	}
	if (!pb->fdt_data) {
		if (err_out) *err_out = "uimage-no-appended-dtb";
		return false;
	}
	pb->kind = "UIMAGE";
	pb->k_data = buf + 64;
	pb->k_len = dsize;
	{
		char tmp_nm[33];
		memcpy(tmp_nm, buf + 32, 32);
		tmp_nm[32] = '\0';
		sanitize_desc(pb->desc, tmp_nm, sizeof(pb->desc));
	}
	return true;
}

/* ==================== Lightweight Read-Only UBI 'kernel' Volume Reader ==================== */
#define UBI_EC_MAGIC_BE		0x55424923U /* "UBI#" */
#define UBI_VID_MAGIC_BE	0x55424921U /* "UBI!" */
#define UBI_VTBL_VOL_ID		0x7fffefffU
#define UBI_VTBL_REC_SIZE	172U
#define UBI_VTBL_MAX_VOLS	128U
#define UBI_MAX_KERNEL_LEBS	256U /* up to ~31 MiB kernel volume */

static inline u32 ubi_crc32_calc(const u8 *buf, u32 len)
{
	return ~crc32(0, buf, len);
}

static bool ubi_find_kernel_vol_in_flash(u32 flash_off, u32 scan_len,
					 u32 *out_vol_id, char out_name[32],
					 u32 *out_vid_off, u32 *out_data_off)
{
	u32 start_blk = flash_off / G7615_NAND_BLOCK_SIZE;
	u32 end_blk = (flash_off + scan_len) / G7615_NAND_BLOCK_SIZE;
	u32 b, vtbl_blk = 0xffffffffU;
	u64 vtbl_sq = 0;
	u32 vid_off = 2048, data_off = 4096;
	u8 p0[G7615_NAND_PAGE_SIZE], p1[G7615_NAND_PAGE_SIZE];

	if (end_blk > g7615_nand_fence_max_blk())
		end_blk = g7615_nand_fence_max_blk();

	for (b = start_blk; b < end_blk; b++) {
		u8 ecc = 0;
		u32 vo, doff, vpage, vpoff;
		const u8 *vid;

		if (((b - start_blk) & 15U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(b))
			continue;
		if (g7615_nand_read_page(b * G7615_NAND_PAGES_PER_BLK, p0, 0, sizeof(p0), &ecc) || ecc == 2)
			continue;
		if (rd_be32_u(p0) != UBI_EC_MAGIC_BE || rd_be32_u(p0 + 60) != ubi_crc32_calc(p0, 60))
			continue;
		vo = rd_be32_u(p0 + 16);
		doff = rd_be32_u(p0 + 20);
		if (vo + 64 > G7615_NAND_BLOCK_SIZE ||
		    (vo % G7615_NAND_PAGE_SIZE) + 64 > G7615_NAND_PAGE_SIZE ||
		    doff >= G7615_NAND_BLOCK_SIZE || (doff % G7615_NAND_PAGE_SIZE) != 0)
			continue;
		vpage = vo / G7615_NAND_PAGE_SIZE;
		vpoff = vo % G7615_NAND_PAGE_SIZE;
		if (vpage == 0) {
			vid = p0 + vpoff;
		} else {
			if (g7615_nand_read_page(b * G7615_NAND_PAGES_PER_BLK + vpage, p1, 0, sizeof(p1), &ecc) || ecc == 2)
				continue;
			vid = p1 + vpoff;
		}
		if (rd_be32_u(vid) != UBI_VID_MAGIC_BE || rd_be32_u(vid + 60) != ubi_crc32_calc(vid, 60))
			continue;
		if (rd_be32_u(vid + 8) == UBI_VTBL_VOL_ID && rd_be32_u(vid + 12) == 0) {
			u64 sq = rd_be64_u(vid + 40);
			if (vtbl_blk == 0xffffffffU || sq > vtbl_sq) {
				vtbl_blk = b;
				vtbl_sq = sq;
				vid_off = vo;
				data_off = doff;
			}
		}
	}
	if (vtbl_blk == 0xffffffffU)
		return false;

	/* Read first 11 pages (~22 KiB = 128 * 172 B) of VTBL LEB */
	{
		static u8 vtbl_buf[UBI_VTBL_MAX_VOLS * UBI_VTBL_REC_SIZE + G7615_NAND_PAGE_SIZE];
		u32 need = UBI_VTBL_MAX_VOLS * UBI_VTBL_REC_SIZE;
		u32 pstart = vtbl_blk * G7615_NAND_PAGES_PER_BLK + data_off / G7615_NAND_PAGE_SIZE;
		u32 got = 0, i;
		int best_id = -1;
		int best_prio = 99;
		char best_nm[32] = {0};

		while (got < need) {
			u8 ecc = 0;
			if (g7615_nand_read_page(pstart + got / G7615_NAND_PAGE_SIZE,
						 vtbl_buf + got, 0, G7615_NAND_PAGE_SIZE, &ecc) || ecc == 2)
				return false;
			got += G7615_NAND_PAGE_SIZE;
		}
		for (i = 0; i < UBI_VTBL_MAX_VOLS; i++) {
			const u8 *r = vtbl_buf + i * UBI_VTBL_REC_SIZE;
			u32 rpebs = rd_be32_u(r);
			u16 nlen = rd_be16_u(r + 14);
			char nm[32];
			int prio = 99;

			if (rpebs == 0 || nlen == 0 || nlen > 127)
				continue;
			if (rd_be32_u(r + 168) != ubi_crc32_calc(r, 168))
				continue;
			if (nlen >= sizeof(nm)) nlen = sizeof(nm) - 1;
			memcpy(nm, r + 16, nlen);
			nm[nlen] = '\0';
			if (!strcmp(nm, "kernel")) prio = 0;
			else if (!strcmp(nm, "fit")) prio = 1;
			else if (!strcmp(nm, "boot")) prio = 2;
			if (prio < best_prio) {
				best_prio = prio;
				best_id = (int)i;
				strlcpy(best_nm, nm, sizeof(best_nm));
			}
		}
		if (best_id < 0)
			return false;
		*out_vol_id = (u32)best_id;
		strlcpy(out_name, best_nm, 32);
		*out_vid_off = vid_off;
		*out_data_off = data_off;
		return true;
	}
}

static int g7615_ubi_extract_kernel(u32 flash_off, u32 scan_len, u8 *stage, u32 stage_max, u32 *out_len)
{
	u32 vol_id = 0, vid_off = 2048, data_off = 4096;
	char vname[32] = {0};
	u32 start_blk, end_blk, leb_size, b, lnum;
	static u32 leb_blk[UBI_MAX_KERNEL_LEBS];
	static u64 leb_sq[UBI_MAX_KERNEL_LEBS];
	static u32 leb_dsz[UBI_MAX_KERNEL_LEBS];
	static u32 leb_dcrc[UBI_MAX_KERNEL_LEBS];
	static u32 leb_used_ebs[UBI_MAX_KERNEL_LEBS];
	static u32 leb_dpad[UBI_MAX_KERNEL_LEBS];
	static u8  leb_vtype[UBI_MAX_KERNEL_LEBS];
	u32 max_lnum = 0, found_lebs = 0, static_used_ebs = 0, data_pad = 0;
	u64 newest_sq = 0;
	u8 p0[G7615_NAND_PAGE_SIZE], p1[G7615_NAND_PAGE_SIZE];

	if (!ubi_find_kernel_vol_in_flash(flash_off, scan_len, &vol_id, vname, &vid_off, &data_off)) {
		printf("g7615boot: UBI scan @0x%08x found no kernel volume\n", flash_off);
		return -ENOENT;
	}
	leb_size = G7615_NAND_BLOCK_SIZE - data_off;
	start_blk = flash_off / G7615_NAND_BLOCK_SIZE;
	end_blk = (flash_off + scan_len) / G7615_NAND_BLOCK_SIZE;
	if (end_blk > g7615_nand_fence_max_blk())
		end_blk = g7615_nand_fence_max_blk();

	for (lnum = 0; lnum < UBI_MAX_KERNEL_LEBS; lnum++) {
		leb_blk[lnum] = 0xffffffffU;
		leb_sq[lnum] = 0;
		leb_dsz[lnum] = leb_size;
		leb_dcrc[lnum] = 0;
		leb_used_ebs[lnum] = 0;
		leb_dpad[lnum] = 0;
		leb_vtype[lnum] = 1;
	}

	for (b = start_blk; b < end_blk; b++) {
		u8 ecc = 0;
		u32 vpage = vid_off / G7615_NAND_PAGE_SIZE;
		u32 vpoff = vid_off % G7615_NAND_PAGE_SIZE;
		const u8 *vid;
		u32 ln;
		u64 sq;

		if (((b - start_blk) & 15U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(b))
			continue;
		if (g7615_nand_read_page(b * G7615_NAND_PAGES_PER_BLK, p0, 0, sizeof(p0), &ecc) || ecc == 2)
			continue;
		if (rd_be32_u(p0) != UBI_EC_MAGIC_BE || rd_be32_u(p0 + 60) != ubi_crc32_calc(p0, 60))
			continue;
		if (vpage == 0) {
			vid = p0 + vpoff;
		} else {
			if (g7615_nand_read_page(b * G7615_NAND_PAGES_PER_BLK + vpage, p1, 0, sizeof(p1), &ecc) || ecc == 2)
				continue;
			vid = p1 + vpoff;
		}
		if (rd_be32_u(vid) != UBI_VID_MAGIC_BE || rd_be32_u(vid + 60) != ubi_crc32_calc(vid, 60))
			continue;
		if (rd_be32_u(vid + 8) != vol_id)
			continue;
		ln = rd_be32_u(vid + 12);
		if (ln >= UBI_MAX_KERNEL_LEBS)
			continue;
		sq = rd_be64_u(vid + 40);
		if (leb_blk[ln] == 0xffffffffU || sq > leb_sq[ln]) {
			u32 dp = rd_be32_u(vid + 28);
			if (leb_blk[ln] == 0xffffffffU)
				found_lebs++;
			leb_blk[ln] = b;
			leb_sq[ln] = sq;
			leb_vtype[ln] = vid[5];
			leb_dsz[ln] = rd_be32_u(vid + 20);
			leb_dcrc[ln] = rd_be32_u(vid + 32);
			leb_used_ebs[ln] = (vid[5] == 2) ? rd_be32_u(vid + 24) : 0;
			leb_dpad[ln] = (dp < leb_size) ? dp : 0;
			if (ln > max_lnum)
				max_lnum = ln;
		}
	}

	if (found_lebs == 0)
		return -ENOENT;
	/* Derive authoritative used_ebs & data_pad from highest-sqnum winning LEB (immune to stale larger kernel PEBs) */
	for (lnum = 0; lnum <= max_lnum; lnum++) {
		if (leb_blk[lnum] != 0xffffffffU && leb_sq[lnum] >= newest_sq) {
			newest_sq = leb_sq[lnum];
			data_pad = leb_dpad[lnum];
			static_used_ebs = leb_used_ebs[lnum];
		}
	}
	u32 usable_leb = leb_size - data_pad;
	u32 total_lebs = static_used_ebs ? static_used_ebs : (max_lnum + 1);
	if (usable_leb == 0 || total_lebs > UBI_MAX_KERNEL_LEBS || (u64)total_lebs * usable_leb > stage_max)
		return -EFBIG;

	printf("g7615boot: UBI vol '%s' (id=%u, %u LEBs x %u B) loading from 0x%08x...\n",
	       vname, vol_id, total_lebs, usable_leb, flash_off);

	u32 total_bytes = 0;
	for (lnum = 0; lnum < total_lebs; lnum++) {
		u32 pbase, off_in_leb;
		u8 *dst = stage + lnum * usable_leb;

		if (leb_blk[lnum] == 0xffffffffU) {
			printf("g7615boot: UBI vol '%s' missing LEB %u!\n", vname, lnum);
			return -EIO;
		}
		g7615_wdt_kick();
		pbase = leb_blk[lnum] * G7615_NAND_PAGES_PER_BLK + data_off / G7615_NAND_PAGE_SIZE;
		for (off_in_leb = 0; off_in_leb < usable_leb; off_in_leb += G7615_NAND_PAGE_SIZE) {
			u32 chunk = (usable_leb - off_in_leb < G7615_NAND_PAGE_SIZE) ? (usable_leb - off_in_leb) : G7615_NAND_PAGE_SIZE;
			u8 ecc = 0;
			if (g7615_nand_read_page(pbase + off_in_leb / G7615_NAND_PAGE_SIZE,
						 dst + off_in_leb, 0, chunk, &ecc) || ecc == 2)
				return -EIO;
		}
		if (leb_vtype[lnum] == 2) {
			u32 dsz = leb_dsz[lnum];
			if (dsz > usable_leb)
				return -EIO;
			if (ubi_crc32_calc(dst, dsz) != leb_dcrc[lnum]) {
				printf("g7615boot: UBI static LEB %u CRC mismatch!\n", lnum);
				return -EIO;
			}
			total_bytes = lnum * usable_leb + dsz;
		} else {
			total_bytes = (lnum + 1) * usable_leb;
		}
	}
	*out_len = total_bytes;
	return 0;
}

static int g7615_decompress_kernel(const char *comp, const u8 *src, u32 src_len,
				   void *dst, ulong max_dst, ulong *out_len)
{
	u32 arm64_magic = 0;
	int ret;

	g7615_wdt_kick();
	if (!comp || !strcmp(comp, "none")) {
		if (src_len > max_dst)
			return -EFBIG;
		memcpy(dst, src, src_len);
		*out_len = src_len;
	} else if (!strcmp(comp, "gzip")) {
		unsigned long l = src_len;
		ret = gunzip(dst, max_dst, (unsigned char *)src, &l);
		if (ret) {
			printf("g7615boot: gunzip failed (%d)\n", ret);
			return -EIO;
		}
		*out_len = l;
	}
#ifdef CONFIG_LZMA
	else if (!strcmp(comp, "lzma")) {
		SizeT l = max_dst;
		ret = lzmaBuffToBuffDecompress(dst, &l, (unsigned char *)src, src_len);
		if (ret != SZ_OK) {
			printf("g7615boot: LZMA decompress failed (%d)\n", ret);
			return -EIO;
		}
		*out_len = (ulong)l;
	}
#endif
	else {
		printf("g7615boot: unsupported compression '%s'\n", comp);
		return -EPROTONOSUPPORT;
	}
	g7615_wdt_kick();

	if (*out_len < 0x40)
		return -EINVAL;
	memcpy(&arm64_magic, (const u8 *)dst + 0x38, 4);
	if (arm64_magic != G7615_ARM64_IMG_MAGIC) {
		printf("g7615boot: bad ARM64 Linux Image magic 0x%08x (want 0x%08x)\n",
		       arm64_magic, G7615_ARM64_IMG_MAGIC);
		return -EINVAL;
	}
	return 0;
}

void g7615_bundle_inspect(const u8 *buf, u32 buf_len, struct g7615_bundle_info *out)
{
	const struct g7615_boot_hdr *h;
	u32 calc_crc;
	u8 digest[SHA256_SUM_LEN];
	u32 dtb_magic;

	memset(out, 0, sizeof(*out));
	out->kind = "RAW";

	if (!buf || buf_len < 4) {
		out->err = "empty";
		return;
	}
	if (buf[0] == 'U' && buf[1] == 'B' && buf[2] == 'I' && buf[3] == '#') {
		out->kind = "UBI";
		out->err = "ubi-image";
		return;
	}
	if (memcmp(buf, G7615_COMBO_MAGIC, 4) == 0) {
		out->kind = "G76F";
		out->err = "combo-image-use-flash-combo";
		return;
	}
	if (memcmp(buf, G7615_BOOT_HDR_MAGIC, 4) != 0) {
		struct g7615_parsed_boot pb;
		const char *perr = "not-bootable";
		u32 m = rd_be32_u(buf);

		if (m == G7615_FDT_MAGIC_BE) {
			out->kind = "FIT";
			if (g7615_parse_fit(buf, buf_len, false, &pb, &perr)) {
				out->valid = true;
				out->err = "ok";
				out->kernel_len = pb.k_len;
				out->dtb_len = pb.fdt_len;
				out->total_len = pb.total_len;
				strlcpy(out->desc, pb.desc, sizeof(out->desc));
			} else {
				out->err = perr;
			}
			return;
		}
		if (m == G7615_ZXBOOT_MAGIC) {
			out->kind = "ZXBOOT";
			if (g7615_parse_zxboot(buf, buf_len, false, &pb, &perr)) {
				out->valid = true;
				out->err = "ok";
				out->kernel_len = pb.k_len;
				out->dtb_len = pb.fdt_len;
				out->total_len = pb.total_len;
				strlcpy(out->desc, pb.desc, sizeof(out->desc));
			} else {
				out->err = perr;
			}
			return;
		}
		if (m == G7615_UIMAGE_MAGIC_BE) {
			out->kind = "UIMAGE";
			if (g7615_parse_legacy_uimage(buf, buf_len, false, &pb, &perr)) {
				out->valid = true;
				out->err = "ok";
				out->kernel_len = pb.k_len;
				out->dtb_len = pb.fdt_len;
				out->total_len = pb.total_len;
				strlcpy(out->desc, pb.desc, sizeof(out->desc));
			} else {
				out->err = perr;
			}
			return;
		}
		out->err = "unknown-format";
		return;
	}

	out->kind = "G76B";
	if (buf_len < G7615_BOOT_HDR_SIZE) {
		out->err = "truncated-hdr";
		return;
	}
	h = (const struct g7615_boot_hdr *)buf;
	if (h->hdr_ver != G7615_BOOT_HDR_VER || h->hdr_size != G7615_BOOT_HDR_SIZE) {
		out->err = "bad-hdr-ver";
		return;
	}
	calc_crc = crc32(0, buf, offsetof(struct g7615_boot_hdr, hdr_crc32));
	if (calc_crc != h->hdr_crc32) {
		out->err = "bad-hdr-crc";
		return;
	}
	if (h->total_len <= G7615_BOOT_HDR_SIZE || h->total_len > buf_len) {
		out->err = "bad-total-len";
		return;
	}
	if (h->kernel_off < G7615_BOOT_HDR_SIZE ||
	    h->kernel_len == 0 ||
	    h->kernel_off + h->kernel_len > h->total_len ||
	    h->kernel_raw_len == 0 ||
	    h->kernel_raw_len > G7615_KERNEL_MAX_RAW) {
		out->err = "bad-kernel-bounds";
		return;
	}
	if (h->dtb_off < G7615_BOOT_HDR_SIZE ||
	    h->dtb_len < 64 || h->dtb_len > G7615_DTB_MAX_SIZE ||
	    h->dtb_off + h->dtb_len > h->total_len) {
		out->err = "bad-dtb-bounds";
		return;
	}
	memcpy(&dtb_magic, buf + h->dtb_off, 4);
	if (dtb_magic != 0xedfe0dd0U) { /* big-endian 0xd00dfeed */
		out->err = "bad-dtb-magic";
		return;
	}

	sha256_csum_wd(buf + G7615_BOOT_HDR_SIZE,
		       h->total_len - G7615_BOOT_HDR_SIZE,
		       digest, CHUNKSZ_SHA256);
	if (memcmp(digest, h->payload_sha256, SHA256_SUM_LEN) != 0) {
		out->err = "bad-payload-sha256";
		return;
	}

	memcpy(out->desc, h->desc, sizeof(out->desc) - 1);
	out->desc[sizeof(out->desc) - 1] = '\0';
	out->kernel_len = h->kernel_len;
	out->kernel_raw_len = h->kernel_raw_len;
	out->dtb_len = h->dtb_len;
	out->total_len = h->total_len;
	out->valid = true;
	out->err = "ok";
}

_Static_assert(sizeof(struct g7615_combo_hdr) == G7615_COMBO_HDR_SIZE,
	       "g7615_combo_hdr must be 256 bytes");

static bool g7615_combo_check_section(const u8 *buf, u32 total_size,
				      u32 off, u32 len, const u8 expected_sha[32])
{
	u8 digest[SHA256_SUM_LEN];

	if (off < G7615_COMBO_HDR_SIZE || len == 0 ||
	    (u64)off + (u64)len > (u64)total_size)
		return false;
	g7615_wdt_kick();
	sha256_csum_wd(buf + off, len, digest, CHUNKSZ_SHA256);
	return memcmp(digest, expected_sha, SHA256_SUM_LEN) == 0;
}

void g7615_combo_inspect(const u8 *buf, u32 buf_len, struct g7615_combo_info *out)
{
	const struct g7615_combo_hdr *h;
	u32 calc_crc;
	size_t i, ci = 0;

	memset(out, 0, sizeof(*out));
	out->pkg_kind = "RAW";
	if (!buf || buf_len < 64) {
		out->err = "truncated-hdr";
		return;
	}
	if (memcmp(buf, G7615_COMBO_MAGIC, 4) != 0) {
		/* 1. OpenWrt sysupgrade POSIX ustar TAR (contains kernel and/or root) */
		if (buf_len >= 1024 && memcmp(buf + 257, "ustar", 5) == 0) {
			u32 off = 0;
			while (off + 512U <= buf_len && buf[off] != 0) {
				u64 fsz = 0;
				u32 i2, pad_sz;
				char nm[101];
				const char *bn;
				u8 tf = buf[off + 156];

				if (memcmp(buf + off + 257, "ustar", 5) != 0)
					break;
				for (i2 = 0; i2 < 12; i2++) {
					u8 ch = buf[off + 124 + i2];
					if (ch >= '0' && ch <= '7')
						fsz = (fsz << 3) | (u64)(ch - '0');
				}
				if ((u64)off + 512ULL + fsz > buf_len) {
					out->err = "tar-truncated";
					return;
				}
				if ((tf == '0' || tf == '\0') && fsz > 0) {
					memcpy(nm, buf + off, 100);
					nm[100] = '\0';
					bn = strrchr(nm, '/');
					bn = bn ? (bn + 1) : nm;
					if (!strcmp(bn, "kernel")) {
						struct g7615_bundle_info kbi;
						g7615_bundle_inspect(buf + off + 512, (u32)fsz, &kbi);
						if (!kbi.valid) {
							out->err = "tar-bad-kernel";
							return;
						}
						out->flags |= G7615_COMBO_F_KERNEL;
						out->kernel_off = off + 512;
						out->kernel_len = (u32)fsz;
						sanitize_desc(out->desc, kbi.desc, sizeof(out->desc));
					} else if (!strcmp(bn, "root") || !strcmp(bn, "rootfs")) {
						const u8 *rb = buf + off + 512;
						bool ok_r = (fsz >= 4 &&
							     (!memcmp(rb, "UBI#", 4) || !memcmp(rb, "hsqs", 4)));
						if (!ok_r) {
							out->err = "tar-bad-rootfs";
							return;
						}
						out->flags |= G7615_COMBO_F_ROOTFS;
						out->rootfs_off = off + 512;
						out->rootfs_len = (u32)fsz;
					}
				}
				pad_sz = (u32)ALIGN(fsz, 512ULL);
				if ((u64)off + 512ULL + pad_sz > buf_len)
					break;
				off += 512U + pad_sz;
			}
			if (!out->flags) {
				out->err = "tar-no-kernel-or-root";
				return;
			}
			if (!out->desc[0])
				strlcpy(out->desc, "OpenWrt Sysupgrade TAR", sizeof(out->desc));
			out->pkg_kind = "SYSUPGRADE-TAR";
			out->total_size = buf_len;
			out->valid = true;
			out->err = "ok";
			return;
		}
		/* 2. OpenWrt / NAND factory UBI image */
		if (buf_len >= 4096 && !memcmp(buf, "UBI#", 4)) {
			out->pkg_kind = "FACTORY-UBI";
			out->flags = G7615_COMBO_F_ROOTFS;
			out->rootfs_off = 0;
			out->rootfs_len = buf_len;
			out->total_size = buf_len;
			strlcpy(out->desc, "UBI Factory / RootFS Image", sizeof(out->desc));
			out->valid = true;
			out->err = "ok";
			return;
		}
		/* 3. Universal FIT (.itb) / ZXBOOT / Legacy uImage / G76B (+ optional appended UBI#/SquashFS) */
		{
			struct g7615_bundle_info bi;
			g7615_bundle_inspect(buf, buf_len, &bi);
			if (bi.valid && bi.total_len >= 64 && bi.total_len <= buf_len) {
				u32 roff = 0, scan_lim;
				out->pkg_kind = bi.kind;
				out->flags = G7615_COMBO_F_KERNEL;
				out->kernel_off = 0;
				out->kernel_len = bi.total_len;
				sanitize_desc(out->desc, bi.desc, sizeof(out->desc));
				/* Auto-detect appended SquashFS/UBI rootfs (direct, 4B, or 4KiB/64KiB/128KiB padded) */
				scan_lim = ((u64)bi.total_len + 262144ULL < buf_len) ? (bi.total_len + 262144U) : buf_len;
				if (bi.total_len + 4096U <= buf_len &&
				    (!memcmp(buf + bi.total_len, "UBI#", 4) || !memcmp(buf + bi.total_len, "hsqs", 4))) {
					roff = bi.total_len;
				} else {
					u32 a4 = ALIGN(bi.total_len, 4U);
					if (a4 + 4096U <= buf_len &&
					    (!memcmp(buf + a4, "UBI#", 4) || !memcmp(buf + a4, "hsqs", 4))) {
						roff = a4;
					} else {
						u32 o = ALIGN(bi.total_len, 4096U);
						for (; o + 4096U <= scan_lim; o += 4096U) {
							if (!memcmp(buf + o, "UBI#", 4) || !memcmp(buf + o, "hsqs", 4)) {
								roff = o;
								break;
							}
						}
					}
				}
				if (roff) {
					out->flags |= G7615_COMBO_F_ROOTFS;
					out->rootfs_off = roff;
					out->rootfs_len = buf_len - roff;
					out->pkg_kind = "IMG+ROOTFS";
				}
				out->total_size = buf_len;
				out->valid = true;
				out->err = "ok";
				return;
			}
		}
		out->err = "unsupported-package";
		return;
	}
	out->pkg_kind = "G76F";
	if (buf_len < G7615_COMBO_HDR_SIZE) {
		out->err = "truncated-hdr";
		return;
	}
	h = (const struct g7615_combo_hdr *)buf;
	if (h->ver != G7615_COMBO_VER || h->hdr_size != G7615_COMBO_HDR_SIZE) {
		out->err = "bad-hdr-ver";
		return;
	}
	calc_crc = crc32(0, buf, offsetof(struct g7615_combo_hdr, hdr_crc32));
	if (calc_crc != h->hdr_crc32) {
		out->err = "bad-hdr-crc";
		return;
	}
	if (h->total_size < G7615_COMBO_HDR_SIZE || h->total_size != buf_len) {
		out->err = "bad-total-size";
		return;
	}
	if (h->flags == 0 || (h->flags & ~G7615_COMBO_F_ALL) != 0) {
		out->err = "bad-flags";
		return;
	}

	if (h->flags & G7615_COMBO_F_KERNEL) {
		struct g7615_bundle_info kbi;

		if (!g7615_combo_check_section(buf, h->total_size,
					       h->kernel_off, h->kernel_len,
					       h->kernel_sha256)) {
			out->err = "bad-kernel-sha256";
			return;
		}
		g7615_bundle_inspect(buf + h->kernel_off, h->kernel_len, &kbi);
		if (!kbi.valid) {
			out->err = "bad-kernel-g76b";
			return;
		}
		out->kernel_off = h->kernel_off;
		out->kernel_len = h->kernel_len;
	}

	if (h->flags & G7615_COMBO_F_ROOTFS) {
		const u8 *rb;
		bool is_ubi, is_sq;

		if (!g7615_combo_check_section(buf, h->total_size,
					       h->rootfs_off, h->rootfs_len,
					       h->rootfs_sha256)) {
			out->err = "bad-rootfs-sha256";
			return;
		}
		rb = buf + h->rootfs_off;
		is_ubi = (h->rootfs_len >= 4 && rb[0] == 'U' && rb[1] == 'B' &&
			  rb[2] == 'I' && rb[3] == '#');
		is_sq  = (h->rootfs_len >= 4 && rb[0] == 'h' && rb[1] == 's' &&
			  rb[2] == 'q' && rb[3] == 's');
		if (!is_ubi && !is_sq) {
			out->err = "bad-rootfs-magic";
			return;
		}
		out->rootfs_off = h->rootfs_off;
		out->rootfs_len = h->rootfs_len;
	}

	if (h->flags & G7615_COMBO_F_OVERLAY) {
		const u8 *ob;

		if (!g7615_combo_check_section(buf, h->total_size,
					       h->overlay_off, h->overlay_len,
					       h->overlay_sha256)) {
			out->err = "bad-overlay-sha256";
			return;
		}
		ob = buf + h->overlay_off;
		if (h->overlay_len < 4 || ob[0] != 'U' || ob[1] != 'B' ||
		    ob[2] != 'I' || ob[3] != '#') {
			out->err = "bad-overlay-magic";
			return;
		}
		out->overlay_off = h->overlay_off;
		out->overlay_len = h->overlay_len;
	}

	for (i = 0; i < sizeof(h->desc) - 1 && h->desc[i]; i++) {
		unsigned char ch = (unsigned char)h->desc[i];

		if (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
			out->desc[ci++] = '_';
		else
			out->desc[ci++] = (char)ch;
	}
	out->desc[ci] = '\0';
	out->flags = h->flags;
	out->total_size = h->total_size;
	out->valid = true;
	out->err = "ok";
}

/*
 * Exact silicon-verified EL3 -> EL2 transition into ARM64 Linux kernel
 * (derived instruction-for-instruction from stock ZX279132 boot_jump_linux 0x88021144):
 *   x0 = dtb_phys, x1 = 0, x2 = 0, x3 = 0, entry = kernel_phys
 */
/*
 * M6.17 Boot-Time DTB Partition Fixup:
 *   Dynamically syncs an unmodified upstream ZWRT/OpenWrt FIT DTB's
 *   `fixed-partitions` node to U-Boot's active G76P partition table
 *   (e.g. `zwrt-full`: 12 MiB kernel @ 0x00d00000 + 229 MiB ubi @ 0x01a00000),
 *   clamping any pre-fence partition at 0x00d00000 (preserving CT wlan caldata)
 *   and removing dead OEM partitions inside [0x00d00000..0x0ff00000).
 */
/*
 * M6.18 Standard /chosen Identity Injection (non-intrusive for all OSes):
 *   Exposes bootloader version, SoC, active layout, low-wear cfg pool, and
 *   zero-wear warm-reboot cookie address under /proc/device-tree/chosen/syzygy,*.
 */
static void g7615_inject_chosen_props(void *fdt)
{
	int chosen;
	fdt32_t pair[2];

	chosen = fdt_path_offset(fdt, "/chosen");
	if (chosen < 0)
		chosen = fdt_add_subnode(fdt, 0, "chosen");
	if (chosen < 0)
		return;
	fdt_setprop_string(fdt, chosen, "syzygy,spec-version", SYZYGY_SPEC_VERSION);
	fdt_setprop_string(fdt, chosen, "syzygy,uboot-version", SYZYGY_UBOOT_VERSION);
	fdt_setprop_string(fdt, chosen, "syzygy,soc", SYZYGY_SOC_NAME);
	fdt_setprop_string(fdt, chosen, "syzygy,layout", g7615_nand_parts_active_name());
	pair[0] = cpu_to_fdt32(G7615_CFG_POOL_OFF);
	pair[1] = cpu_to_fdt32(G7615_CFG_POOL_SIZE);
	fdt_setprop(fdt, chosen, "syzygy,cfg-region", pair, sizeof(pair));
	pair[0] = cpu_to_fdt32((u32)G7615_WARM_COOKIE_ADDR);
	pair[1] = cpu_to_fdt32(0x20U);
	fdt_setprop(fdt, chosen, "syzygy,warm-cookie", pair, sizeof(pair));
}

static void g7615_fixup_dtb_partitions(void *fdt)
{
	const struct g7615_nand_part *kp = g7615_nand_find_writable_part("kernel");
	const struct g7615_nand_part *up = g7615_nand_find_writable_part("ubi");
	int pnode, sub;
	bool need_sync = false, has_dtb_ubi = false;

	if (!up)
		return;
	pnode = fdt_node_offset_by_compatible(fdt, -1, "fixed-partitions");
	if (pnode < 0)
		return;

	for (sub = fdt_first_subnode(fdt, pnode); sub >= 0; sub = fdt_next_subnode(fdt, sub)) {
		const char *lbl = fdt_getprop(fdt, sub, "label", NULL);
		int rlen = 0;
		const fdt32_t *reg = fdt_getprop(fdt, sub, "reg", &rlen);
		u32 off, sz;

		if (!lbl || !reg || rlen != 8)
			continue;
		off = fdt32_to_cpu(reg[0]);
		sz  = fdt32_to_cpu(reg[1]);
		if (!strcmp(lbl, "ubi")) {
			has_dtb_ubi = true;
			if (off != up->offset || sz != up->size)
				need_sync = true;
		}
		if (kp && !strcmp(lbl, "kernel") && (off != kp->offset || sz != kp->size))
			need_sync = true;
		if (!kp && !strcmp(lbl, "kernel"))
			need_sync = true;
	}
	if (!has_dtb_ubi || !need_sync)
		return;

	for (;;) {
		bool deleted = false;

		pnode = fdt_node_offset_by_compatible(fdt, -1, "fixed-partitions");
		if (pnode < 0)
			return;
		for (sub = fdt_first_subnode(fdt, pnode); sub >= 0; sub = fdt_next_subnode(fdt, sub)) {
			const char *lbl = fdt_getprop(fdt, sub, "label", NULL);
			int rlen = 0;
			const fdt32_t *reg = fdt_getprop(fdt, sub, "reg", &rlen);
			u32 off, sz;

			if (!reg || rlen != 8)
				continue;
			if (lbl && (!strcmp(lbl, "ubi") || (kp && !strcmp(lbl, "kernel"))))
				continue;
			off = fdt32_to_cpu(reg[0]);
			sz  = fdt32_to_cpu(reg[1]);
			if (off >= G7615_FENCE_MIN_OFF && off < g7615_nand_fence_max_off()) {
				if (fdt_del_node(fdt, sub) == 0) {
					deleted = true;
					break;
				}
			}
		}
		if (!deleted)
			break;
	}

	pnode = fdt_node_offset_by_compatible(fdt, -1, "fixed-partitions");
	if (pnode < 0)
		return;
	for (sub = fdt_first_subnode(fdt, pnode); sub >= 0; sub = fdt_next_subnode(fdt, sub)) {
		const char *lbl = fdt_getprop(fdt, sub, "label", NULL);
		int rlen = 0;
		const fdt32_t *reg = fdt_getprop(fdt, sub, "reg", &rlen);
		fdt32_t nreg[2];
		u32 off, sz;

		if (!reg || rlen != 8)
			continue;
		off = fdt32_to_cpu(reg[0]);
		sz  = fdt32_to_cpu(reg[1]);
		if (lbl && !strcmp(lbl, "ubi")) {
			nreg[0] = cpu_to_fdt32(up->offset);
			nreg[1] = cpu_to_fdt32(up->size);
			fdt_setprop_inplace(fdt, sub, "reg", nreg, sizeof(nreg));
		} else if (lbl && kp && !strcmp(lbl, "kernel")) {
			nreg[0] = cpu_to_fdt32(kp->offset);
			nreg[1] = cpu_to_fdt32(kp->size);
			fdt_setprop_inplace(fdt, sub, "reg", nreg, sizeof(nreg));
		} else if (off < G7615_FENCE_MIN_OFF && (u64)off + sz > G7615_FENCE_MIN_OFF) {
			nreg[0] = cpu_to_fdt32(off);
			nreg[1] = cpu_to_fdt32(G7615_FENCE_MIN_OFF - off);
			fdt_setprop_inplace(fdt, sub, "reg", nreg, sizeof(nreg));
		}
	}

	printf("g7615boot: DTB fixed-partitions synced to active G76P (kernel=0x%08x/%uM, ubi=0x%08x/%uM)\n",
	       kp ? kp->offset : 0, kp ? (kp->size >> 20) : 0,
	       up->offset, up->size >> 20);
}

static void __noreturn zx279132_enter_linux_el2(ulong dtb_phys, ulong kernel_phys)
{
	asm volatile(
		"mov x19, %0\n"
		"mov x20, %1\n"
		"mov x0, #0x531\n"
		"msr scr_el3, x0\n"
		"msr cptr_el3, xzr\n"
		"mov x0, #0x33ff\n"
		"msr cptr_el2, x0\n"
		"msr cntvoff_el2, xzr\n"
		"mov x0, #0x0830\n"
		"movk x0, #0x30c5, lsl #16\n"
		"msr sctlr_el2, x0\n"
		"mov x0, sp\n"
		"msr sp_el2, x0\n"
		"mrs x0, vbar_el3\n"
		"msr vbar_el2, x0\n"
		"mov x0, #0x3c9\n"
		"msr spsr_el3, x0\n"
		"msr elr_el3, x20\n"
		"mov x0, x19\n"
		"mov x1, xzr\n"
		"mov x2, xzr\n"
		"mov x3, xzr\n"
		"isb\n"
		"eret\n"
		:
		: "r"(dtb_phys), "r"(kernel_phys)
		: "x0", "x1", "x2", "x3", "x19", "x20", "memory"
	);
	while (1)
		;
}

int g7615_boot_bundle_ram(const u8 *buf, u32 buf_len)
{
	ulong kern_out_len = 0;
	u32 dtb_out_len = 0;
	int ret;
	int (*psci_init)(int) = (int (*)(int))ZX279132_PSCI_SRAM_DST;

	if (!buf || buf_len < 64) {
		printf("g7615boot: empty RAM buffer\n");
		return -EINVAL;
	}
	if (!g_psci_ready) {
		printf("g7615boot: PSCI SRAM runtime not verified; refusing boot!\n");
		return -EACCES;
	}

	if (memcmp(buf, G7615_BOOT_HDR_MAGIC, 4) == 0) {
		struct g7615_bundle_info bi;
		const struct g7615_boot_hdr *h;

		g7615_bundle_inspect(buf, buf_len, &bi);
		if (!bi.valid) {
			printf("g7615boot: INVALID G76B bundle (%s)\n", bi.err);
			return -EINVAL;
		}
		h = (const struct g7615_boot_hdr *)buf;
		printf("g7615boot: [G76B] '%s' (Image.gz=%u B -> %u B, DTB=%u B)\n",
		       bi.desc, bi.kernel_len, bi.kernel_raw_len, bi.dtb_len);
		ret = g7615_decompress_kernel("gzip", buf + h->kernel_off, h->kernel_len,
					      (void *)G7615_KERNEL_LOAD_ADDR, G7615_KERNEL_MAX_RAW,
					      &kern_out_len);
		if (ret)
			return ret;
		if (fdt_open_into(buf + h->dtb_off, (void *)G7615_DTB_LOAD_ADDR,
				  h->dtb_len + 4096) == 0) {
			g7615_inject_chosen_props((void *)G7615_DTB_LOAD_ADDR);
			fdt_pack((void *)G7615_DTB_LOAD_ADDR);
			dtb_out_len = fdt_totalsize((void *)G7615_DTB_LOAD_ADDR);
		} else {
			memcpy((void *)G7615_DTB_LOAD_ADDR, buf + h->dtb_off, h->dtb_len);
			dtb_out_len = h->dtb_len;
		}
	} else {
		struct g7615_parsed_boot pb;
		const char *perr = "unsupported";
		bool ok = false;
		u32 m = rd_be32_u(buf);

		if (m == G7615_FDT_MAGIC_BE)
			ok = g7615_parse_fit(buf, buf_len, true, &pb, &perr);
		else if (m == G7615_ZXBOOT_MAGIC)
			ok = g7615_parse_zxboot(buf, buf_len, true, &pb, &perr);
		else if (m == G7615_UIMAGE_MAGIC_BE)
			ok = g7615_parse_legacy_uimage(buf, buf_len, true, &pb, &perr);

		if (!ok) {
			printf("g7615boot: unsupported/invalid image (%s)\n", perr);
			return -EINVAL;
		}
		printf("g7615boot: [%s] '%s' (kernel=%u B [%s], DTB=%u B, ramdisk=%u B)\n",
		       pb.kind, pb.desc, pb.k_len, pb.k_comp, pb.fdt_len, pb.rd_len);
		ret = g7615_decompress_kernel(pb.k_comp, pb.k_data, pb.k_len,
					      (void *)G7615_KERNEL_LOAD_ADDR, G7615_KERNEL_MAX_RAW,
					      &kern_out_len);
		if (ret)
			return ret;

		{
			void *fdt_dst = (void *)G7615_DTB_LOAD_ADDR;

			if (fdt_open_into(pb.fdt_data, fdt_dst, G7615_DTB_MAX_SIZE) != 0) {
				printf("g7615boot: fdt_open_into failed!\n");
				return -EINVAL;
			}
			if (pb.rd_data && pb.rd_len > 0) {
				int chosen;
				u64 rd_start = G7615_RAMDISK_LOAD_ADDR;
				u64 rd_end = G7615_RAMDISK_LOAD_ADDR + pb.rd_len;

				memmove((void *)G7615_RAMDISK_LOAD_ADDR, pb.rd_data, pb.rd_len);
				chosen = fdt_path_offset(fdt_dst, "/chosen");
				if (chosen < 0)
					chosen = fdt_add_subnode(fdt_dst, 0, "chosen");
				if (chosen < 0 ||
				    fdt_setprop_u64(fdt_dst, chosen, "linux,initrd-start", rd_start) != 0 ||
				    fdt_setprop_u64(fdt_dst, chosen, "linux,initrd-end", rd_end) != 0) {
					printf("g7615boot: failed setting /chosen initrd props!\n");
					return -EINVAL;
				}
				printf("g7615boot: initrd placed @0x%08llx..0x%08llx\n",
				       (unsigned long long)rd_start, (unsigned long long)rd_end);
			}
			g7615_fixup_dtb_partitions(fdt_dst);
			g7615_inject_chosen_props(fdt_dst);
			fdt_pack(fdt_dst);
			dtb_out_len = fdt_totalsize(fdt_dst);
		}
	}

	printf("g7615boot: kernel=%lu B @0x%08lx, DTB=%u B @0x%08lx -> halting net & launching PSCI...\n",
	       kern_out_len, G7615_KERNEL_LOAD_ADDR, dtb_out_len, G7615_DTB_LOAD_ADDR);

	/* 3. Clean deterministic hardware handoff for ALL future firmwares:
	 *    (a) Quiesce U-Boot NPU/IDM DMA & ensure cold PHY/MDIO/TOPCRM ready
	 *    (b) Ensure SPIFC idle & W25N02KVZEIR SR2 (ECC-E|BUF) clean
	 *    (c) Initialize cold I2C0 (0x14f03000) 100kHz clk_div=0x3d + FIFO reset (fixes GN28L95 DDMI shift)
	 *    (d) Turn OFF WPS green LED, kick WDT0..3, drain UART0 TX FIFO
	 */
	{
		extern void zx_eth_prepare_for_linux(void);
		void __iomem *i2c0 = (void __iomem *)0x14f03000UL;
		void __iomem *gpio_b2 = (void __iomem *)(0x10d10000UL + 2UL * 0x40UL);
		void __iomem *uart0 = (void __iomem *)0x10d0d000UL;
		int u;

		zx_eth_prepare_for_linux();
		g7615_nand_prepare_for_linux();
		if (readl(i2c0 + 0x00) == 0x01020000U && readl(i2c0 + 0x14) < 0x10U) {
			writel(0x3dU, i2c0 + 0x14);	/* 100 kHz clk_div */
			writel(BIT(7), i2c0 + 0x1c);	/* ZX_I2C_WRCONF FIFO_RESET */
			writel(BIT(7), i2c0 + 0x20);	/* ZX_I2C_RDCONF FIFO_RESET */
			writel(BIT(7), i2c0 + 0x28);	/* ZX_I2C_STAT IRQ_ACK_CLEAR */
		}
		writew(BIT(6), gpio_b2 + 0x18);		/* WPS LED OFF (active-low SET) */
		g7615_wdt_kick();
		for (u = 0; u < 5000; u++) {
			u32 fr = readl(uart0 + 0x14);
			if (!(fr & BIT(8)) && (fr & BIT(7)))	/* ZTE PL011 BUSY==0 && TXFE==1 */
				break;
			udelay(10);
		}
	}
	mdelay(10);

	/* 4. Flush & disable D-cache, MMU (clears PXN on SRAM 0x00200000!), and I-cache */
	dcache_disable();
	icache_disable();

	/* 5. Install EL3 PSCI 0.2 + GICv3 + 4-core wakeup runtime into on-chip SRAM 0x00200000 */
	memcpy((void *)ZX279132_PSCI_SRAM_DST, g_psci_backup, ZX279132_PSCI_SIZE);
	asm volatile("dsb sy\n ic iallu\n dsb sy\n isb\n" ::: "memory");

	ret = psci_init(0);
	if (ret) {
		/* Should never happen; UART still works even with caches off */
		printf("g7615boot: PSCI SRAM init returned %d!\n", ret);
		return -EIO;
	}

	asm volatile("dsb sy\n ic iallu\n dsb sy\n isb\n" ::: "memory");

	/* 6. Enter Linux 7.3.4 at EL2! */
	zx279132_enter_linux_el2(G7615_DTB_LOAD_ADDR, G7615_KERNEL_LOAD_ADDR);
}

int g7615_boot_flash_offset(u32 flash_off, u32 max_len)
{
	u8 *stage = (u8 *)G7615_FLASH_STAGE_ADDR;
	u32 read_max = (max_len > G7615_FLASH_STAGE_MAX) ? G7615_FLASH_STAGE_MAX : max_len;
	u32 tot = 0, m;
	int ret;

	printf("g7615boot: probing Flash @0x%08x (span 0x%x)...\n", flash_off, max_len);
	ret = g7615_nand_read_skip_bad(flash_off, read_max, stage, G7615_BOOT_HDR_SIZE);
	if (ret) {
		printf("g7615boot: Flash header read failed (%d)\n", ret);
		return ret;
	}

	m = rd_be32_u(stage);
	if (memcmp(stage, G7615_BOOT_HDR_MAGIC, 4) == 0) {
		const struct g7615_boot_hdr *h = (const struct g7615_boot_hdr *)stage;
		if (h->hdr_ver != G7615_BOOT_HDR_VER || h->hdr_size != G7615_BOOT_HDR_SIZE ||
		    crc32(0, stage, offsetof(struct g7615_boot_hdr, hdr_crc32)) != h->hdr_crc32)
			return -EINVAL;
		tot = h->total_len;
	} else if (m == G7615_FDT_MAGIC_BE) {
		if (fdt_check_header(stage) != 0)
			return -EINVAL;
		u32 hdr_tot = fdt_totalsize(stage);
		if (hdr_tot > G7615_BOOT_HDR_SIZE && hdr_tot <= 65536U && hdr_tot <= read_max) {
			if (g7615_nand_read_skip_bad(flash_off, read_max, stage, hdr_tot) == 0)
				tot = fit_total_span(stage, hdr_tot);
		} else {
			tot = fit_total_span(stage, G7615_BOOT_HDR_SIZE);
		}
	} else if (m == G7615_ZXBOOT_MAGIC) {
		u32 off, fit_off = 0;
		for (off = 0x240; off + 64 <= G7615_BOOT_HDR_SIZE; off += 4) {
			if (rd_be32_u(stage + off) == G7615_FDT_MAGIC_BE && fdt_check_header(stage + off) == 0) {
				fit_off = off;
				break;
			}
		}
		if (!fit_off) {
			for (off = 0x40; off < 0x240; off += 4) {
				if (rd_be32_u(stage + off) == G7615_FDT_MAGIC_BE && fdt_check_header(stage + off) == 0) {
					fit_off = off;
					break;
				}
			}
		}
		if (fit_off) {
			u32 hdr_tot = fdt_totalsize(stage + fit_off);
			if (hdr_tot > G7615_BOOT_HDR_SIZE - fit_off && hdr_tot <= 65536U &&
			    (u64)fit_off + hdr_tot <= read_max) {
				if (g7615_nand_read_skip_bad(flash_off, read_max, stage, fit_off + hdr_tot) == 0)
					tot = fit_off + fit_total_span(stage + fit_off, hdr_tot);
			} else {
				tot = fit_off + fit_total_span(stage + fit_off, G7615_BOOT_HDR_SIZE - fit_off);
			}
		}
	} else if (m == G7615_UIMAGE_MAGIC_BE) {
		u32 dsize = rd_be32_u(stage + 12);
		u64 span;
		if (dsize == 0 || dsize > read_max - 64)
			return -EINVAL;
		/* Allow up to 512 KiB appended DTB after uImage payload */
		span = 64ULL + (u64)dsize + G7615_DTB_MAX_SIZE;
		tot = (span > read_max) ? read_max : (u32)span;
	} else if (m == UBI_EC_MAGIC_BE) {
		/* OpenWrt single-UBI partition: scan full partition span for 'kernel' volume */
		u32 ubi_span = (max_len < G7615_NAND_BLOCK_SIZE) ? (g7615_nand_fence_max_off() - flash_off) : max_len;
		ret = g7615_ubi_extract_kernel(flash_off, ubi_span, stage, G7615_FLASH_STAGE_MAX, &tot);
		if (ret)
			return ret;
		return g7615_boot_bundle_ram(stage, tot);
	} else {
		/* Fallback: if flash_off is a UBI partition whose block 0 was erased (0xFF), still probe UBI volume table */
		const struct g7615_nand_part *up = g7615_nand_find_part("ubi");
		if (up && up->offset == flash_off) {
			u32 ubi_span = (max_len < G7615_NAND_BLOCK_SIZE) ? up->size : max_len;
			ret = g7615_ubi_extract_kernel(flash_off, ubi_span, stage, G7615_FLASH_STAGE_MAX, &tot);
			if (!ret)
				return g7615_boot_bundle_ram(stage, tot);
		}
		printf("g7615boot: no bootable image (FIT/UBI/ZXBOOT/uImage/G76B) @0x%08x (head=0x%08x)\n",
		       flash_off, m);
		return -ENOENT;
	}

	if (tot < 64 || tot > read_max) {
		printf("g7615boot: invalid image len %u (max %u)\n", tot, read_max);
		return -EINVAL;
	}

	printf("g7615boot: loading %u B from Flash 0x%08x...\n", tot, flash_off);
	g7615_wdt_kick();
	ret = g7615_nand_read_skip_bad(flash_off, read_max, stage, tot);
	g7615_wdt_kick();
	if (ret) {
		printf("g7615boot: Flash payload read failed (%d)\n", ret);
		return ret;
	}
	return g7615_boot_bundle_ram(stage, tot);
}


/* ============================================================================
 * M6.18 Zero-Wear Warm-Reboot Cookie Engine (DDR @ 0x9fffff80, 0 Flash writes)
 * ============================================================================ */
static char g_recovery_reason[48] = "manual";

const char *g7615_recovery_reason_str(void)
{
	return g_recovery_reason;
}

void g7615_set_recovery_reason(const char *reason)
{
	strlcpy(g_recovery_reason, (reason && reason[0]) ? reason : "manual",
		sizeof(g_recovery_reason));
}

static bool page_is_all_ff(const u8 *p, u32 n)
{
	u32 i;
	for (i = 0; i < n; i++)
		if (p[i] != 0xff)
			return false;
	return true;
}

static bool warm_cookie_is_force_httpd(void)
{
	volatile u32 *p = (volatile u32 *)G7615_WARM_COOKIE_ADDR;

	invalidate_dcache_range(G7615_WARM_COOKIE_ADDR, G7615_WARM_COOKIE_ADDR + 64UL);
	return (p[0] == G7615_WARM_HTTPD_M0 && p[1] == G7615_WARM_HTTPD_M1);
}

static void warm_cookie_set(bool force_httpd)
{
	volatile u32 *p = (volatile u32 *)G7615_WARM_COOKIE_ADDR;

	p[0] = force_httpd ? G7615_WARM_HTTPD_M0 : 0U;
	p[1] = force_httpd ? G7615_WARM_HTTPD_M1 : 0U;
	p[2] = 0U;
	p[3] = 0U;
	flush_dcache_range(G7615_WARM_COOKIE_ADDR, G7615_WARM_COOKIE_ADDR + 64UL);
}

int g7615_bootmeta_read(struct g7615_bootmeta *out)
{
	memset(out, 0, sizeof(*out));
	memcpy(out->magic, G7615_META_MAGIC, 4);
	out->ver = G7615_META_VER;
	out->seq = g7615_nand_parts_seq();
	out->active_slot = 0;
	out->try_count = 0;
	out->force_httpd = warm_cookie_is_force_httpd() ? 1 : 0;
	out->boot_mode = 1;
	strlcpy(out->last_err, g_recovery_reason, sizeof(out->last_err));
	return 0;
}

int g7615_bootmeta_write(const struct g7615_bootmeta *in)
{
	warm_cookie_set(in && in->force_httpd != 0);
	return 0;
}

int g7615_bootmeta_clear_fail(void)
{
	warm_cookie_set(false);
	g7615_set_recovery_reason("manual");
	return 0;
}

int g7615_bootmeta_set_force_httpd(u8 val)
{
	warm_cookie_set(val != 0);
	return 0;
}

static void g7615_get_slot_region(u8 slot, u32 *off, u32 *size)
{
	const struct g7615_nand_part *pt = g7615_nand_find_part(slot == 0 ? "kernel" : "kernel-b");
	if (!pt && slot == 0)
		pt = g7615_nand_find_part("kernel-a");
	if (!pt && slot == 0)
		pt = g7615_nand_find_part("ubi");
	if (pt) {
		*off = pt->offset;
		*size = pt->size;
	} else {
		*off = G7615_SLOT_A_OFF;
		*size = G7615_SLOT_SIZE;
	}
}

void g7615_slot_inspect(u8 slot, struct g7615_bundle_info *out)
{
	u32 off = 0, ssz = 0;
	static u8 hbuf[G7615_BOOT_HDR_SIZE];
	const struct g7615_boot_hdr *h;
	u32 calc_crc;

	g7615_get_slot_region(slot, &off, &ssz);
	memset(out, 0, sizeof(*out));
	out->kind = "EMPTY";
	out->err = "none";

	if (g7615_nand_read_skip_bad(off, ssz, hbuf, G7615_BOOT_HDR_SIZE)) {
		out->err = "nand_read_err";
		return;
	}
	if (page_is_all_ff(hbuf, 64)) {
		const struct g7615_nand_part *up = g7615_nand_find_part("ubi");
		if (up && up->offset == off) {
			u32 vid = 0, vo = 0, doff = 0;
			char vnm[32] = {0};
			if (ubi_find_kernel_vol_in_flash(off, ssz, &vid, vnm, &vo, &doff)) {
				out->kind = "UBI";
				out->valid = true;
				out->err = "ok";
				snprintf(out->desc, sizeof(out->desc), "UBI vol '%s' (id=%u)", vnm, vid);
				return;
			}
		}
		out->err = "empty_ff";
		return;
	}
	h = (const struct g7615_boot_hdr *)hbuf;
	if (memcmp(h->magic, G7615_BOOT_HDR_MAGIC, 4) != 0) {
		u32 m = rd_be32_u(hbuf);
		if (m == G7615_FDT_MAGIC_BE && fdt_check_header(hbuf) == 0) {
			u32 fsz = fit_total_span(hbuf, G7615_BOOT_HDR_SIZE);
			out->kind = "FIT";
			if (fdt_totalsize(hbuf) <= G7615_BOOT_HDR_SIZE && fdt_path_offset(hbuf, "/images") < 0) {
				out->err = "raw_dtb_not_fit";
			} else if (fsz >= 64 && fsz <= ssz) {
				out->valid = true;
				out->err = "ok";
				out->total_len = fsz;
				strlcpy(out->desc, "Standard FIT (.itb)", sizeof(out->desc));
			} else {
				out->err = "bad_fit_len";
			}
			return;
		}
		if (m == G7615_ZXBOOT_MAGIC) {
			out->kind = "ZXBOOT";
			out->valid = true;
			out->err = "ok";
			strlcpy(out->desc, "ZTE zxboot FIT", sizeof(out->desc));
			return;
		}
		if (m == G7615_UIMAGE_MAGIC_BE) {
			char tmp_nm[33];
			out->kind = "UIMAGE";
			out->valid = true;
			out->err = "ok";
			out->total_len = 64 + rd_be32_u(hbuf + 12);
			memcpy(tmp_nm, hbuf + 32, 32);
			tmp_nm[32] = '\0';
			sanitize_desc(out->desc, tmp_nm, sizeof(out->desc));
			return;
		}
		if (m == UBI_EC_MAGIC_BE) {
			u32 vid = 0, vo = 0, doff = 0;
			char vnm[32] = {0};
			out->kind = "UBI";
			if (ubi_find_kernel_vol_in_flash(off, ssz, &vid, vnm, &vo, &doff)) {
				out->valid = true;
				out->err = "ok";
				snprintf(out->desc, sizeof(out->desc), "UBI vol '%s' (id=%u)", vnm, vid);
			} else {
				out->err = "ubi_no_kernel_vol";
			}
			return;
		}
		out->kind = "RAW";
		out->err = "no_bootable_img";
		return;
	}
	out->kind = "G76B";
	if (h->hdr_ver != G7615_BOOT_HDR_VER || h->hdr_size != G7615_BOOT_HDR_SIZE) {
		out->err = "bad_hdr_ver";
		return;
	}
	calc_crc = crc32(0, hbuf, offsetof(struct g7615_boot_hdr, hdr_crc32));
	if (calc_crc != h->hdr_crc32) {
		out->err = "bad_hdr_crc32";
		return;
	}
	if (h->total_len <= G7615_BOOT_HDR_SIZE || h->total_len > ssz) {
		out->err = "bad_total_len";
		return;
	}
	out->valid = true;
	out->kernel_len = h->kernel_len;
	out->kernel_raw_len = h->kernel_raw_len;
	out->dtb_len = h->dtb_len;
	out->total_len = h->total_len;
	memcpy(out->desc, h->desc, sizeof(out->desc) - 1);
	out->desc[sizeof(out->desc) - 1] = '\0';
}

int g7615_boot_slot(u8 slot)
{
	u32 off = 0, ssz = 0;

	g7615_get_slot_region(slot, &off, &ssz);
	printf("g7615boot: booting Slot %c @ Flash 0x%08x (max %u KiB)...\n",
	       slot ? 'B' : 'A', off, ssz / 1024);
	return g7615_boot_flash_offset(off, ssz);
}

int g7615_autoboot_direct(void)
{
	struct g7615_bundle_info ki;
	int ret;

	printf("g7615boot: " SYZYGY_UBOOT_VERSION " zero-wear directboot [%s] cfg_blks=%u/3 (0 Flash writes)\n",
	       g7615_nand_parts_active_name(), g7615_nand_cfg_good_blocks());

	if (warm_cookie_is_force_httpd()) {
		printf("g7615boot: warm cookie SYZH @0x%08lx -> clearing & entering Web Recovery!\n",
		       G7615_WARM_COOKIE_ADDR);
		warm_cookie_set(false);
		g7615_set_recovery_reason("warm_force_httpd");
		return run_command("httpd", 0);
	}

	g7615_slot_inspect(0, &ki);
	if (!ki.valid) {
		printf("g7615boot: no bootable kernel (%s:%s) -> AUTO WEB RECOVERY!\n", ki.kind, ki.err);
		g7615_set_recovery_reason("no_valid_kernel");
		return run_command("httpd", 0);
	}
	printf("g7615boot: booting [%s] '%s' (0 Flash writes)\n", ki.kind, ki.desc);
	ret = g7615_boot_slot(0);
	printf("g7615boot: kernel boot failed (%d) -> AUTO WEB RECOVERY!\n", ret);
	g7615_set_recovery_reason("kernel_load_fail");
	return run_command("httpd", 0);
}

static int do_g7615boot(struct cmd_tbl *cmdtp, int flag, int argc,
			char *const argv[])
{
	if (argc < 2 || !strcmp(argv[1], "info")) {
		struct g7615_bundle_info bi;

		printf("G7615 M6 Direct-Boot Engine:\n");
		printf("  PSCI SRAM runtime : %s (sha256=%s)\n",
		       g_psci_ready ? "VERIFIED" : "NOT READY", g_psci_sha_hex);
		printf("  Upload RAM buffer : 0x%08lx (%lu MiB max)\n",
		       G7615_UPLOAD_ADDR, G7615_UPLOAD_MAX / (1024 * 1024));
		printf("  Dump RAM scratch  : 0x%08lx (%lu MiB max)\n",
		       G7615_DUMP_ADDR, G7615_DUMP_MAX / (1024 * 1024));
		g7615_bundle_inspect((const u8 *)G7615_UPLOAD_ADDR, G7615_UPLOAD_MAX, &bi);
		printf("  RAM @0x%08lx   : kind=%s valid=%s desc='%s' err=%s\n",
		       G7615_UPLOAD_ADDR, bi.kind, bi.valid ? "YES" : "NO",
		       bi.desc, bi.err);
		{
			struct g7615_bootmeta m;
			struct g7615_bundle_info sa;
			g7615_bootmeta_read(&m);
			g7615_slot_inspect(0, &sa);
			printf("  Layout / cfg pool : %s @0x%08x (%u/3 blks) seq=%u warm_httpd=%u err='%s'\n",
			       g7615_nand_parts_active_name(), G7615_CFG_POOL_OFF,
			       g7615_nand_cfg_good_blocks(), m.seq, m.force_httpd, m.last_err);
			printf("  Active Slot @0x%08x: %s valid=%s desc='%s' (%u B)\n",
			       G7615_SLOT_A_OFF, sa.kind, sa.valid ? "YES" : "NO", sa.desc, sa.total_len);
		}
		return 0;
	}

	if (!strcmp(argv[1], "auto"))
		return g7615_autoboot_direct() ? CMD_RET_FAILURE : 0;

	if (!strcmp(argv[1], "slot") && argc >= 3) {
		u8 s = (argv[2][0] == 'b' || argv[2][0] == 'B' || argv[2][0] == '1') ? 1 : 0;
		return g7615_boot_slot(s) ? CMD_RET_FAILURE : 0;
	}

	if (!strcmp(argv[1], "meta")) {
		struct g7615_bootmeta m;
		if (argc >= 3 && !strcmp(argv[2], "clear")) {
			printf("bootmeta clear -> %d\n", g7615_bootmeta_clear_fail());

		} else if (argc >= 3 && !strcmp(argv[2], "force-httpd")) {
			printf("bootmeta force-httpd=1 -> %d\n", g7615_bootmeta_set_force_httpd(1));
		} else if (argc >= 3 && !strcmp(argv[2], "fail-inc")) {
			g7615_bootmeta_read(&m);
			m.try_count++;
			printf("bootmeta try_count=%u -> %d\n", m.try_count, g7615_bootmeta_write(&m));
		}
		g7615_bootmeta_read(&m);
		printf("bootmeta: seq=%u slot=%c try=%u/%u force_httpd=%u err='%s'\n",
		       m.seq, m.active_slot ? 'B' : 'A', m.try_count,
		       G7615_BOOT_MAX_TRIES, m.force_httpd, m.last_err);
		return 0;
	}

	if (!strcmp(argv[1], "ram")) {
		ulong addr = G7615_UPLOAD_ADDR;
		ulong len = G7615_UPLOAD_MAX;

		if (argc >= 3)
			addr = hextoul(argv[2], NULL);
		if (argc >= 4)
			len = hextoul(argv[3], NULL);
		return g7615_boot_bundle_ram((const u8 *)addr, (u32)len) ? CMD_RET_FAILURE : 0;
	}

	if (!strcmp(argv[1], "flash") && argc >= 3) {
		u32 off = (u32)hextoul(argv[2], NULL);
		u32 mlen = (argc >= 4) ? (u32)hextoul(argv[3], NULL) : G7615_FLASH_STAGE_MAX;

		return g7615_boot_flash_offset(off, mlen) ? CMD_RET_FAILURE : 0;
	}

	return CMD_RET_USAGE;
}

U_BOOT_CMD(
	g7615boot, 4, 0, do_g7615boot,
	"G7615 V1 M6 direct-boot Linux 7.3.4 (EL3 PSCI + G76B)",
	"info                      - show PSCI & RAM bundle status\n"
	"g7615boot ram [addr [len]]- verify & direct-boot G76B from RAM (default 0x91000000)\n"
	"g7615boot flash <off> [ml]- load & direct-boot G76B from SPI-NAND offset"
);
