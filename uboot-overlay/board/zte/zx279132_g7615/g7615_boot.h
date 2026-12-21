/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef __G7615_BOOT_H
#define __G7615_BOOT_H

#include <linux/types.h>

#define G7615_BOOT_HDR_MAGIC	"G76B"
#define G7615_BOOT_HDR_SIZE	4096U
#define G7615_BOOT_HDR_VER	1U

#define G7615_KERNEL_LOAD_ADDR	0x80200000UL
#define G7615_KERNEL_MAX_RAW	0x03000000UL	/* 48 MiB max uncompressed Image (safe below 0x83f00000 DTB) */
#define G7615_DTB_LOAD_ADDR	0x83f00000UL
#define G7615_DTB_MAX_SIZE	0x00080000UL	/* 512 KiB max DTB */
#define G7615_FLASH_STAGE_ADDR	0x84000000UL
#define G7615_FLASH_STAGE_MAX	0x02000000UL	/* 32 MiB max Flash kernel/FIT/UBI stage */
#define G7615_RAMDISK_LOAD_ADDR	0x86000000UL
#define G7615_RAMDISK_MAX_SIZE	0x02000000UL	/* 32 MiB max initramfs/ramdisk */

/* Upload buffer at 0x91000000..0x9d000000 (192 MiB): disjoint from 0x88000000 PSCI & 0x90000000 NPU DMA */
#define G7615_UPLOAD_ADDR	0x91000000UL
#define G7615_UPLOAD_MAX	(192UL * 1024 * 1024)

/* Read-only NAND dump scratch at 0x89000000..0x8d000000 (64 MiB): disjoint from upload buffer */
#define G7615_DUMP_ADDR		0x89000000UL
#define G7615_DUMP_MAX		(32UL * 1024 * 1024)

struct g7615_boot_hdr {
	u8  magic[4];		/* "G76B" */
	u32 hdr_ver;		/* 1 */
	u32 hdr_size;		/* 4096 */
	u32 flags;		/* bit0 = gzip */
	u32 kernel_off;		/* 4096 */
	u32 kernel_len;
	u32 kernel_raw_len;
	u32 dtb_off;
	u32 dtb_len;
	u32 total_len;
	u8  payload_sha256[32];
	char desc[64];
	u32 hdr_crc32;
} __packed;

struct g7615_bundle_info {
	bool valid;
	const char *kind;	/* "G76B", "FIT", "ZXBOOT", "UIMAGE", "UBI", "G76F", "RAW" */
	const char *err;
	char desc[64];
	u32 kernel_len;
	u32 kernel_raw_len;
	u32 dtb_len;
	u32 total_len;
};

/* Power-fail-atomic dual-block bootmeta record (padded to 2048 B NAND page) */
#define G7615_META_MAGIC	"G76M"
#define G7615_META_VER		1U

struct g7615_bootmeta {
	u8  magic[4];
	u32 ver;
	u32 seq;
	u8  active_slot;	/* 0 = kernel_a, 1 = kernel_b */
	u8  try_count;		/* auto-httpd when >= G7615_BOOT_MAX_TRIES (8), then reset to 0 */
	u8  force_httpd;	/* 1 = enter Web Recovery on next boot */
	u8  boot_mode;		/* 0 = stock fallback, 1 = direct 7.3.4 */
	char last_err[40];
	u32 crc32;
} __packed;

void g7615_psci_capture(void);
bool g7615_psci_is_ready(void);
const char *g7615_psci_sha256_str(void);

/* G76F v1 single-package combo firmware bundle (256-byte header) */
#define G7615_COMBO_MAGIC	"G76F"
#define G7615_COMBO_VER		1U
#define G7615_COMBO_HDR_SIZE	256U
#define G7615_COMBO_F_KERNEL	(1U << 0)
#define G7615_COMBO_F_ROOTFS	(1U << 1)
#define G7615_COMBO_F_OVERLAY	(1U << 2)
#define G7615_COMBO_F_ALL	(G7615_COMBO_F_KERNEL | G7615_COMBO_F_ROOTFS | G7615_COMBO_F_OVERLAY)

struct g7615_combo_hdr {
	u8  magic[4];		/* "G76F" */
	u32 ver;		/* 1 */
	u32 hdr_size;		/* 256 */
	u32 flags;		/* bit0=kernel, bit1=rootfs, bit2=overlay */
	u32 total_size;		/* exact bundle file length */
	u32 kernel_off;
	u32 kernel_len;
	u32 rootfs_off;
	u32 rootfs_len;
	u32 overlay_off;
	u32 overlay_len;
	u32 reserved[5];
	u8  kernel_sha256[32];
	u8  rootfs_sha256[32];
	u8  overlay_sha256[32];
	char desc[64];
	u8  pad[28];
	u32 hdr_crc32;		/* crc32(0, hdr, 252) */
} __packed;

struct g7615_combo_info {
	bool valid;
	const char *pkg_kind;
	const char *err;
	u32 flags;
	u32 total_size;
	u32 kernel_off;
	u32 kernel_len;
	u32 rootfs_off;
	u32 rootfs_len;
	u32 overlay_off;
	u32 overlay_len;
	char desc[64];
};

void g7615_bundle_inspect(const u8 *buf, u32 buf_len, struct g7615_bundle_info *out);
void g7615_combo_inspect(const u8 *buf, u32 buf_len, struct g7615_combo_info *out);
int g7615_boot_bundle_ram(const u8 *buf, u32 buf_len);
int g7615_boot_flash_offset(u32 flash_off, u32 max_len);


#include "syzygy_board_config.h"

#define G7615_BOOT_MAX_TRIES	8U
#define G7615_WARM_COOKIE_ADDR	SYZYGY_WARM_COOKIE_ADDR
#define G7615_WARM_HTTPD_M0	SYZYGY_WARM_HTTPD_M0
#define G7615_WARM_HTTPD_M1	SYZYGY_WARM_HTTPD_M1

int g7615_bootmeta_read(struct g7615_bootmeta *out);
int g7615_bootmeta_write(const struct g7615_bootmeta *in);
int g7615_bootmeta_clear_fail(void);
int g7615_bootmeta_set_force_httpd(u8 val);
void g7615_slot_inspect(u8 slot, struct g7615_bundle_info *out);
int g7615_boot_slot(u8 slot);
int g7615_autoboot_direct(void);
const char *g7615_recovery_reason_str(void);
void g7615_set_recovery_reason(const char *reason);

#endif /* __G7615_BOOT_H */
