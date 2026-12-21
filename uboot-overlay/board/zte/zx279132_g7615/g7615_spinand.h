/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef __G7615_SPINAND_H
#define __G7615_SPINAND_H

#include <linux/types.h>

#include "syzygy_board_config.h"

#define G7615_NAND_PAGE_SIZE		SYZYGY_NAND_PAGE_SIZE
#define G7615_NAND_OOB_SIZE		SYZYGY_NAND_OOB_SIZE
#define G7615_NAND_PAGES_PER_BLK	SYZYGY_NAND_PAGES_PER_BLK
#define G7615_NAND_BLOCK_SIZE		SYZYGY_NAND_BLOCK_SIZE
#define G7615_NAND_TOTAL_SIZE		(256UL * 1024 * 1024)

/* Standardized single-pool zero-wear geometry (aliases to syzygy_board_config.h) */
#define G7615_LAYOUT_NAME		SYZYGY_DEFAULT_LAYOUT_NAME
#define G7615_FENCE_MIN_OFF		SYZYGY_FENCE_MIN_OFF
#define G7615_FENCE_MAX_OFF		SYZYGY_FENCE_MAX_CAP_OFF
#define G7615_FENCE_MIN_PAGE		SYZYGY_FENCE_MIN_PAGE
#define G7615_FENCE_MAX_PAGE		SYZYGY_FENCE_MAX_CAP_PAGE
#define G7615_FENCE_MIN_BLK		SYZYGY_FENCE_MIN_BLK
#define G7615_FENCE_MAX_BLK		SYZYGY_FENCE_MAX_CAP_BLK
#define G7615_SLOT_A_OFF		SYZYGY_DEFAULT_KERNEL_OFF
#define G7615_SLOT_SIZE			SYZYGY_DEFAULT_KERNEL_SIZE
#define G7615_CFG_MIN_BLK		SYZYGY_CFG_MIN_BLK
#define G7615_CFG_MAX_BLK		SYZYGY_CFG_MAX_BLK
#define G7615_CFG_POOL_OFF		SYZYGY_CFG_POOL_OFF
#define G7615_CFG_POOL_SIZE		SYZYGY_CFG_POOL_SIZE
#define G7615_BOOTMETA_OFF		SYZYGY_LEGACY_BOOTMETA_OFF
#define G7615_BOOTMETA_SIZE		SYZYGY_LEGACY_BOOTMETA_SIZE

struct g7615_nand_info {
	bool ready;
	u32 spifc_ver;
	u32 spifc_timing;
	u8 id[3];
	u8 sr1;
	u8 sr2;
	u8 sr3;
	const char *model;
	u32 size_mib;
	u32 block_size;
	u32 page_size;
	u32 oob_size;
	u8 planes_per_lun;
	u8 ecc_mode;
	u8 chip_flags;
};

enum g7615_ecc_mode {
	G7615_ECC_STD_2BIT = 0,		/* SR3[5:4]: 0=clean, 1=corr, 2=uncor, 3=high */
	G7615_ECC_MICRON_3BIT = 1,	/* SR3[6:4]: 0=clean, 2=uncor, 5=high (MT29F2G01, DS35Q2GB) */
	G7615_ECC_SKYHIGH_2BIT = 2,	/* SR3[5:4]: 0=clean, 1=corr, 2=high(3-6b), 3=uncor (S35ML02G300) */
	G7615_ECC_3BIT_7UNCOR = 3,	/* SR3[6:4]: 0=clean, 1..4=corr, 5..6=high, 7=uncor (FM25G02B, F35SQB002G) */
	G7615_ECC_2BIT_3UNCOR = 4,	/* SR3[5:4]: 0=clean, 1=corr, 2..3=uncor (F35SQA002G) */
	G7615_ECC_XTX_4BIT = 5,		/* SR3[5:2]: 0=clean, 1..7=corr, 8=uncor, 12=high (XT26G02A) */
};

#define G7615_SPINAND_F_SKYHIGH_UNLOCK	BIT(0)
#define G7615_SPINAND_F_NO_RAW_ECC	BIT(1)
#define G7615_SPINAND_F_DUAL_DIE	BIT(2)

struct g7615_nand_part {
	const char *name;
	u32 offset;
	u32 size;
	const char *policy;	/* "LOCKED", "M5-SELF-LOCKED", "WRITABLE" */
	const char *note;
};

struct g7615_nand_hash_res {
	u32 offset;
	u32 length;
	u32 pages_read;
	u32 bad_blocks;
	u32 ecc_corrected;
	u32 ecc_uncorrectable;
	bool all_ff;
	ulong elapsed_ms;
	char sha256[65];
};

struct g7615_nand_write_res {
	u32 offset;
	u32 written_bytes;
	u32 blocks_erased;
	u32 bad_skipped;
	u32 bad_marked;
	u32 tail_erased;
	u32 pages_verified;
	ulong elapsed_ms;
	int err;
	u32 fail_off;
};

extern u32 g_g7615_boot_mode;

int g7615_nand_init(void);
const struct g7615_nand_info *g7615_nand_get_info(void);
const struct g7615_nand_part *g7615_nand_get_parts(unsigned int *count);
const struct g7615_nand_part *g7615_nand_find_part(const char *name);
const struct g7615_nand_part *g7615_nand_find_writable_part(const char *name);
int g7615_nand_read_skip_bad(u32 start_off, u32 max_region, u8 *dst, u32 req_len);
int g7615_nand_read_skip_bad_ex(u32 start_off, u32 max_region, u8 *dst, u32 req_len,
				u32 *actual_len, u32 *bad_skipped);
int g7615_nand_read_page(u32 page, u8 *buf, u32 col, u32 len, u8 *ecc_sts);
bool g7615_nand_is_bad_block(u32 block);
int g7615_nand_mark_bad_fenced(u32 block);
int g7615_nand_hash_range(u32 offset, u32 length, struct g7615_nand_hash_res *res);
int g7615_nand_hash_skip_bad(u32 offset, u32 max_region, u32 req_len,
			     struct g7615_nand_hash_res *res);
int g7615_nand_erase_block_fenced(u32 block);
int g7615_nand_program_page_fenced(u32 page, const u8 *buf);
int g7615_nand_write_part_fenced(const char *part_name, const u8 *src, u32 len,
				 struct g7615_nand_write_res *res);
int g7615_nand_test_fence(void);
const char *g7615_boot_mode_str(void);
void g7615_wdt_kick(void);
void g7615_nand_prepare_for_linux(void);


#define G7615_MAX_PARTS			16U
#define G7615_PART_NAME_MAX		24U
#define G7615_HEALTH_BAD_LIST_MAX	48U

/* Power-fail-atomic dynamic writable partition table (stored in bootmeta blocks 2 & 3) */
#define G7615_PART_MAGIC		"G76P"
#define G7615_PART_VER			1U
#define G7615_PART_MAX_CUSTOM		10U

struct g7615_part_entry {
	char name[G7615_PART_NAME_MAX];
	u32  offset;
	u32  size;
} __packed;

struct g7615_part_table_rec {
	u8   magic[4];
	u32  ver;
	u32  seq;
	u32  count;
	struct g7615_part_entry entries[G7615_PART_MAX_CUSTOM];
	u32  crc32;
} __packed;

struct g7615_nand_erase_res {
	u32   offset;
	u32   length;
	u32   blocks_erased;
	u32   bad_skipped;
	u32   bad_marked;
	ulong elapsed_ms;
	int   err;
	u32   fail_off;
};

struct g7615_nand_health {
	u32   total_blocks;
	u32   good_blocks;
	u32   bad_blocks;
	u32   bad_list[G7615_HEALTH_BAD_LIST_MAX];
	u32   erased_blocks;
	u32   used_blocks;
	u32   ecc_clean;
	u32   ecc_corrected;
	u32   ecc_high_wear;
	u32   ecc_uncorrectable;
	u32   part_bad[G7615_MAX_PARTS];
	u32   health_score;	/* 0..100 */
	const char *verdict;	/* "EXCELLENT", "GOOD", "WARN", "DEGRADED" */
	ulong elapsed_ms;
};

int g7615_nand_health_scan(struct g7615_nand_health *out);
int g7615_nand_erase_range_fenced(u32 offset, u32 length,
				  struct g7615_nand_erase_res *res);
int g7615_nand_write_range_fenced(u32 offset, u32 max_len,
				  const u8 *src, u32 len,
				  struct g7615_nand_write_res *res);

#define G7615_UBI_MAX_VOLS_WRITE	4U

struct g7615_ubi_vol_spec {
	const char *name;
	const u8 *data;
	u32 len;
	bool autoresize;
};

int g7615_nand_write_ubi_fenced(const char *part_name,
				const struct g7615_ubi_vol_spec *vols,
				u32 nvols,
				struct g7615_nand_write_res *res);
bool g7615_nand_part_has_standalone_ubi_vol(const char *part_name,
					    const char *want_vol);
bool g7615_nand_parts_is_custom(void);
u32 g7615_nand_parts_seq(void);
u32 g7615_nand_cfg_good_blocks(void);
const char *g7615_nand_parts_active_name(void);
int g7615_nand_parts_apply_preset(const char *preset, bool save);
int g7615_nand_parts_apply_spec(const char *spec, bool save, char *err_buf, size_t err_sz);

/* Safe dual-slot U-Boot self-update (ONLY Slot A 0x1c0000 & Slot B 0x220000) */
#define G7615_UBOOT_SLOT_A_OFF		SYZYGY_UBOOT_SLOT_A_OFF
#define G7615_UBOOT_SLOT_B_OFF		SYZYGY_UBOOT_SLOT_B_OFF
#define G7615_UBOOT_SLOT_MAX_LEN	SYZYGY_UBOOT_SLOT_MAX_LEN
#define G7615_UBOOT_MASK_A		BIT(0)
#define G7615_UBOOT_MASK_B		BIT(1)
#define G7615_UBOOT_MASK_BOTH		(G7615_UBOOT_MASK_A | G7615_UBOOT_MASK_B)

struct g7615_uboot_upd_res {
	bool slot_b_ok;
	bool slot_a_ok;
	u32  written_bytes;
	u32  data_size;
	u32  data_crc32;
	char image_name[33];
	u8   lan_ip[4];
	bool lan_ip_valid;
	ulong elapsed_ms;
	int  err;
	char err_msg[96];
};

u32 g7615_nand_fence_max_off(void);
u32 g7615_nand_fence_max_page(void);
u32 g7615_nand_fence_max_blk(void);
void g7615_nand_fence_str(char *buf, size_t sz);
bool g7615_nand_is_uboot_uimage(const u8 *img, u32 len, char *name_out, size_t name_sz);
int g7615_nand_selfupdate_uboot(u32 slot_mask, u8 *img, u32 len,
				const u8 *override_ip,
				struct g7615_uboot_upd_res *res);
int g7615_nand_set_lan_ip(const u8 new_ip[4], struct g7615_uboot_upd_res *res);
void g7615_eth_get_lan1_phy_str(char *buf, size_t sz);

#endif /* __G7615_SPINAND_H */
