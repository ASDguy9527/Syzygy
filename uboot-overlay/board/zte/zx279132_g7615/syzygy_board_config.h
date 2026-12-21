/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Syzygy Open Boot Standard (SOBS v1.0) — Board & Platform Profile Header
 *
 * Target Family: ZTE ZX279132 (132s) — G7615 V1 / HX5-FM1Pro / G301-XG
 *
 * Porting Guide (for other ZTE ZX279132 / ZX279133 devices):
 *   1. Inspect stock `/proc/mtd` on the target device.
 *   2. Set SYZYGY_FENCE_MIN_OFF to the 128 KiB-aligned end of the last
 *      factory/calibration/immutable partition (e.g., 13 MiB on G7615 V1,
 *      23 MiB on G7615 V2).
 *   3. Verify mtd1 dual-slot offsets and low-wear config pool tail blocks.
 *   4. Update board GPIO pins (keys & LEDs) and 2.5G PHY driver hooks.
 *   5. SYZYGY_FENCE_MAX is derived dynamically at boot as (chip_size - 1 MiB)
 *      to protect the tail NAND BBT reserved region across 128/256 MiB chips.
 */
#ifndef __SYZYGY_BOARD_CONFIG_H__
#define __SYZYGY_BOARD_CONFIG_H__

/* ==================== Bootloader Identity & Spec Version ==================== */
#define SYZYGY_UBOOT_VERSION		"M6.19-OPEN"
#define SYZYGY_SPEC_VERSION		"1.0"
#define SYZYGY_SOC_NAME			"zx279132"
#define SYZYGY_BOARD_MODEL		"ZTE G7615 V1 (ZX279132)"
#define SYZYGY_DEFAULT_LAYOUT_NAME	"prod-single-104"

/* ==================== SPI-NAND Geometry & Hardware Fence ==================== */
#define SYZYGY_NAND_PAGE_SIZE		2048U
#define SYZYGY_NAND_OOB_SIZE		128U
#define SYZYGY_NAND_PAGES_PER_BLK	64U
#define SYZYGY_NAND_BLOCK_SIZE		(SYZYGY_NAND_PAGE_SIZE * SYZYGY_NAND_PAGES_PER_BLK) /* 128 KiB */
#define SYZYGY_DEFAULT_NAND_MIB		256U		/* Unknown-chip fallback size (MiB) */

/*
 * Immutable Platform Zone [0x00000000 .. SYZYGY_FENCE_MIN_OFF):
 *   0x00000000..0x001c0000  Stage-1 + Stock U-Boot + Primary/Backup Patch
 *   0x001c0000..0x00280000  Dual Syzygy U-Boot Slots A/B (/uboot-update only)
 *   0x00280000..0x002a0000  Stock U-Boot Env Blk 20 (LOCKED)
 *   0x002a0000..0x00300000  Zero-Wear G76P Config Pool Blk 21..23 (SYSTEM)
 *   0x00300000..0x00d00000  Factory param_tags (PON/BOB) + WLAN caldata (LOCKED)
 */
#define SYZYGY_MTD1_SIZE		0x00300000U	/* 3 MiB stock u-boot MTD */
#define SYZYGY_STOCK_ENV_OFF		0x00280000U	/* Stock U-Boot env Blk 20 */
#define SYZYGY_STOCK_ENV_SIZE		0x00020000U	/* 128 KiB */
#define SYZYGY_FENCE_MIN_OFF		0x00d00000U	/* 13 MiB */
#define SYZYGY_BBT_TAIL_SIZE		0x00100000U	/* 1 MiB (8 blocks) tail BBT guard */
#define SYZYGY_FENCE_MAX_CAP_OFF	0x1ff00000U	/* Up to 511 MiB (chip_size - 1 MiB at boot) */

#define SYZYGY_FENCE_MIN_PAGE		(SYZYGY_FENCE_MIN_OFF / SYZYGY_NAND_PAGE_SIZE)
#define SYZYGY_FENCE_MIN_BLK		(SYZYGY_FENCE_MIN_OFF / SYZYGY_NAND_BLOCK_SIZE)
#define SYZYGY_FENCE_MAX_CAP_PAGE	(SYZYGY_FENCE_MAX_CAP_OFF / SYZYGY_NAND_PAGE_SIZE)
#define SYZYGY_FENCE_MAX_CAP_BLK	(SYZYGY_FENCE_MAX_CAP_OFF / SYZYGY_NAND_BLOCK_SIZE)

/* ==================== Dual U-Boot Slots (mtd1) ==================== */
#define SYZYGY_UBOOT_SLOT_A_OFF		0x001c0000U
#define SYZYGY_UBOOT_SLOT_B_OFF		0x00220000U
#define SYZYGY_UBOOT_SLOT_MAX_LEN	0x00040000U	/* 256 KiB per slot */
#define SYZYGY_UBOOT_REGION_SIZE	(SYZYGY_STOCK_ENV_OFF - SYZYGY_UBOOT_SLOT_A_OFF) /* 768 KiB */
#define SYZYGY_UBOOT_SLOT_A_MIN_PAGE	(SYZYGY_UBOOT_SLOT_A_OFF / SYZYGY_NAND_PAGE_SIZE)
#define SYZYGY_UBOOT_SLOT_A_MAX_PAGE	((SYZYGY_UBOOT_SLOT_A_OFF + SYZYGY_UBOOT_SLOT_MAX_LEN) / SYZYGY_NAND_PAGE_SIZE)
#define SYZYGY_UBOOT_SLOT_B_MIN_PAGE	(SYZYGY_UBOOT_SLOT_B_OFF / SYZYGY_NAND_PAGE_SIZE)
#define SYZYGY_UBOOT_SLOT_B_MAX_PAGE	((SYZYGY_UBOOT_SLOT_B_OFF + SYZYGY_UBOOT_SLOT_MAX_LEN) / SYZYGY_NAND_PAGE_SIZE)

/* ==================== Zero-Wear Config Pool (mtd1 Tail) ==================== */
#define SYZYGY_CFG_MIN_BLK		21U
#define SYZYGY_CFG_MAX_BLK		24U		/* Blk 23 -> 22 -> 21 (reverse priority) */
#define SYZYGY_CFG_POOL_OFF		(SYZYGY_CFG_MIN_BLK * SYZYGY_NAND_BLOCK_SIZE)
#define SYZYGY_CFG_POOL_SIZE		((SYZYGY_CFG_MAX_BLK - SYZYGY_CFG_MIN_BLK) * SYZYGY_NAND_BLOCK_SIZE)

/* Legacy M6.17 G76P migration source (read-only one-time scan) */
#define SYZYGY_LEGACY_BOOTMETA_OFF	0x01900000U
#define SYZYGY_LEGACY_BOOTMETA_SIZE	0x00100000U

/* ==================== Default OS Pool Geometry (Derived from FENCE_MIN) ==================== */
#define SYZYGY_DEFAULT_KERNEL_OFF	SYZYGY_FENCE_MIN_OFF
#define SYZYGY_DEFAULT_KERNEL_SIZE	0x00c00000U	/* 12 MiB */
/* Optional gap between kernel and UBI/rootfs (1 MiB on G7615 V1 for legacy ZWRT DTS; 0 on new boards) */
#define SYZYGY_KERNEL_DATA_GAP		0x00100000U
#define SYZYGY_DEFAULT_DATA_OFF		(SYZYGY_DEFAULT_KERNEL_OFF + SYZYGY_DEFAULT_KERNEL_SIZE + SYZYGY_KERNEL_DATA_GAP)
#define SYZYGY_DEFAULT_ROOTFS_SIZE	0x06800000U	/* 104 MiB (dual-UBI preset on >=256 MiB NAND) */
#define SYZYGY_DEFAULT_DATA2_OFF	(SYZYGY_DEFAULT_DATA_OFF + SYZYGY_DEFAULT_ROOTFS_SIZE)

/* ==================== Zero-Wear Warm-Reboot Cookie (DDR) ==================== */
#define SYZYGY_WARM_COOKIE_ADDR		0x9fffff80UL
#define SYZYGY_WARM_COOKIE_SIZE		0x00000020U
#define SYZYGY_WARM_HTTPD_M0		0x53595a48U	/* "SYZH" */
#define SYZYGY_WARM_HTTPD_M1		0xaca6a5b7U	/* ~0x53595a48 */

/* ==================== Board GPIOs (Active-Low Keys & LEDs) ==================== */
#define SYZYGY_GPIO_BASE		0x10d10000UL
#define SYZYGY_GPIO_KEY_WLAN		1U
#define SYZYGY_GPIO_KEY_WPS		20U
#define SYZYGY_GPIO_KEY_RESET		26U
#define SYZYGY_GPIO_LED_WPS		38U
#define SYZYGY_GPIO_LED_POWER		50U

#endif /* __SYZYGY_BOARD_CONFIG_H__ */
