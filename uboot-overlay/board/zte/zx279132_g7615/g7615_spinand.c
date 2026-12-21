// SPDX-License-Identifier: GPL-2.0+
/*
 * ZTE ZXHN G7615 V1 (ZX279132) Bare-Metal Hardware-Fenced SPI-NAND Driver (`spifc @ 0x10d0f000`)
 *
 * Register layout & warm-PIO sequence verified on live 192.168.188.1 (`g7615-warm-spifc`):
 *   - Inherits stock U-Boot clocks, pinmux, chip-select & TIMING (0x00000889)
 *   - 3-Layer Permanent Hardware Write Fence:
 *       Controller-level `spifc_exec()` refuses Block Erase (0xD8) and Program Execute (0x10)
 *       for ANY page outside [0x08e00, 0x1fe00) == physical bytes [0x04700000, 0x0ff00000).
 *       Stock signed boot/config/4.19 kernel AND our own U-Boot slot [0x1c0000..0x280000)
 *       are permanently write-blocked.
 */

#include <command.h>
#include <env.h>
#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <vsprintf.h>
#include <asm/io.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/string.h>
#include <u-boot/sha256.h>
#include <u-boot/crc.h>
#include "g7615_spinand.h"

#define SPIFC_BASE		0x10d0f000UL
#define SPIFC_VERSION		0x00
#define SPIFC_START		0x04
#define SPIFC_ENABLE		0x08
#define SPIFC_CTRL0		0x0c
#define SPIFC_CTRL1		0x10
#define SPIFC_CTRL2		0x14
#define SPIFC_LENGTH		0x18
#define SPIFC_ADDRESS		0x1c
#define SPIFC_OPCODE		0x20
#define SPIFC_TIMING		0x24
#define SPIFC_INT_ENABLE	0x28
#define SPIFC_INT_RAW		0x2c
#define SPIFC_INT_CLEAR		0x30
#define SPIFC_FIFO_STATUS	0x34
#define SPIFC_FIFO_DATA		0x38

#define SPIFC_EXPECTED_VER	0x01040000U

/* SPI-NAND opcodes */
#define SPINAND_CMD_READ_ID	0x9f
#define SPINAND_CMD_GET_FEAT	0x0f
#define SPINAND_CMD_SET_FEAT	0x1f
#define SPINAND_CMD_PAGE_READ	0x13
#define SPINAND_CMD_READ_FAST	0x0b
#define SPINAND_CMD_WREN	0x06
#define SPINAND_CMD_PROG_LOAD	0x02
#define SPINAND_CMD_PROG_EXEC	0x10
#define SPINAND_CMD_BLK_ERASE	0xd8
#define SPINAND_CMD_DIE_SEL	0xc2

/* WPS green LED (GPIO 38, active-low) for flashing progress feedback */
#define G7615_GPIO_BASE		0x10d10000UL
#define G7615_GPIO_LED_WPS	38

static struct g7615_nand_info g_nand;
static u8 g_cur_die = 0xff;

/* Scoped Layer-3 token: ONLY set inside g7615_nand_selfupdate_uboot() for 0x1c0000 or 0x220000 */
static u32 g_uboot_unlock_min_page;
static u32 g_uboot_unlock_max_page;
/* Scoped Layer-3 token: ONLY set inside g7615_parts_save/clear_flash() for Blk 21..23 */
#define G7615_CFG_ARM_TOKEN	0x47373650U
static u32 g_cfg_write_armed;
/* Dynamic upper write-fence bound: min(chip_size - 1 MiB BBT, SYZYGY_FENCE_MAX_CAP_OFF) */
static u32 g_fence_max_off = SYZYGY_FENCE_MAX_CAP_OFF;

u32 g7615_nand_fence_max_off(void) { return g_fence_max_off; }
u32 g7615_nand_fence_max_page(void) { return g_fence_max_off / G7615_NAND_PAGE_SIZE; }
u32 g7615_nand_fence_max_blk(void) { return g_fence_max_off / G7615_NAND_BLOCK_SIZE; }
void g7615_nand_fence_str(char *buf, size_t sz)
{
	snprintf(buf, sz, "FENCED [0x%08x..0x%08x)", G7615_FENCE_MIN_OFF, g_fence_max_off);
}
static u8 g_page_buf[G7615_NAND_PAGE_SIZE];
static u8 g_verify_buf[G7615_NAND_PAGE_SIZE];
/* Lazy 2048-block in-RAM BBT cache (512 B total): cuts SPI-NAND BBM reads to <=1/block/boot */
static u8 g_bbt_known[256];
static u8 g_bbt_bad[256];

static inline void bbt_set(u32 blk, bool bad)
{
	if (blk < 2048U) {
		g_bbt_known[blk >> 3] |= (u8)(1U << (blk & 7U));
		if (bad)
			g_bbt_bad[blk >> 3] |= (u8)(1U << (blk & 7U));
		else
			g_bbt_bad[blk >> 3] &= (u8)~(1U << (blk & 7U));
	}
}

/* Verified G7615 V1 (256 MiB W25N02KVZEIR) flash layout & permanent write-protection map */
static const struct g7615_nand_part g_g7615_parts[] = {
	{ "stock-stage1-uboot", 0x00000000U, SYZYGY_UBOOT_SLOT_A_OFF, "LOCKED",
	  "Stage-1 + Stock U-Boot + Flash Patch (PERMANENTLY LOCKED)" },
	{ "m5-uboot-slot",      SYZYGY_UBOOT_SLOT_A_OFF, SYZYGY_UBOOT_REGION_SIZE, "UBOOT-SAFE-UPDATE",
	  "Dual Syzygy U-Boot slots A/B (uImage CRC32 guarded /uboot-update only)" },
	{ "stock-uboot-env",    SYZYGY_STOCK_ENV_OFF, SYZYGY_STOCK_ENV_SIZE, "LOCKED",
	  "Stock U-Boot environment (128 KiB, LOCKED)" },
	{ "syzygy-cfg",         SYZYGY_CFG_POOL_OFF, SYZYGY_CFG_POOL_SIZE, "SYSTEM",
	  "Low-wear G76P config pool (mtd1 tail, 0 writes on normal boot)" },
	{ "stock-factory-ro",   SYZYGY_MTD1_SIZE, SYZYGY_FENCE_MIN_OFF - SYZYGY_MTD1_SIZE, "LOCKED",
	  "Factory param_tags (PON/BOB) + WLAN caldata (PERMANENTLY LOCKED)" },
	{ "kernel",             SYZYGY_DEFAULT_KERNEL_OFF, SYZYGY_DEFAULT_KERNEL_SIZE, "WRITABLE",
	  "Primary kernel+DTB slot (contiguous OS pool)" },
	{ "rootfs",             SYZYGY_DEFAULT_DATA_OFF, SYZYGY_DEFAULT_ROOTFS_SIZE, "WRITABLE",
	  "Dedicated SquashFS UBI rootfs volume" },
	{ "rootfs_data",        SYZYGY_DEFAULT_DATA2_OFF, SYZYGY_FENCE_MAX_CAP_OFF - SYZYGY_DEFAULT_DATA2_OFF, "WRITABLE",
	  "Dedicated UBIFS overlay (dynamically clamped to chip_size - 1 MiB)" },
	{ "nand-bbt-reserved",  SYZYGY_FENCE_MAX_CAP_OFF, SYZYGY_BBT_TAIL_SIZE, "LOCKED",
	  "Tail bad-block table reserved area (1 MiB, LOCKED)" },
};

static inline u32 spifc_rd(u32 reg)
{
	return readl((void __iomem *)(SPIFC_BASE + reg));
}

static inline void spifc_wr(u32 reg, u32 val)
{
	writel(val, (void __iomem *)(SPIFC_BASE + reg));
}

static void nand_led_set(bool on)
{
	ulong bank = G7615_GPIO_BASE + (ulong)(G7615_GPIO_LED_WPS >> 4) * 0x40UL;
	u16 mask = BIT(G7615_GPIO_LED_WPS & 0xf);
	u16 dir;

	writew(mask, (void __iomem *)(bank + (on ? 0x1c : 0x18)));
	dir = readw((void __iomem *)bank);
	writew(dir | mask, (void __iomem *)bank);
}

/* Controller-level PIO transaction with PERMANENT hardware write fence */
static int spifc_exec(u8 opcode, u8 addr_nbytes, u32 addr_val,
		      u8 dummy_nbytes, u8 data_width,
		      u8 *rx_buf, const u8 *tx_buf, u32 data_len)
{
	u32 c0, c1 = 0, c2 = 0, st;
	u32 done = 0;
	int t;

	/* Hard opcode whitelist */
	switch (opcode) {
	case SPINAND_CMD_READ_ID:
	case SPINAND_CMD_GET_FEAT:
	case SPINAND_CMD_SET_FEAT:
	case SPINAND_CMD_PAGE_READ:
	case SPINAND_CMD_READ_FAST:
	case SPINAND_CMD_WREN:
	case SPINAND_CMD_PROG_LOAD:
	case SPINAND_CMD_PROG_EXEC:
	case SPINAND_CMD_BLK_ERASE:
	case SPINAND_CMD_DIE_SEL:
		break;
	default:
		return -EROFS;
	}

	/* LAYER 3 HARDWARE WRITE FENCE: [0x00d00000..0x0ff00000), OR scoped U-Boot Slot A/B, OR armed mtd1 tail cfg Blk 21..23 */
	if (opcode == SPINAND_CMD_PROG_EXEC || opcode == SPINAND_CMD_BLK_ERASE) {
		u32 fmax_p = g7615_nand_fence_max_page();
		bool in_main = (addr_val >= G7615_FENCE_MIN_PAGE && addr_val < fmax_p);
		bool in_uboot = (g_uboot_unlock_max_page > g_uboot_unlock_min_page &&
				 addr_val >= g_uboot_unlock_min_page &&
				 addr_val < g_uboot_unlock_max_page &&
				 ((addr_val >= SYZYGY_UBOOT_SLOT_A_MIN_PAGE &&
				   addr_val < SYZYGY_UBOOT_SLOT_A_MAX_PAGE) ||
				  (addr_val >= SYZYGY_UBOOT_SLOT_B_MIN_PAGE &&
				   addr_val < SYZYGY_UBOOT_SLOT_B_MAX_PAGE)));
		bool in_cfg = (g_cfg_write_armed == G7615_CFG_ARM_TOKEN &&
			       addr_val >= (G7615_CFG_MIN_BLK * G7615_NAND_PAGES_PER_BLK) &&
			       addr_val < (G7615_CFG_MAX_BLK * G7615_NAND_PAGES_PER_BLK));
		if (!in_main && !in_uboot && !in_cfg) {
			printf("g7615_nand: FENCE refused op 0x%02x at page 0x%x (allowed [0x%x, 0x%x))\n",
			       opcode, addr_val, G7615_FENCE_MIN_PAGE, fmax_p);
			return -EROFS;
		}
	}

	/* For stacked dual-die chips (W25M02GVZE / F50L2G41LB), mask row addr AFTER Layer-3 fence */
	if ((g_nand.chip_flags & G7615_SPINAND_F_DUAL_DIE) &&
	    (opcode == SPINAND_CMD_PAGE_READ || opcode == SPINAND_CMD_PROG_EXEC ||
	     opcode == SPINAND_CMD_BLK_ERASE))
		addr_val &= 0xffffU;

	/* Ensure controller is idle before mutating command/length registers */
	for (t = 0; t < 30000; t++) {
		if (!(spifc_rd(SPIFC_START) & BIT(0)))
			break;
		udelay(1);
	}
	if (spifc_rd(SPIFC_START) & BIT(0))
		return -EBUSY;

	c0 = spifc_rd(SPIFC_CTRL0);
	c0 &= ~(BIT(5) | BIT(4));	/* PIO only, no DMA */
	c0 |= BIT(16) | BIT(15) | BIT(14) | BIT(10) | BIT(6);

	if (addr_nbytes) {
		c1 |= BIT(4);
		c2 |= (u32)(addr_nbytes - 1) << 5;
	}
	if (dummy_nbytes) {
		c1 |= BIT(2);
		c2 |= (u32)dummy_nbytes << 12;	/* 1-bit dummy cycles */
	}
	if (data_width == 4)
		c2 |= 5;
	else if (data_width == 2)
		c2 |= 4;
	if (data_len)
		c1 |= rx_buf ? BIT(1) : BIT(0);	/* BIT(1)=DATA_IN, BIT(0)=DATA_OUT */

	spifc_wr(SPIFC_CTRL0, c0);
	spifc_wr(SPIFC_CTRL1, c1);
	spifc_wr(SPIFC_CTRL2, c2);
	spifc_wr(SPIFC_INT_CLEAR, 0xff);
	spifc_wr(SPIFC_LENGTH, data_len ? (data_len - 1) : 0);
	if (addr_nbytes)
		spifc_wr(SPIFC_ADDRESS, addr_val);
	spifc_wr(SPIFC_OPCODE, opcode);
	spifc_wr(SPIFC_START, 1);

	while (done < data_len) {
		u32 words = 0;

		if (rx_buf) {
			for (t = 0; t < 30000; t++) {
				st = spifc_rd(SPIFC_FIFO_STATUS);
				words = (st >> 8) & 0x1fU;
				if (words)
					break;
				udelay(1);
			}
			if (!words)
				return -ETIMEDOUT;
			while (words-- && done < data_len) {
				u32 w = spifc_rd(SPIFC_FIFO_DATA);
				u32 n = (data_len - done >= 4) ? 4 : (data_len - done);

				memcpy(rx_buf + done, &w, n);
				done += n;
			}
		} else {
			for (t = 0; t < 30000; t++) {
				st = spifc_rd(SPIFC_FIFO_STATUS);
				words = (st >> 16) & 0x1fU;
				if (words)
					break;
				udelay(1);
			}
			if (!words)
				return -ETIMEDOUT;
			while (words-- && done < data_len) {
				u32 w = 0;
				u32 n = (data_len - done >= 4) ? 4 : (data_len - done);

				memcpy(&w, tx_buf + done, n);
				spifc_wr(SPIFC_FIFO_DATA, w);
				done += n;
			}
		}
	}

	for (t = 0; t < 30000; t++) {
		st = spifc_rd(SPIFC_INT_RAW);
		if (st & BIT(0))
			return (st & BIT(1)) ? -EIO : 0;
		udelay(1);
	}
	return -ETIMEDOUT;
}

static int spinand_get_feature(u8 reg, u8 *val)
{
	return spifc_exec(SPINAND_CMD_GET_FEAT, 1, reg, 0, 1, val, NULL, 1);
}

static int spinand_set_feature(u8 reg, u8 val)
{
	return spifc_exec(SPINAND_CMD_SET_FEAT, 1, reg, 0, 1, NULL, &val, 1);
}

static int spinand_wait_ready(u8 *sr3_out, int timeout_us)
{
	u8 sr3 = 0;
	int i, ret;

	for (i = 0; i < timeout_us; i++) {
		ret = spinand_get_feature(0xc0, &sr3);
		if (ret)
			return ret;
		if (!(sr3 & BIT(0))) {
			if (sr3_out)
				*sr3_out = sr3;
			return 0;
		}
		udelay(1);
	}
	return -ETIMEDOUT;
}

static int spinand_write_enable(void)
{
	return spifc_exec(SPINAND_CMD_WREN, 0, 0, 0, 1, NULL, NULL, 0);
}

/* Micron 2-plane SPI-NAND (MT29F2G01ABAGD 2c:24) uses BIT(12) in 16-bit column addr for odd blocks */
static inline u32 spinand_plane_col(u32 page, u32 col)
{
	if (g_nand.planes_per_lun > 1U && ((page >> 6) & 1U))
		return col | BIT(12);
	return col;
}

static int spinand_select_die(u32 page)
{
	if (g_nand.chip_flags & G7615_SPINAND_F_DUAL_DIE) {
		u8 die = (u8)((page >> 16) & 1U);

		if (die != g_cur_die) {
			int ret = spifc_exec(SPINAND_CMD_DIE_SEL, 1, die, 0, 1, NULL, NULL, 0);
			if (ret)
				return ret;
			g_cur_die = die;
		}
	}
	return 0;
}

static int spinand_unlock_sr1(void)
{
	int ret = 0;

	if (g_nand.sr1 == 0x00)
		return 0;
	if (g_nand.chip_flags & G7615_SPINAND_F_SKYHIGH_UNLOCK) {
		/* SkyHigh S35ML02G300: set Config_Protect_en (BIT1), clear BRWD (BIT7), then unlock */
		u8 v = g_nand.sr1 | BIT(1);

		ret = spinand_set_feature(0xa0, v);
		if (!ret)
			ret = spinand_set_feature(0xa0, v & 0x7fU);
		if (!ret)
			ret = spinand_set_feature(0xa0, 0x00);
	} else {
		ret = spinand_set_feature(0xa0, 0x00);
	}
	spinand_get_feature(0xa0, &g_nand.sr1);
	return ret;
}

/* Decode SR3 ECC status into normalized 0=clean, 1=corrected, 2=uncorrectable, 3=high-wear */
static u8 spinand_decode_ecc(u8 sr3)
{
	u8 e;

	switch (g_nand.ecc_mode) {
	case G7615_ECC_MICRON_3BIT:
		e = (sr3 >> 4) & 0x7U;
		return (e == 0) ? 0 : (e == 2) ? 2 : (e == 5) ? 3 : 1;
	case G7615_ECC_SKYHIGH_2BIT:
		e = (sr3 >> 4) & 0x3U;
		return (e == 2) ? 3 : (e == 3) ? 2 : e;
	case G7615_ECC_3BIT_7UNCOR:
		e = (sr3 >> 4) & 0x7U;
		return (e == 0) ? 0 : (e == 7) ? 2 : (e >= 5) ? 3 : 1;
	case G7615_ECC_2BIT_3UNCOR:
		e = (sr3 >> 4) & 0x3U;
		return (e >= 2) ? 2 : e;
	case G7615_ECC_XTX_4BIT:
		e = sr3 & 0x3cU;
		if (e == 0)
			return 0;
		if (e == 0x30U)
			return 3;
		return (e < 0x20U) ? 1 : 2;
	default:
		return (sr3 >> 4) & 0x3U;
	}
}

int g7615_nand_init(void)
{
	u32 ver, st;
	int i, ret;

	if (g_nand.ready)
		return 0;

	memset(&g_nand, 0, sizeof(g_nand));
	g_cur_die = 0xff;
	memset(g_bbt_known, 0, sizeof(g_bbt_known));
	memset(g_bbt_bad, 0, sizeof(g_bbt_bad));
	ver = spifc_rd(SPIFC_VERSION);
	g_nand.spifc_ver = ver;
	g_nand.spifc_timing = spifc_rd(SPIFC_TIMING);
	if (ver != SPIFC_EXPECTED_VER) {
		printf("g7615_nand: unexpected SPIFC version 0x%08x\n", ver);
		return -ENODEV;
	}

	spifc_wr(SPIFC_INT_ENABLE, 0);
	spifc_wr(SPIFC_ENABLE, 1);
	for (i = 0; i < 30000; i++) {
		st = spifc_rd(SPIFC_ENABLE);
		if (st & BIT(1))
			break;
		udelay(1);
	}
	if (!(spifc_rd(SPIFC_ENABLE) & BIT(1))) {
		printf("g7615_nand: SPIFC enable timeout\n");
		return -ETIMEDOUT;
	}

	{
		static const struct {
			u8 id0, id1, id2, match_id2;
			u16 size_mib, oob_size;
			u8 planes, ecc_mode, flags;
			const char *model;
		} chips[] = {
			/* Winbond */
			{ 0xef, 0xaa, 0x22, 1, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "W25N02KVZEIR" },
			{ 0xef, 0xba, 0x22, 1, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "W25N02KW" },
			{ 0xef, 0xab, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     G7615_SPINAND_F_DUAL_DIE, "W25M02GVZE" },
			{ 0xef, 0xaa, 0x21, 1, 128,  64, 1, G7615_ECC_STD_2BIT,     0, "W25N01GV" },
			/* SkyHigh (HX5-FM1Pro: 1-plane col addr per ZTE S2, swapped ECC 2/3, 2-step 0xA0 unlock, mandatory ECC) */
			{ 0x01, 0x25, 0x00, 0, 256, 128, 1, G7615_ECC_SKYHIGH_2BIT, G7615_SPINAND_F_SKYHIGH_UNLOCK | G7615_SPINAND_F_NO_RAW_ECC, "SkyHigh S35ML02G300" },
			/* Micron */
			{ 0x2c, 0x24, 0x00, 0, 256, 128, 2, G7615_ECC_MICRON_3BIT,  0, "MT29F2G01ABAGD" },
			{ 0x2c, 0x25, 0x00, 0, 256, 128, 2, G7615_ECC_MICRON_3BIT,  0, "MT29F2G01ABBGD" },
			{ 0x2c, 0x9f, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "MT29F2G01AAAED" },
			/* HeYangTek (U02 verified 1-plane 256B OOB) */
			{ 0xc9, 0x52, 0x00, 0, 256, 256, 1, G7615_ECC_STD_2BIT,     0, "HYF2GQ4UAACAE" },
			{ 0xc9, 0x22, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     0, "HYF2GQ4UDACAE" },
			{ 0xc9, 0x5a, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "UVF2GQ4UHCCAE" },
			/* Dosilicon & Zetta (2-plane per ZTE S2) */
			{ 0xe5, 0x72, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "DS35Q2GA" },
			{ 0xe5, 0xf2, 0x00, 0, 256, 128, 2, G7615_ECC_MICRON_3BIT,  0, "DS35Q2GB" },
			{ 0xba, 0x72, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "ZD35Q2GA-1B" },
			/* FMSH & Paragon */
			{ 0xa1, 0xe5, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "FM25S02A" },
			{ 0xa1, 0xd2, 0x00, 0, 256, 128, 1, G7615_ECC_3BIT_7UNCOR,  0, "FM25G02B" },
			{ 0xa1, 0xe2, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "PN26G02A" },
			/* GigaDevice & ESMT */
			{ 0xc8, 0x52, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GQ5UE" },
			{ 0xc8, 0x42, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GQ5RE" },
			{ 0xc8, 0x92, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GM7UE" },
			{ 0xc8, 0x82, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GM7RE" },
			{ 0xc8, 0xd2, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GQ4UE" },
			{ 0xc8, 0xc2, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GQ4RE" },
			{ 0xc8, 0xf2, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GQ4xA" },
			{ 0xc8, 0x22, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     0, "GD5F2GQ5xH" },
			{ 0xc8, 0x0a, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     G7615_SPINAND_F_DUAL_DIE, "F50L2G41LB" },
			{ 0xd5, 0x12, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "EM73D044SNA" },
			/* Foresee */
			{ 0xcd, 0x72, 0x00, 0, 256,  64, 1, G7615_ECC_2BIT_3UNCOR,  0, "F35SQA002G" },
			{ 0xcd, 0x52, 0x00, 0, 256, 128, 1, G7615_ECC_3BIT_7UNCOR,  0, "F35SQB002G" },
			{ 0xcd, 0xa2, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     0, "FS35ND02G-S2F1" },
			{ 0xcd, 0xeb, 0x00, 0, 256,  64, 1, G7615_ECC_STD_2BIT,     0, "FS35ND02G-S3Y2" },
			{ 0xcd, 0xea, 0x00, 0, 128,  64, 1, G7615_ECC_STD_2BIT,     0, "FS35ND01G-S3Y2" },
			/* Macronix (2-plane) */
			{ 0xc2, 0x22, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "MX35LF2GE4AB" },
			{ 0xc2, 0x24, 0x00, 0, 256, 128, 2, G7615_ECC_STD_2BIT,     0, "MX35LF2G24AD" },
			{ 0xc2, 0x20, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "MX35LF2G14AC" },
			{ 0xc2, 0xa0, 0x00, 0, 256,  64, 2, G7615_ECC_STD_2BIT,     0, "MX35UF2G14AC" },
			{ 0xc2, 0xa4, 0x00, 0, 256, 128, 2, G7615_ECC_STD_2BIT,     0, "MX35UF2G24AD" },
			/* Toshiba / Kioxia */
			{ 0x98, 0xcb, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "TC58CVG1S3IG" },
			{ 0x98, 0xeb, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "TC58CVG1S3IJ" },
			{ 0x98, 0xbb, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "TC58CYG1S3IG" },
			{ 0x98, 0xdb, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "TC58CYG1S3IJ" },
			/* XTX */
			{ 0x0b, 0xe2, 0x00, 0, 256,  64, 1, G7615_ECC_XTX_4BIT,     0, "XT26G02A" },
			{ 0x0b, 0x32, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "XT26G02D" },
			{ 0x0b, 0x35, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "XT26G12D" },
			{ 0x0b, 0x52, 0x00, 0, 256, 128, 1, G7615_ECC_STD_2BIT,     0, "XT26Q02D" },
		};
		u8 id_try[3][3];
		int pass, matched = -1;
		unsigned int ci;

		/* Pass 0: 0x9F + 1-byte addr 0x00 (drives MOSI=0: works on Winbond, SkyHigh, Micron, HeYangTek, GD, Foresee) */
		ret = spifc_exec(SPINAND_CMD_READ_ID, 1, 0, 0, 1, id_try[0], NULL, 3);
		if (ret) {
			printf("g7615_nand: READ_ID failed (%d)\n", ret);
			return ret;
		}
		memcpy(g_nand.id, id_try[0], 3);
		for (pass = 0; pass < 3 && matched < 0; pass++) {
			if (pass == 1 && spifc_exec(SPINAND_CMD_READ_ID, 0, 0, 1, 1, id_try[1], NULL, 3))
				continue;
			if (pass == 2 && spifc_exec(SPINAND_CMD_READ_ID, 0, 0, 0, 1, id_try[2], NULL, 3))
				break;
			for (ci = 0; ci < ARRAY_SIZE(chips); ci++) {
				if (id_try[pass][0] == chips[ci].id0 &&
				    id_try[pass][1] == chips[ci].id1 &&
				    (!chips[ci].match_id2 || id_try[pass][2] == chips[ci].id2)) {
					matched = (int)ci;
					memcpy(g_nand.id, id_try[pass], 3);
					break;
				}
			}
		}

		g_nand.block_size = G7615_NAND_BLOCK_SIZE;
		g_nand.page_size = G7615_NAND_PAGE_SIZE;
		g_nand.oob_size = G7615_NAND_OOB_SIZE;
		g_nand.planes_per_lun = 1;
		g_nand.ecc_mode = G7615_ECC_STD_2BIT;
		g_nand.chip_flags = 0;
		if (matched >= 0) {
			g_nand.model = chips[matched].model;
			g_nand.size_mib = chips[matched].size_mib;
			g_nand.oob_size = chips[matched].oob_size;
			g_nand.planes_per_lun = chips[matched].planes;
			g_nand.ecc_mode = chips[matched].ecc_mode;
			g_nand.chip_flags = chips[matched].flags;
		} else {
			g_nand.model = "Unknown SPI-NAND";
			g_nand.size_mib = SYZYGY_DEFAULT_NAND_MIB;
		}
		/* Dynamic upper fence bound: chip_size - 1 MiB BBT tail (capped at platform max) */
		{
			u32 chip_bytes = g_nand.size_mib << 20;
			if (chip_bytes > SYZYGY_FENCE_MIN_OFF + SYZYGY_BBT_TAIL_SIZE) {
				u32 dyn_max = chip_bytes - SYZYGY_BBT_TAIL_SIZE;
				g_fence_max_off = (dyn_max < SYZYGY_FENCE_MAX_CAP_OFF) ? dyn_max : SYZYGY_FENCE_MAX_CAP_OFF;
			} else {
				g_fence_max_off = SYZYGY_FENCE_MIN_OFF;
			}
		}

		/* Unlock SR1 AFTER chip identification so SkyHigh 2-step unlock & dual-die apply */
		if (g_nand.chip_flags & G7615_SPINAND_F_DUAL_DIE) {
			spinand_select_die(0x10000U);
			spinand_get_feature(0xa0, &g_nand.sr1);
			spinand_unlock_sr1();
			spinand_select_die(0U);
		}
		spinand_get_feature(0xa0, &g_nand.sr1);
		spinand_unlock_sr1();
		spinand_get_feature(0xb0, &g_nand.sr2);
		spinand_get_feature(0xc0, &g_nand.sr3);
	}
	g_nand.ready = true;
	return 0;
}

const struct g7615_nand_info *g7615_nand_get_info(void)
{
	if (!g_nand.ready)
		g7615_nand_init();
	return &g_nand;
}

void g7615_nand_prepare_for_linux(void)
{
	u8 sr2 = 0, sr3 = 0;
	int t;

	if (!g_nand.ready)
		return;
	/* Wait for any pending NAND program/erase to finish & ensure ECC-E + BUF enabled */
	spinand_wait_ready(&sr3, 20000);
	if (!(g_nand.chip_flags & G7615_SPINAND_F_NO_RAW_ECC)) {
		int d, ndies = (g_nand.chip_flags & G7615_SPINAND_F_DUAL_DIE) ? 2 : 1;

		for (d = ndies - 1; d >= 0; d--) {
			spinand_select_die((u32)d << 16);
			if (!spinand_get_feature(0xb0, &sr2)) {
				u8 want = sr2 | BIT(4) | ((g_nand.id[0] == 0xef) ? BIT(3) : 0);
				if (want != sr2)
					spinand_set_feature(0xb0, want);
			}
		}
	}
	for (t = 0; t < 10000; t++) {
		if (!(spifc_rd(SPIFC_START) & BIT(0)))
			break;
		udelay(1);
	}
	spifc_wr(SPIFC_INT_ENABLE, 0);
	spifc_wr(SPIFC_INT_CLEAR, 0xff);
}


/* Dynamic live partition table (LOCKED head/tail immutable; WRITABLE middle editable via G76P) */
static struct g7615_nand_part g_live_parts[G7615_MAX_PARTS];
static char g_live_names[G7615_MAX_PARTS][G7615_PART_NAME_MAX];
static unsigned int g_live_part_cnt;
static bool g_live_parts_loaded;
static bool g_live_parts_custom;
static u32 g_live_parts_seq;

static void g7615_parts_load_defaults(void)
{
	unsigned int i, out = 0;
	u32 fmax = g7615_nand_fence_max_off();
	bool compact = (fmax <= SYZYGY_DEFAULT_DATA2_OFF);

	for (i = 0; i < ARRAY_SIZE(g_g7615_parts) && out < G7615_MAX_PARTS; i++) {
		struct g7615_nand_part pt = g_g7615_parts[i];
		if (!strcmp(pt.name, "nand-bbt-reserved")) {
			pt.offset = fmax;
			pt.size = SYZYGY_BBT_TAIL_SIZE;
		} else if (compact && !strcmp(pt.name, "rootfs")) {
			/* Compact NAND (e.g. 128 MiB): collapse dual rootfs+rootfs_data into unified ubi */
			pt.name = "ubi";
			pt.offset = SYZYGY_DEFAULT_DATA_OFF;
			pt.size = (fmax > pt.offset) ? (fmax - pt.offset) : 0U;
			if (!pt.size)
				continue;
		} else if (compact && !strcmp(pt.name, "rootfs_data")) {
			continue;
		} else if (!strcmp(pt.policy, "WRITABLE")) {
			if (pt.offset >= fmax)
				continue;
			if ((u64)pt.offset + pt.size > fmax)
				pt.size = fmax - pt.offset;
		}
		g_live_parts[out] = pt;
		strlcpy(g_live_names[out], pt.name, G7615_PART_NAME_MAX);
		g_live_parts[out].name = g_live_names[out];
		out++;
	}
	g_live_part_cnt = out;
	g_live_parts_custom = false;
	g_live_parts_seq = 0;
}

static void g7615_parts_rebuild_with_custom(const struct g7615_part_entry *ents, u32 cnt, u32 seq)
{
	unsigned int i, out = 0;

	/* 1. Copy all LOCKED entries below FENCE_MIN_OFF (immutable!) */
	for (i = 0; i < ARRAY_SIZE(g_g7615_parts) && out < G7615_MAX_PARTS; i++) {
		if (g_g7615_parts[i].offset < G7615_FENCE_MIN_OFF) {
			g_live_parts[out] = g_g7615_parts[i];
			strlcpy(g_live_names[out], g_g7615_parts[i].name, G7615_PART_NAME_MAX);
			g_live_parts[out].name = g_live_names[out];
			out++;
		}
	}
	/* 2. Preserve protected SYSTEM entries (bootmeta) + insert validated WRITABLE custom entries */
	for (i = 0; i < ARRAY_SIZE(g_g7615_parts) && out + 1 < G7615_MAX_PARTS; i++) {
		if (g_g7615_parts[i].offset >= G7615_FENCE_MIN_OFF &&
		    g_g7615_parts[i].offset < G7615_FENCE_MAX_OFF &&
		    strcmp(g_g7615_parts[i].policy, "WRITABLE") != 0) {
			g_live_parts[out] = g_g7615_parts[i];
			strlcpy(g_live_names[out], g_g7615_parts[i].name, G7615_PART_NAME_MAX);
			g_live_parts[out].name = g_live_names[out];
			out++;
		}
	}
	for (i = 0; i < cnt && out + 1 < G7615_MAX_PARTS; i++) {
		strlcpy(g_live_names[out], ents[i].name, G7615_PART_NAME_MAX);
		g_live_parts[out].name = g_live_names[out];
		g_live_parts[out].offset = ents[i].offset;
		g_live_parts[out].size = ents[i].size;
		g_live_parts[out].policy = "WRITABLE";
		g_live_parts[out].note = "Custom fenced writable partition (G76P)";
		out++;
	}
	/* 3. Copy LOCKED tail (dynamic fmax, NAND BBT reserved) */
	for (i = 0; i < ARRAY_SIZE(g_g7615_parts) && out < G7615_MAX_PARTS; i++) {
		if (!strcmp(g_g7615_parts[i].name, "nand-bbt-reserved")) {
			g_live_parts[out] = g_g7615_parts[i];
			g_live_parts[out].offset = g7615_nand_fence_max_off();
			g_live_parts[out].size = SYZYGY_BBT_TAIL_SIZE;
			strlcpy(g_live_names[out], g_g7615_parts[i].name, G7615_PART_NAME_MAX);
			g_live_parts[out].name = g_live_names[out];
			out++;
		}
	}
	g_live_part_cnt = out;
	g_live_parts_custom = true;
	g_live_parts_seq = seq;
}

static u32 part_rec_crc(const struct g7615_part_table_rec *r)
{
	return crc32(0, (const u8 *)r, offsetof(struct g7615_part_table_rec, crc32));
}

static bool part_entries_valid(const struct g7615_part_entry *ents, u32 cnt,
			       char *err_buf, size_t err_sz)
{
	u32 i, j;

	if (cnt == 0 || cnt > G7615_PART_MAX_CUSTOM) {
		if (err_buf) snprintf(err_buf, err_sz, "count must be 1..%u", G7615_PART_MAX_CUSTOM);
		return false;
	}
	for (i = 0; i < cnt; i++) {
		u32 off = ents[i].offset;
		u32 sz = ents[i].size;
		u64 end = (u64)off + sz;

		if (!ents[i].name[0]) {
			if (err_buf) snprintf(err_buf, err_sz, "empty name at #%u", i);
			return false;
		}
		if ((off & (G7615_NAND_BLOCK_SIZE - 1)) || (sz & (G7615_NAND_BLOCK_SIZE - 1)) || sz == 0) {
			if (err_buf) snprintf(err_buf, err_sz, "%s not 128KiB aligned", ents[i].name);
			return false;
		}
		if (off < G7615_FENCE_MIN_OFF || end > g7615_nand_fence_max_off()) {
			if (err_buf) snprintf(err_buf, err_sz, "%s violates hardware fence [0x%x..0x%x)",
					      ents[i].name, G7615_FENCE_MIN_OFF, g7615_nand_fence_max_off());
			return false;
		}
		for (j = 0; j < ARRAY_SIZE(g_g7615_parts); j++) {
			if (strcmp(g_g7615_parts[j].policy, "WRITABLE") != 0 &&
			    !strcmp(ents[i].name, g_g7615_parts[j].name)) {
				if (err_buf) snprintf(err_buf, err_sz, "reserved name %s", ents[i].name);
				return false;
			}
		}
		for (j = 0; j < i; j++) {
			u64 a0 = ents[j].offset, a1 = a0 + ents[j].size;
			if (!(end <= a0 || off >= a1)) {
				if (err_buf) snprintf(err_buf, err_sz, "%s overlaps %s",
						      ents[i].name, ents[j].name);
				return false;
			}
			if (!strcmp(ents[i].name, ents[j].name)) {
				if (err_buf) snprintf(err_buf, err_sz, "duplicate name %s", ents[i].name);
				return false;
			}
		}
	}
	return true;
}

static bool page_ff_n(const u8 *p, u32 n)
{
	u32 i;
	for (i = 0; i < n; i++)
		if (p[i] != 0xff)
			return false;
	return true;
}

/*
 * Private Layer-3 scoped SPI-NAND primitives for the low-wear mtd1 tail config
 * pool [Blk 21..23] = [0x002a0000..0x00300000). Public *_fenced() APIs remain
 * strictly locked to [G7615_FENCE_MIN_BLK..G7615_FENCE_MAX_BLK).
 */
static int cfg_erase_block(u32 blk)
{
	u32 page = blk * G7615_NAND_PAGES_PER_BLK;
	u8 sr3 = 0;
	int ret;

	if (g_cfg_write_armed != G7615_CFG_ARM_TOKEN ||
	    blk < G7615_CFG_MIN_BLK || blk >= G7615_CFG_MAX_BLK)
		return -EROFS;
	ret = spinand_select_die(page);
	if (!ret && g_nand.sr1 != 0x00)
		ret = spinand_unlock_sr1();
	if (!ret)
		ret = spinand_write_enable();
	if (!ret)
		ret = spifc_exec(SPINAND_CMD_BLK_ERASE, 3, page, 0, 1, NULL, NULL, 0);
	if (!ret)
		ret = spinand_wait_ready(&sr3, 50000);
	if (ret)
		return ret;
	return (sr3 & BIT(2)) ? -EIO : 0;
}

static int cfg_program_page(u32 page, const u8 *buf)
{
	u32 blk = page / G7615_NAND_PAGES_PER_BLK;
	u8 sr3 = 0, ecc = 0;
	int ret;

	if (g_cfg_write_armed != G7615_CFG_ARM_TOKEN ||
	    blk < G7615_CFG_MIN_BLK || blk >= G7615_CFG_MAX_BLK)
		return -EROFS;
	ret = spinand_select_die(page);
	if (!ret && g_nand.sr1 != 0x00)
		ret = spinand_unlock_sr1();
	if (!ret)
		ret = spinand_write_enable();
	if (!ret)
		ret = spifc_exec(SPINAND_CMD_PROG_LOAD, 2, spinand_plane_col(page, 0),
				 0, 1, NULL, buf, G7615_NAND_PAGE_SIZE);
	if (!ret)
		ret = spifc_exec(SPINAND_CMD_PROG_EXEC, 3, page, 0, 1, NULL, NULL, 0);
	if (!ret)
		ret = spinand_wait_ready(&sr3, 20000);
	if (ret)
		return ret;
	if (sr3 & BIT(3))
		return -EIO;
	ret = g7615_nand_read_page(page, g_verify_buf, 0, G7615_NAND_PAGE_SIZE, &ecc);
	if (ret || ecc == 2 || memcmp(buf, g_verify_buf, G7615_NAND_PAGE_SIZE) != 0)
		return -EIO;
	return 0;
}

static void cfg_mark_bad(u32 blk)
{
	static const u8 bbm[2] = { 0x00, 0x00 };
	u32 base_page = blk * G7615_NAND_PAGES_PER_BLK;
	u8 sr2_saved = 0, sr3 = 0;
	int i;

	if (g_cfg_write_armed != G7615_CFG_ARM_TOKEN ||
	    blk < G7615_CFG_MIN_BLK || blk >= G7615_CFG_MAX_BLK)
		return;
	bbt_set(blk, true);
	if (spinand_select_die(base_page))
		return;
	if (g_nand.sr1 != 0x00)
		spinand_unlock_sr1();
	if (!(g_nand.chip_flags & G7615_SPINAND_F_NO_RAW_ECC) &&
	    !spinand_get_feature(0xb0, &sr2_saved) && (sr2_saved & BIT(4)))
		spinand_set_feature(0xb0, sr2_saved & ~BIT(4));
	for (i = 0; i < 2; i++) {
		if (spinand_write_enable())
			break;
		if (spifc_exec(SPINAND_CMD_PROG_LOAD, 2,
			       spinand_plane_col(base_page + i, G7615_NAND_PAGE_SIZE),
			       0, 1, NULL, bbm, sizeof(bbm)))
			break;
		if (spifc_exec(SPINAND_CMD_PROG_EXEC, 3, base_page + i, 0, 1, NULL, NULL, 0))
			break;
		spinand_wait_ready(&sr3, 20000);
	}
	if (sr2_saved & BIT(4)) {
		spinand_set_feature(0xb0, sr2_saved);
		spinand_get_feature(0xb0, &g_nand.sr2);
	}
}

/*
 * Reverse-priority 3-block pool (Blk 23 -> 22 -> 21):
 *   - Protects Blk 21 strictly: refuses Blk 21 if unreadable or holds non-FF/non-G76P
 *     data (e.g. spilled stock U-Boot env).
 *   - Refuses Blk 22/23 if readable non-FF/non-G76P foreign data is present.
 * Returns number of usable blocks (0..3).
 */
static u32 cfg_find_blocks(u32 blks[3])
{
	static const u32 order[3] = { 23U, 22U, 21U };
	u32 i, found = 0;

	for (i = 0; i < 3; i++) {
		u32 b = order[i];
		u8 hdr[16], ecc = 0;

		if (g7615_nand_is_bad_block(b))
			continue;
		if (g7615_nand_read_page(b * G7615_NAND_PAGES_PER_BLK, hdr, 0, sizeof(hdr), &ecc))
			continue;
		if (ecc == 2) {
			/* Never risk touching unreadable Blk 21 (could be damaged stock env) */
			if (b == 21U)
				continue;
			blks[found++] = b;
			continue;
		}
		if (page_ff_n(hdr, sizeof(hdr)) || !memcmp(hdr, G7615_PART_MAGIC, 4))
			blks[found++] = b;
	}
	return found;
}

u32 g7615_nand_cfg_good_blocks(void)
{
	u32 blks[3];

	if (!g_nand.ready)
		return 0;
	return cfg_find_blocks(blks);
}

static bool cfg_scan_blocks(const u32 *blks, u32 nblks,
			    struct g7615_part_table_rec *best,
			    u32 *out_bi, u32 *out_next_p)
{
	u32 bi, p;
	bool found = false;

	memset(best, 0, sizeof(*best));
	for (bi = 0; bi < nblks; bi++) {
		u32 base_p = blks[bi] * G7615_NAND_PAGES_PER_BLK;
		for (p = 0; p < G7615_NAND_PAGES_PER_BLK; p++) {
			u8 ecc = 0;
			const struct g7615_part_table_rec *r;

			if (g7615_nand_read_page(base_p + p, g_page_buf, 0,
						 G7615_NAND_PAGE_SIZE, &ecc) || ecc == 2)
				continue;
			if (page_ff_n(g_page_buf, 16))
				break;
			r = (const struct g7615_part_table_rec *)g_page_buf;
			if (!memcmp(r->magic, G7615_PART_MAGIC, 4) &&
			    r->ver == G7615_PART_VER &&
			    r->crc32 == part_rec_crc(r) &&
			    part_entries_valid(r->entries, r->count, NULL, 0)) {
				if (!found || r->seq > best->seq) {
					memcpy(best, r, sizeof(*best));
					if (out_bi)
						*out_bi = bi;
					if (out_next_p)
						*out_next_p = p + 1;
					found = true;
				}
			}
		}
	}
	return found;
}

static bool cfg_legacy_scan(struct g7615_part_table_rec *best)
{
	u32 leg_blks[4], lcnt = 0, b;
	u32 lb0 = (G7615_BOOTMETA_OFF / G7615_NAND_BLOCK_SIZE) + 4U;

	for (b = lb0; b < lb0 + 4U; b++) {
		if (!g7615_nand_is_bad_block(b))
			leg_blks[lcnt++] = b;
	}
	return (lcnt > 0 && cfg_scan_blocks(leg_blks, lcnt, best, NULL, NULL));
}

static int g7615_parts_save_flash(const struct g7615_part_entry *ents, u32 cnt);

static void g7615_parts_try_load_flash(void)
{
	u32 blks[3], nblks;
	struct g7615_part_table_rec best;

	g7615_parts_load_defaults();
	g_live_parts_loaded = true;
	if (!g_nand.ready)
		return;

	nblks = cfg_find_blocks(blks);
	if (nblks > 0 && cfg_scan_blocks(blks, nblks, &best, NULL, NULL)) {
		g7615_parts_rebuild_with_custom(best.entries, best.count, best.seq);
		return;
	}

	/* One-time read-only migration from legacy M6.17 0x01980000..0x01a00000 */
	if (cfg_legacy_scan(&best)) {
		g7615_parts_rebuild_with_custom(best.entries, best.count, best.seq);
		if (nblks > 0 && !g7615_parts_save_flash(best.entries, best.count))
			printf("g7615_nand: migrated legacy G76P (seq=%u) -> mtd1 tail Blk %u (0x%06x)\n",
			       best.seq, blks[0], blks[0] * G7615_NAND_BLOCK_SIZE);
	}
}

static void g7615_parts_clear_flash(void)
{
	u32 blks[3], nblks, i;

	nblks = cfg_find_blocks(blks);
	g_cfg_write_armed = G7615_CFG_ARM_TOKEN;
	for (i = 0; i < nblks; i++) {
		u8 hdr[16], ecc = 0;
		if (!g7615_nand_read_page(blks[i] * G7615_NAND_PAGES_PER_BLK, hdr, 0, sizeof(hdr), &ecc) &&
		    ecc != 2 && !memcmp(hdr, G7615_PART_MAGIC, 4))
			cfg_erase_block(blks[i]);
	}
	g_cfg_write_armed = 0;
}

static int g7615_parts_save_flash(const struct g7615_part_entry *ents, u32 cnt)
{
	u32 blks[3], nblks, cur_bi = 0, next_p = 0;
	struct g7615_part_table_rec best, rec;
	bool has = false, append_failed = false;
	int ret = -EIO, tries;

	nblks = cfg_find_blocks(blks);
	if (nblks == 0)
		return -ENOSPC;
	has = cfg_scan_blocks(blks, nblks, &best, &cur_bi, &next_p);

	memset(&rec, 0, sizeof(rec));
	memcpy(rec.magic, G7615_PART_MAGIC, 4);
	rec.ver = G7615_PART_VER;
	rec.seq = has ? (best.seq + 1) : 1;
	rec.count = cnt;
	memcpy(rec.entries, ents, cnt * sizeof(*ents));
	rec.crc32 = part_rec_crc(&rec);

	memset(g_page_buf, 0xff, G7615_NAND_PAGE_SIZE);
	memcpy(g_page_buf, &rec, sizeof(rec));

	g_cfg_write_armed = G7615_CFG_ARM_TOKEN;

	/* Fast append in-place with immediate readback verify (0 erases!) */
	if (has && next_p < G7615_NAND_PAGES_PER_BLK) {
		u32 page = blks[cur_bi] * G7615_NAND_PAGES_PER_BLK + next_p;
		u8 ecc = 0;
		if (!g7615_nand_read_page(page, g_verify_buf, 0, 64, &ecc) &&
		    ecc != 2 && page_ff_n(g_verify_buf, 64)) {
			if (!cfg_program_page(page, g_page_buf)) {
				g_cfg_write_armed = 0;
				g7615_parts_rebuild_with_custom(ents, cnt, rec.seq);
				return 0;
			}
			append_failed = true;
		}
	}

	/* Flip to alternate block (or single-block fallback when nblks==1) */
	{
		u32 old_blk = has ? blks[cur_bi] : 0xffffffffU;
		for (tries = 0; tries < 3; tries++) {
			u32 target_blk;
			nblks = cfg_find_blocks(blks);
			if (nblks == 0) {
				ret = -ENOSPC;
				break;
			}
			if (nblks >= 2) {
				target_blk = (has && blks[0] == old_blk) ? blks[1] : blks[0];
			} else {
				printf("g7615_nand: WARN single cfg block mode (Blk %u)\n", blks[0]);
				target_blk = blks[0];
			}
			ret = cfg_erase_block(target_blk);
			if (ret == -EIO) {
				cfg_mark_bad(target_blk);
				continue;
			}
			if (ret)
				break;
			ret = cfg_program_page(target_blk * G7615_NAND_PAGES_PER_BLK, g_page_buf);
			if (ret == -EIO) {
				cfg_mark_bad(target_blk);
				continue;
			}
			if (ret)
				break;
			/* Verified on target_blk BEFORE retiring old_blk (power-fail-atomic when nblks>=2) */
			if (has && old_blk != 0xffffffffU && old_blk != target_blk) {
				if (append_failed || cfg_erase_block(old_blk) == -EIO)
					cfg_mark_bad(old_blk);
			}
			g_cfg_write_armed = 0;
			g7615_parts_rebuild_with_custom(ents, cnt, rec.seq);
			return 0;
		}
	}
	g_cfg_write_armed = 0;
	return ret;
}

bool g7615_nand_parts_is_custom(void)
{
	if (!g_live_parts_loaded)
		g7615_parts_try_load_flash();
	return g_live_parts_custom;
}

u32 g7615_nand_parts_seq(void)
{
	if (!g_live_parts_loaded)
		g7615_parts_try_load_flash();
	return g_live_parts_seq;
}

const char *g7615_nand_parts_active_name(void)
{
	const struct g7615_nand_part *kp, *up, *rp;

	if (!g_live_parts_loaded)
		g7615_parts_try_load_flash();
	kp = g7615_nand_find_writable_part("kernel");
	up = g7615_nand_find_writable_part("ubi");
	rp = g7615_nand_find_writable_part("rootfs");
	if (kp && rp && kp->offset == SYZYGY_DEFAULT_KERNEL_OFF &&
	    kp->size == SYZYGY_DEFAULT_KERNEL_SIZE &&
	    rp->offset == SYZYGY_DEFAULT_DATA_OFF)
		return "prod-single-104";
	if (kp && up && kp->offset == SYZYGY_DEFAULT_KERNEL_OFF &&
	    kp->size == SYZYGY_DEFAULT_KERNEL_SIZE &&
	    up->offset == SYZYGY_DEFAULT_DATA_OFF)
		return "zwrt-full";
	if (kp && up && kp->offset == SYZYGY_DEFAULT_KERNEL_OFF &&
	    kp->size == 0x01000000U &&
	    up->offset == SYZYGY_DEFAULT_KERNEL_OFF + 0x01000000U)
		return "unified-242m";
	if (!kp && up && up->offset == SYZYGY_FENCE_MIN_OFF)
		return "openwrt-single-ubi-242m";
	return g_live_parts_custom ? "custom-g76p" : G7615_LAYOUT_NAME;
}

int g7615_nand_parts_apply_preset(const char *preset, bool save)
{
	struct g7615_part_entry ents[G7615_PART_MAX_CUSTOM];
	u32 cnt = 0;

	if (!preset || !strcmp(preset, "reset") || !strcmp(preset, "default")) {
		struct g7615_part_table_rec leg;
		if (save && cfg_legacy_scan(&leg)) {
			/* Legacy M6.17 G76P still exists @0x01980000: shadow it with built-in default in mtd1 tail */
			preset = "prod-single-104";
		} else {
			if (save)
				g7615_parts_clear_flash();
			g7615_parts_load_defaults();
			g_live_parts_loaded = true;
			return 0;
		}
	}
	{
		u32 fmin = SYZYGY_FENCE_MIN_OFF;
		u32 fmax = g7615_nand_fence_max_off();

		if (!strcmp(preset, "prod-single-104")) {
			const struct g7615_part_entry p[] = {
				{ "kernel",      fmin,                     SYZYGY_DEFAULT_KERNEL_SIZE },
				{ "rootfs",      SYZYGY_DEFAULT_DATA_OFF,  SYZYGY_DEFAULT_ROOTFS_SIZE },
				{ "rootfs_data", SYZYGY_DEFAULT_DATA2_OFF, (fmax > SYZYGY_DEFAULT_DATA2_OFF) ? (fmax - SYZYGY_DEFAULT_DATA2_OFF) : 0U },
			};
			cnt = ARRAY_SIZE(p);
			memcpy(ents, p, sizeof(p));
		} else if (!strcmp(preset, "openwrt-nand-ubi") || !strcmp(preset, "zwrt-full")) {
			u32 uoff = SYZYGY_DEFAULT_DATA_OFF;
			const struct g7615_part_entry p[] = {
				{ "kernel",      fmin,                     SYZYGY_DEFAULT_KERNEL_SIZE },
				{ "ubi",         uoff,                     (fmax > uoff) ? (fmax - uoff) : 0U },
			};
			cnt = ARRAY_SIZE(p);
			memcpy(ents, p, sizeof(p));
		} else if (!strcmp(preset, "unified-242m") || !strcmp(preset, "openwrt-16m-226m")) {
			u32 uoff = fmin + 0x01000000U;
			const struct g7615_part_entry p[] = {
				{ "kernel",      fmin,                     0x01000000U },
				{ "ubi",         uoff,                     (fmax > uoff) ? (fmax - uoff) : 0U },
			};
			cnt = ARRAY_SIZE(p);
			memcpy(ents, p, sizeof(p));
		} else if (!strcmp(preset, "openwrt-single-ubi")) {
			const struct g7615_part_entry p[] = {
				{ "ubi",         fmin,                     (fmax > fmin) ? (fmax - fmin) : 0U },
			};
			cnt = ARRAY_SIZE(p);
			memcpy(ents, p, sizeof(p));
		} else {
			return -EINVAL;
		}
	}

	if (!part_entries_valid(ents, cnt, NULL, 0))
		return -EROFS;
	if (save)
		return g7615_parts_save_flash(ents, cnt);
	g7615_parts_rebuild_with_custom(ents, cnt, g_live_parts_seq);
	return 0;
}

/* Parse "name1:0xoff1:0xsz1,name2:0xoff2:0xsz2,..." */
int g7615_nand_parts_apply_spec(const char *spec, bool save, char *err_buf, size_t err_sz)
{
	struct g7615_part_entry ents[G7615_PART_MAX_CUSTOM];
	u32 cnt = 0;
	const char *p = spec;

	if (!spec || !spec[0]) {
		if (err_buf) strlcpy(err_buf, "empty spec", err_sz);
		return -EINVAL;
	}
	memset(ents, 0, sizeof(ents));
	while (*p && cnt < G7615_PART_MAX_CUSTOM) {
		const char *c1 = strchr(p, ':');
		const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
		const char *comma = c2 ? strchr(c2 + 1, ',') : NULL;
		size_t nlen;

		if (!c1 || !c2) {
			if (err_buf) strlcpy(err_buf, "syntax error (need name:off:size,...)", err_sz);
			return -EINVAL;
		}
		nlen = (size_t)(c1 - p);
		if (nlen == 0 || nlen >= G7615_PART_NAME_MAX) {
			if (err_buf) strlcpy(err_buf, "invalid partition name length", err_sz);
			return -EINVAL;
		}
		{
			size_t ci;
			for (ci = 0; ci < nlen; ci++) {
				char ch = p[ci];
				if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				      (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.')) {
					if (err_buf) strlcpy(err_buf, "invalid char in partition name", err_sz);
					return -EINVAL;
				}
			}
		}
		memcpy(ents[cnt].name, p, nlen);
		ents[cnt].name[nlen] = '\0';
		ents[cnt].offset = (u32)hextoul(c1 + 1, NULL);
		ents[cnt].size = (u32)hextoul(c2 + 1, NULL);
		cnt++;
		if (!comma) {
			p = "";
			break;
		}
		p = comma + 1;
	}
	if (*p) {
		if (err_buf) strlcpy(err_buf, "too many partitions (max 10)", err_sz);
		return -EINVAL;
	}
	if (!part_entries_valid(ents, cnt, err_buf, err_sz))
		return (err_buf && strstr(err_buf, "fence")) ? -EROFS : -EINVAL;
	if (save)
		return g7615_parts_save_flash(ents, cnt);
	g7615_parts_rebuild_with_custom(ents, cnt, g_live_parts_seq);
	return 0;
}

/* Full-chip 2048-block (256 MiB) SPI-NAND bad-block & ECC wear health scanner */
int g7615_nand_health_scan(struct g7615_nand_health *out)
{
	unsigned int pcnt = 0, pi;
	const struct g7615_nand_part *parts;
	ulong t0;
	u32 blk, nblks;

	if (!out)
		return -EINVAL;
	if (!g_nand.ready && g7615_nand_init())
		return -ENODEV;

	memset(out, 0, sizeof(*out));
	parts = g7615_nand_get_parts(&pcnt);
	nblks = (g_nand.size_mib * 1024U * 1024U) / G7615_NAND_BLOCK_SIZE;
	if (nblks == 0 || nblks > 2048U)
		nblks = 2048U;
	out->total_blocks = nblks;
	t0 = get_timer(0);

	for (blk = 0; blk < nblks; blk++) {
		u32 page0 = blk * G7615_NAND_PAGES_PER_BLK;
		if ((blk & 63U) == 0)
			g7615_wdt_kick();
		u8 ecc = 0;
		u8 hdr[32];
		u32 off = blk * G7615_NAND_BLOCK_SIZE;
		bool is_bad = false;

		/* Minimal-harm 1-array-read/block scan (Winbond W25N02KV BBM = Page 0 OOB[0..1], matches Linux winbond.c) */
		u8 oob[2] = { 0xff, 0xff };
		if (g7615_nand_read_page(page0, oob, G7615_NAND_PAGE_SIZE, 2, &ecc) != 0 || oob[0] != 0xff || oob[1] != 0xff) {
			is_bad = true;
		} else {
			if (spifc_exec(SPINAND_CMD_READ_FAST, 2, spinand_plane_col(page0, 0), 1, 1, hdr, NULL, sizeof(hdr)) != 0)
				memset(hdr, 0xff, sizeof(hdr));
		}
		bbt_set(blk, is_bad);

		if (is_bad) {
			if (out->bad_blocks < G7615_HEALTH_BAD_LIST_MAX)
				out->bad_list[out->bad_blocks] = blk;
			out->bad_blocks++;
			for (pi = 0; pi < pcnt && pi < G7615_MAX_PARTS; pi++) {
				if (off >= parts[pi].offset &&
				    off < parts[pi].offset + parts[pi].size)
					out->part_bad[pi]++;
			}
			continue;
		}

		out->good_blocks++;
		{
			if (page_ff_n(hdr, sizeof(hdr)))
				out->erased_blocks++;
			else
				out->used_blocks++;
			if (ecc == 0)
				out->ecc_clean++;
			else if (ecc == 1)
				out->ecc_corrected++;
			else if (ecc == 3)
				out->ecc_high_wear++;
			else if (ecc == 2)
				out->ecc_uncorrectable++;
		}
	}

	out->elapsed_ms = get_timer(t0);
	/* Health score (Winbond W25N02KVZEIR allows up to 40 bad blocks / 2048) */
	if (out->ecc_uncorrectable > 0 || out->bad_blocks > 30) {
		out->health_score = (out->bad_blocks >= 40) ? 40 : 60;
		out->verdict = "DEGRADED";
	} else if (out->ecc_high_wear > 0 || out->bad_blocks > 10) {
		out->health_score = 78;
		out->verdict = "WARN";
	} else if (out->bad_blocks > 0 || out->ecc_corrected > 32) {
		out->health_score = 92;
		out->verdict = "GOOD";
	} else {
		out->health_score = 100;
		out->verdict = "EXCELLENT";
	}
	return 0;
}

int g7615_nand_erase_range_fenced(u32 offset, u32 length,
				  struct g7615_nand_erase_res *res)
{
	u32 start_blk, end_blk, blk;
	ulong t0;

	if (!res)
		return -EINVAL;
	memset(res, 0, sizeof(*res));
	res->offset = offset;
	res->length = length;

	if ((offset & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    (length & (G7615_NAND_BLOCK_SIZE - 1)) || length == 0) {
		res->err = -EINVAL;
		return -EINVAL;
	}
	if (offset < G7615_FENCE_MIN_OFF ||
	    (u64)offset + length > g7615_nand_fence_max_off()) {
		res->err = -EROFS;
		res->fail_off = offset;
		return -EROFS;
	}
	if (!g_nand.ready && g7615_nand_init()) {
		res->err = -ENODEV;
		return -ENODEV;
	}
	if ((u64)offset + length > ((u64)g_nand.size_mib << 20)) {
		res->err = -ENOSPC;
		res->fail_off = offset;
		return -ENOSPC;
	}

	t0 = get_timer(0);
	start_blk = offset / G7615_NAND_BLOCK_SIZE;
	end_blk = (offset + length) / G7615_NAND_BLOCK_SIZE;
	/* Ensure chip SR1 block-protect bits are clear before erasing */
	if (g_nand.sr1 != 0x00) {
		int sret = spinand_unlock_sr1();
		if (sret) {
			res->err = sret;
			return sret;
		}
	}

	for (blk = start_blk; blk < end_blk; blk++) {
		int ret;

		g7615_wdt_kick();
		if (g7615_nand_is_bad_block(blk)) {
			res->bad_skipped++;
			continue;
		}
		ret = g7615_nand_erase_block_fenced(blk);
		if (ret == -EIO) {
			/* Runtime erase failure: mark bad & automatically skip */
			printf("g7615_nand: runtime E_FAIL @ blk %u (0x%08x), marking bad & skipping\n",
			       blk, blk * G7615_NAND_BLOCK_SIZE);
			g7615_nand_mark_bad_fenced(blk);
			res->bad_marked++;
			res->bad_skipped++;
			continue;
		}
		if (ret) {
			res->err = ret;
			res->fail_off = blk * G7615_NAND_BLOCK_SIZE;
			res->elapsed_ms = get_timer(t0);
			return ret;
		}
		res->blocks_erased++;
	}
	res->elapsed_ms = get_timer(t0);
	return 0;
}

int g7615_nand_write_range_fenced(u32 offset, u32 max_len,
				  const u8 *src, u32 len,
				  struct g7615_nand_write_res *res)
{
	u32 cur_blk, end_blk, written = 0;
	ulong t0;
	int ret;

	if (!res || !src || len == 0)
		return -EINVAL;
	memset(res, 0, sizeof(*res));
	res->offset = offset;

	if ((offset & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    (max_len & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    max_len == 0 || len > max_len) {
		res->err = -EINVAL;
		return -EINVAL;
	}
	if (offset < G7615_FENCE_MIN_OFF ||
	    (u64)offset + max_len > g7615_nand_fence_max_off()) {
		res->err = -EROFS;
		res->fail_off = offset;
		return -EROFS;
	}
	if (!g_nand.ready) {
		ret = g7615_nand_init();
		if (ret) {
			res->err = ret;
			return ret;
		}
	}
	if ((u64)offset + max_len > ((u64)g_nand.size_mib << 20)) {
		res->err = -ENOSPC;
		res->fail_off = offset;
		return -ENOSPC;
	}
	if (g_nand.sr1 != 0x00) {
		ret = spinand_unlock_sr1();
		if (ret) {
			res->err = ret;
			return ret;
		}
	}

	t0 = get_timer(0);
	cur_blk = offset / G7615_NAND_BLOCK_SIZE;
	end_blk = (offset + max_len) / G7615_NAND_BLOCK_SIZE;
	printf("g7615_nand: flashing %u B into [0x%08x..0x%08x)...\n",
	       len, offset, offset + max_len);

	while (written < len && cur_blk < end_blk) {
		u32 p, blk_start_written, blk_pages_ok = 0;
		bool blk_bad = false;

		if (g7615_nand_is_bad_block(cur_blk)) {
			res->bad_skipped++;
			cur_blk++;
			continue;
		}

		g7615_wdt_kick();
		nand_led_set((cur_blk & 1) == 0);
		ret = g7615_nand_erase_block_fenced(cur_blk);
		if (ret == -EIO) {
			printf("g7615_nand: runtime E_FAIL @ blk %u (0x%08x), marking bad & skipping\n",
			       cur_blk, cur_blk * G7615_NAND_BLOCK_SIZE);
			g7615_nand_mark_bad_fenced(cur_blk);
			res->bad_marked++;
			res->bad_skipped++;
			cur_blk++;
			continue;
		}
		if (ret) {
			res->err = ret;
			res->fail_off = cur_blk * G7615_NAND_BLOCK_SIZE;
			goto out;
		}
		res->blocks_erased++;
		blk_start_written = written;

		for (p = 0; p < G7615_NAND_PAGES_PER_BLK && written < len; p++) {
			u32 page = cur_blk * G7615_NAND_PAGES_PER_BLK + p;
			u32 chunk = len - written;
			const u8 *wptr;
			u8 ecc = 0;

			if (chunk >= G7615_NAND_PAGE_SIZE) {
				chunk = G7615_NAND_PAGE_SIZE;
				wptr = src + written;
			} else {
				memset(g_page_buf, 0xff, G7615_NAND_PAGE_SIZE);
				memcpy(g_page_buf, src + written, chunk);
				wptr = g_page_buf;
			}
			ret = g7615_nand_program_page_fenced(page, wptr);
			if (ret == -EIO) {
				blk_bad = true;
				break;
			}
			if (ret) {
				res->err = ret;
				res->fail_off = page * G7615_NAND_PAGE_SIZE;
				goto out;
			}
			ret = g7615_nand_read_page(page, g_verify_buf, 0,
						   G7615_NAND_PAGE_SIZE, &ecc);
			if (ret || ecc == 2 || memcmp(wptr, g_verify_buf, G7615_NAND_PAGE_SIZE) != 0) {
				blk_bad = true;
				break;
			}
			blk_pages_ok++;
			written += chunk;
		}

		if (blk_bad) {
			/* Runtime P_FAIL or verify mismatch: retire block & replay block data in next good block */
			printf("g7615_nand: runtime P_FAIL/verify @ blk %u (0x%08x), marking bad & retrying next blk\n",
			       cur_blk, cur_blk * G7615_NAND_BLOCK_SIZE);
			g7615_nand_mark_bad_fenced(cur_blk);
			res->bad_marked++;
			res->bad_skipped++;
			written = blk_start_written;
			cur_blk++;
			continue;
		}

		res->pages_verified += blk_pages_ok;
		if ((res->blocks_erased & 7U) == 0 || written >= len)
			printf("  flashed %u / %u B (blks=%u bad_skip=%u bad_mark=%u)\n",
			       written, len, res->blocks_erased, res->bad_skipped, res->bad_marked);
		cur_blk++;
	}

	if (written < len) {
		res->err = -ENOSPC;
		res->fail_off = end_blk * G7615_NAND_BLOCK_SIZE;
		goto out;
	}

	/* Smart Clean-Tail Erase: erase any remaining non-0xFF tail blocks to prevent stale UBI/FS poisoning (0 wear on blank blocks!) */
	while (cur_blk < end_blk) {
		u8 tecc = 0;
		if ((cur_blk & 7U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(cur_blk)) {
			cur_blk++;
			continue;
		}
		u32 tbase = cur_blk * G7615_NAND_PAGES_PER_BLK;
		bool dirty = (g7615_nand_read_page(tbase, g_verify_buf, 0, 64, &tecc) != 0 ||
			      tecc == 2 || !page_ff_n(g_verify_buf, 64));
		if (!dirty)
			dirty = (g7615_nand_read_page(tbase + 1, g_verify_buf, 0, 64, &tecc) != 0 ||
				 tecc == 2 || !page_ff_n(g_verify_buf, 64));
		if (dirty) {
			ret = g7615_nand_erase_block_fenced(cur_blk);
			if (ret == -EIO) {
				g7615_nand_mark_bad_fenced(cur_blk);
				res->bad_marked++;
			} else if (!ret) {
				res->tail_erased++;
			}
		}
		cur_blk++;
	}

	res->written_bytes = written;
	res->elapsed_ms = get_timer(t0);
	nand_led_set(false);
	printf("g7615_nand: flash+verify COMPLETE (%u B, %u blks, tail_clean=%u bad_skip=%u bad_mark=%u, %lu ms)\n",
	       res->written_bytes, res->blocks_erased, res->tail_erased, res->bad_skipped, res->bad_marked, res->elapsed_ms);
	return 0;

out:
	res->written_bytes = written;
	res->elapsed_ms = get_timer(t0);
	nand_led_set(false);
	printf("g7615_nand: flash FAILED err=%d at 0x%08x\n", res->err, res->fail_off);
	return res->err;
}

const struct g7615_nand_part *g7615_nand_get_parts(unsigned int *count)
{
	if (!g_live_parts_loaded)
		g7615_parts_try_load_flash();
	if (count)
		*count = g_live_part_cnt;
	return g_live_parts;
}

const struct g7615_nand_part *g7615_nand_find_part(const char *name)
{
	unsigned int i, cnt = 0;
	const struct g7615_nand_part *p = g7615_nand_get_parts(&cnt);

	if (!name || !name[0])
		return NULL;
	for (i = 0; i < cnt; i++) {
		if (!strcmp(p[i].name, name))
			return &p[i];
	}
	return NULL;
}

int g7615_nand_read_skip_bad_ex(u32 start_off, u32 max_region, u8 *dst, u32 req_len,
				u32 *actual_len, u32 *bad_skipped)
{
	u32 cur_blk, end_blk, got = 0, bad = 0;

	if (actual_len)
		*actual_len = 0;
	if (bad_skipped)
		*bad_skipped = 0;
	if (!g_nand.ready && g7615_nand_init())
		return -ENODEV;
	if ((start_off & (G7615_NAND_BLOCK_SIZE - 1)) || req_len > max_region)
		return -EINVAL;
	if ((u64)start_off + max_region > G7615_NAND_TOTAL_SIZE)
		return -ERANGE;

	cur_blk = start_off / G7615_NAND_BLOCK_SIZE;
	end_blk = (start_off + max_region) / G7615_NAND_BLOCK_SIZE;

	while (got < req_len && cur_blk < end_blk) {
		u32 p;

		if ((cur_blk & 7U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(cur_blk)) {
			bad++;
			cur_blk++;
			continue;
		}
		for (p = 0; p < G7615_NAND_PAGES_PER_BLK && got < req_len; p++) {
			u32 page = cur_blk * G7615_NAND_PAGES_PER_BLK + p;
			u32 chunk = req_len - got;
			u8 ecc_sts = 0;
			int ret;

			if (chunk > G7615_NAND_PAGE_SIZE)
				chunk = G7615_NAND_PAGE_SIZE;
			ret = g7615_nand_read_page(page, g_page_buf, 0,
						   G7615_NAND_PAGE_SIZE, &ecc_sts);
			if (ret)
				return ret;
			if (ecc_sts == 2)
				return -EBADMSG;
			memcpy(dst + got, g_page_buf, chunk);
			got += chunk;
		}
		cur_blk++;
	}
	if (actual_len)
		*actual_len = got;
	if (bad_skipped)
		*bad_skipped = bad;
	return (got == req_len) ? 0 : -ENOSPC;
}

int g7615_nand_read_skip_bad(u32 start_off, u32 max_region, u8 *dst, u32 req_len)
{
	return g7615_nand_read_skip_bad_ex(start_off, max_region, dst, req_len, NULL, NULL);
}

const struct g7615_nand_part *g7615_nand_find_writable_part(const char *name)
{
	unsigned int i, cnt = 0;
	const struct g7615_nand_part *p = g7615_nand_get_parts(&cnt);

	if (!name || !name[0])
		return NULL;
	for (i = 0; i < cnt; i++) {
		if (!strcmp(p[i].name, name) &&
		    !strcmp(p[i].policy, "WRITABLE") &&
		    p[i].offset >= G7615_FENCE_MIN_OFF &&
		    (u64)p[i].offset + p[i].size <= g7615_nand_fence_max_off())
			return &p[i];
	}
	return NULL;
}

int g7615_nand_read_page(u32 page, u8 *buf, u32 col, u32 len, u8 *ecc_sts)
{
	u8 sr3 = 0;
	int ret;

	if (!g_nand.ready) {
		ret = g7615_nand_init();
		if (ret)
			return ret;
	}
	if (col + len > G7615_NAND_PAGE_SIZE + g_nand.oob_size)
		return -EINVAL;

	ret = spinand_select_die(page);
	if (ret)
		return ret;
	ret = spifc_exec(SPINAND_CMD_PAGE_READ, 3, page, 0, 1, NULL, NULL, 0);
	if (ret)
		return ret;
	ret = spinand_wait_ready(&sr3, 20000);
	if (ret)
		return ret;
	if (ecc_sts)
		*ecc_sts = spinand_decode_ecc(sr3);

	return spifc_exec(SPINAND_CMD_READ_FAST, 2, spinand_plane_col(page, col), 1, 1, buf, NULL, len);
}

bool g7615_nand_is_bad_block(u32 block)
{
	u8 oob[2] = { 0xff, 0xff };
	u32 base_page = block * G7615_NAND_PAGES_PER_BLK;
	bool bad;

	if (block >= 2048U)
		return true;
	if (g_bbt_known[block >> 3] & (1U << (block & 7U)))
		return !!(g_bbt_bad[block >> 3] & (1U << (block & 7U)));

	/* Winbond W25N02KVZEIR factory & Linux spinand_markbad marker: Page 0 OOB[0] != 0xFF */
	bad = (g7615_nand_read_page(base_page, oob, G7615_NAND_PAGE_SIZE, 2, NULL) != 0) ||
	      (oob[0] != 0xff || oob[1] != 0xff);
	bbt_set(block, bad);
	return bad;
}

/* Mark a fenced writable block bad in raw mode (ECC-E off during OOB write, matching Linux spinand_markbad) */
int g7615_nand_mark_bad_fenced(u32 block)
{
	static const u8 bbm[2] = { 0x00, 0x00 };
	u32 base_page = block * G7615_NAND_PAGES_PER_BLK;
	u8 sr2_saved = 0, sr3 = 0;
	int i, ret = 0;

	/* LAYER 2 FENCE */
	if (block < G7615_FENCE_MIN_BLK || block >= g7615_nand_fence_max_blk() ||
	    base_page < G7615_FENCE_MIN_PAGE || base_page + 1 >= g7615_nand_fence_max_page())
		return -EROFS;

	bbt_set(block, true);
	ret = spinand_select_die(base_page);
	if (ret)
		return ret;
	if (!(g_nand.chip_flags & G7615_SPINAND_F_NO_RAW_ECC) &&
	    !spinand_get_feature(0xb0, &sr2_saved) && (sr2_saved & BIT(4)))
		spinand_set_feature(0xb0, sr2_saved & ~BIT(4));

	for (i = 0; i < 2; i++) {
		ret = spinand_write_enable();
		if (ret)
			break;
		ret = spifc_exec(SPINAND_CMD_PROG_LOAD, 2, spinand_plane_col(base_page + i, G7615_NAND_PAGE_SIZE), 0, 1,
				 NULL, bbm, sizeof(bbm));
		if (ret)
			break;
		ret = spifc_exec(SPINAND_CMD_PROG_EXEC, 3, base_page + i, 0, 1, NULL, NULL, 0);
		if (ret)
			break;
		spinand_wait_ready(&sr3, 20000);
	}

	if (sr2_saved & BIT(4)) {
		spinand_set_feature(0xb0, sr2_saved);
		spinand_get_feature(0xb0, &g_nand.sr2);
	}
	return ret;
}

int g7615_nand_erase_block_fenced(u32 block)
{
	u32 page = block * G7615_NAND_PAGES_PER_BLK;
	u8 sr3 = 0;
	int ret;

	/* LAYER 2 FENCE */
	if (block < G7615_FENCE_MIN_BLK || block >= g7615_nand_fence_max_blk() ||
	    page < G7615_FENCE_MIN_PAGE || page >= g7615_nand_fence_max_page())
		return -EROFS;

	if (!g_nand.ready) {
		ret = g7615_nand_init();
		if (ret)
			return ret;
	}

	ret = spinand_select_die(page);
	if (ret)
		return ret;
	ret = spinand_write_enable();
	if (ret)
		return ret;
	ret = spifc_exec(SPINAND_CMD_BLK_ERASE, 3, page, 0, 1, NULL, NULL, 0);
	if (ret)
		return ret;
	ret = spinand_wait_ready(&sr3, 50000);
	if (ret)
		return ret;
	return (sr3 & BIT(2)) ? -EIO : 0;	/* BIT(2) = E_FAIL */
}

int g7615_nand_program_page_fenced(u32 page, const u8 *data)
{
	u8 sr3 = 0;
	int ret;

	/* LAYER 2 FENCE */
	if (page < G7615_FENCE_MIN_PAGE || page >= g7615_nand_fence_max_page())
		return -EROFS;

	ret = spinand_select_die(page);
	if (ret)
		return ret;
	ret = spinand_write_enable();
	if (ret)
		return ret;
	ret = spifc_exec(SPINAND_CMD_PROG_LOAD, 2, spinand_plane_col(page, 0), 0, 1, NULL, data,
			 G7615_NAND_PAGE_SIZE);
	if (ret)
		return ret;
	ret = spifc_exec(SPINAND_CMD_PROG_EXEC, 3, page, 0, 1, NULL, NULL, 0);
	if (ret)
		return ret;
	ret = spinand_wait_ready(&sr3, 20000);
	if (ret)
		return ret;
	return (sr3 & BIT(3)) ? -EIO : 0;	/* BIT(3) = P_FAIL */
}

int g7615_nand_write_part_fenced(const char *part_name, const u8 *src, u32 len,
				 struct g7615_nand_write_res *res)
{
	const struct g7615_nand_part *part;

	if (!res || !src || len == 0)
		return -EINVAL;
	memset(res, 0, sizeof(*res));

	/* LAYER 1 FENCE: only whitelisted WRITABLE partitions inside [FENCE_MIN..FENCE_MAX) */
	part = g7615_nand_find_writable_part(part_name);
	if (!part) {
		res->err = -EROFS;
		return -EROFS;
	}
	if (len > part->size) {
		res->err = -ENOSPC;
		return -ENOSPC;
	}
	return g7615_nand_write_range_fenced(part->offset, part->size, src, len, res);
}

int g7615_nand_test_fence(void)
{
	const u32 fmax = g7615_nand_fence_max_off();
	const u32 locked_offs[] = {
		0x00000000U,	/* Stage-1 bootloader */
		0x00060000U,	/* Stock U-Boot */
		0x00140000U,	/* Stock flash patch */
		SYZYGY_UBOOT_SLOT_A_OFF,	/* U-Boot Slot A (blocked outside /uboot-update) */
		SYZYGY_UBOOT_SLOT_B_OFF,	/* U-Boot Slot B (blocked outside /uboot-update) */
		SYZYGY_STOCK_ENV_OFF,		/* Stock U-Boot env (permanently blocked) */
		SYZYGY_CFG_POOL_OFF,		/* syzygy-cfg first block (blocked outside armed cfg_save) */
		SYZYGY_CFG_POOL_OFF + SYZYGY_CFG_POOL_SIZE - G7615_NAND_BLOCK_SIZE,	/* syzygy-cfg last block */
		0x00500000U,	/* Factory param_tags (PON calibration) */
		0x00900000U,	/* Factory WLAN caldata */
		SYZYGY_FENCE_MIN_OFF - G7615_NAND_BLOCK_SIZE,	/* Last block below fence */
		fmax,		/* Tail BBT reserved */
	};
	unsigned int i;
	int failures = 0;

	printf("g7615_nand: testing 3-layer hardware write fence [0x%08x..0x%08x) (ZERO actual writes):\n",
	       G7615_FENCE_MIN_OFF, fmax);
	for (i = 0; i < ARRAY_SIZE(locked_offs); i++) {
		u32 off = locked_offs[i];
		u32 blk = off / G7615_NAND_BLOCK_SIZE;
		u32 page = off / G7615_NAND_PAGE_SIZE;
		int r_l2 = g7615_nand_erase_block_fenced(blk);
		int r_l3_e = spifc_exec(SPINAND_CMD_BLK_ERASE, 3, page, 0, 1, NULL, NULL, 0);
		int r_l3_p = spifc_exec(SPINAND_CMD_PROG_EXEC, 3, page, 0, 1, NULL, NULL, 0);

		if (r_l2 != -EROFS || r_l3_e != -EROFS || r_l3_p != -EROFS) {
			printf("  [FAIL] 0x%08x not blocked! (l2=%d l3e=%d l3p=%d)\n",
			       off, r_l2, r_l3_e, r_l3_p);
			failures++;
		} else {
			printf("  [PASS] 0x%08x blocked by L2+L3 (-EROFS)\n", off);
		}
	}
	if (g7615_nand_find_writable_part("stock-stage1-uboot") ||
	    g7615_nand_find_writable_part("m5-uboot-slot") ||
	    g7615_nand_find_writable_part("stock-uboot-env") ||
	    g7615_nand_find_writable_part("syzygy-cfg") ||
	    g7615_nand_find_writable_part("stock-factory-ro") ||
	    g7615_nand_find_writable_part("nand-bbt-reserved") ||
	    (!g7615_nand_find_writable_part("ubi") &&
	     (!g7615_nand_find_writable_part("kernel") || !g7615_nand_find_writable_part("rootfs")))) {
		printf("  [FAIL] L1 writable partition whitelist check failed!\n");
		failures++;
	} else {
		printf("  [PASS] L1 whitelist blocks all locked/system zones & allows active OS pool\n");
	}
	return failures ? -EFAULT : 0;
}

int g7615_nand_hash_skip_bad(u32 offset, u32 max_region, u32 req_len,
			     struct g7615_nand_hash_res *res)
{
	sha256_context ctx;
	u8 digest[SHA256_SUM_LEN];
	u32 cur_blk, end_blk, got = 0;
	ulong t0;
	int i, ret;

	if (!res)
		return -EINVAL;
	memset(res, 0, sizeof(*res));
	res->offset = offset;
	res->length = req_len;
	res->all_ff = true;

	if (!g_nand.ready) {
		ret = g7615_nand_init();
		if (ret)
			return ret;
	}
	if ((offset & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    (max_region & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    req_len == 0 || req_len > max_region ||
	    (u64)offset + (u64)max_region > G7615_NAND_TOTAL_SIZE)
		return -EINVAL;

	t0 = get_timer(0);
	sha256_starts(&ctx);

	cur_blk = offset / G7615_NAND_BLOCK_SIZE;
	end_blk = (offset + max_region) / G7615_NAND_BLOCK_SIZE;
	while (got < req_len && cur_blk < end_blk) {
		u32 p;

		if ((cur_blk & 7U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(cur_blk)) {
			res->bad_blocks++;
			cur_blk++;
			continue;
		}
		for (p = 0; p < G7615_NAND_PAGES_PER_BLK && got < req_len; p++) {
			u32 page = cur_blk * G7615_NAND_PAGES_PER_BLK + p;
			u32 chunk = req_len - got;
			u8 ecc = 0;

			if (chunk > G7615_NAND_PAGE_SIZE)
				chunk = G7615_NAND_PAGE_SIZE;
			ret = g7615_nand_read_page(page, g_page_buf, 0,
						   G7615_NAND_PAGE_SIZE, &ecc);
			if (ret)
				return ret;

			if (ecc == 1 || ecc == 3)
				res->ecc_corrected++;
			else if (ecc == 2)
				res->ecc_uncorrectable++;

			if (res->all_ff) {
				for (i = 0; i < (int)chunk; i++) {
					if (g_page_buf[i] != 0xff) {
						res->all_ff = false;
						break;
					}
				}
			}

			sha256_update(&ctx, g_page_buf, chunk);
			res->pages_read++;
			got += chunk;
		}
		cur_blk++;
	}

	res->length = got;
	sha256_finish(&ctx, digest);
	for (i = 0; i < SHA256_SUM_LEN; i++)
		sprintf(res->sha256 + i * 2, "%02x", digest[i]);
	res->sha256[64] = '\0';
	res->elapsed_ms = get_timer(t0);
	/* If caller asked for exact sub-region < max_region and we ran out of good blocks, report -ENOSPC */
	if (got < req_len && req_len < max_region)
		return -ENOSPC;
	return 0;
}

int g7615_nand_hash_range(u32 offset, u32 length, struct g7615_nand_hash_res *res)
{
	u32 max_r;

	if ((offset & (G7615_NAND_BLOCK_SIZE - 1)) == 0) {
		/* Align max_region up to block boundary; if whole-block-aligned, scan up to Flash end on partial len */
		max_r = (length + G7615_NAND_BLOCK_SIZE - 1) & ~(G7615_NAND_BLOCK_SIZE - 1);
		if ((u64)offset + max_r > G7615_NAND_TOTAL_SIZE)
			max_r = (u32)(G7615_NAND_TOTAL_SIZE - offset);
		return g7615_nand_hash_skip_bad(offset, max_r, length, res);
	}
	return -EINVAL;
}

/* ==================== CLI Command: g7615nand ==================== */
/* ==================== Safe Dual-Slot U-Boot Self-Update (0x1c0000 / 0x220000 ONLY) ==================== */
static u32 be32_rd(const u8 *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

static void be32_wr(u8 *p, u32 v)
{
	p[0] = (u8)(v >> 24);
	p[1] = (u8)(v >> 16);
	p[2] = (u8)(v >> 8);
	p[3] = (u8)v;
}

/* ============================================================================
 * M6.17 Streaming UBI Container Writer (SquashFS/FIT -> Linux UBI# on-the-fly)
 *   - Geometry: 128 KiB PEB, 2048 B page/subpage, VID @ 2048, Data @ 4096,
 *     LEB = 126976 B (62 pages). Matches `ubinize -p 128KiB -m 2048` byte-for-byte.
 *   - Writes 2x VTBL PEBs (vol_id 0x7fffefff, compat=5) + dynamic data LEBs,
 *     leaves autoresize volume (e.g. rootfs_data) empty so Linux UBI auto-expands
 *     and UBIFS auto-formats on first boot.
 *   - Full bad-block skip/replay, per-page ECC+readback verify & clean-tail erase.
 * ============================================================================ */
#define G7615_UBI_VID_OFF		G7615_NAND_PAGE_SIZE		/* 2048 */
#define G7615_UBI_DATA_OFF		(2U * G7615_NAND_PAGE_SIZE)	/* 4096 */
#define G7615_UBI_LEB_SIZE		(G7615_NAND_BLOCK_SIZE - G7615_UBI_DATA_OFF) /* 126976 */
#define G7615_UBI_VTBL_VOL_ID		0x7fffefffU
#define G7615_UBI_VTBL_SLOTS		128U
#define G7615_UBI_VTBL_REC_SIZE		172U
#define G7615_UBI_VTBL_BYTES		(G7615_UBI_VTBL_SLOTS * G7615_UBI_VTBL_REC_SIZE)

static inline u32 ubi_hdr_crc32(const u8 *buf, u32 len)
{
	return ~crc32(0, buf, len);
}

static int ubi_write_one_peb(u32 *cur_blk_p, u32 end_blk, u32 image_seq,
			     u32 vol_id, u32 lnum, u8 compat,
			     const u8 *payload, u32 payload_len,
			     struct g7615_nand_write_res *res)
{
	static u8 ec_page[G7615_NAND_PAGE_SIZE];
	static u8 vid_page[G7615_NAND_PAGE_SIZE];
	u32 data_pages = (payload && payload_len) ?
			 ((payload_len + G7615_NAND_PAGE_SIZE - 1U) / G7615_NAND_PAGE_SIZE) : 0U;
	int ret;

	if (payload_len > G7615_UBI_LEB_SIZE)
		return -EINVAL;

	/* Page 0: UBI EC header (64 B big-endian, remainder 0xFF) */
	memset(ec_page, 0xff, sizeof(ec_page));
	memset(ec_page, 0, 64);
	memcpy(ec_page, "UBI#", 4);
	ec_page[4] = 1;
	be32_wr(ec_page + 16, G7615_UBI_VID_OFF);
	be32_wr(ec_page + 20, G7615_UBI_DATA_OFF);
	be32_wr(ec_page + 24, image_seq);
	be32_wr(ec_page + 60, ubi_hdr_crc32(ec_page, 60));

	/* Page 1: UBI VID header (64 B big-endian, dynamic vol_type=1, remainder 0xFF) */
	memset(vid_page, 0xff, sizeof(vid_page));
	memset(vid_page, 0, 64);
	memcpy(vid_page, "UBI!", 4);
	vid_page[4] = 1;	/* version */
	vid_page[5] = 1;	/* UBI_VID_DYNAMIC */
	vid_page[6] = 0;	/* copy_flag */
	vid_page[7] = compat;	/* 5=UBI_COMPAT_REJECT for VTBL, 0 for user vols */
	be32_wr(vid_page + 8, vol_id);
	be32_wr(vid_page + 12, lnum);
	be32_wr(vid_page + 60, ubi_hdr_crc32(vid_page, 60));

	while (*cur_blk_p < end_blk) {
		u32 blk = *cur_blk_p;
		u32 base_page = blk * G7615_NAND_PAGES_PER_BLK;
		u32 p, blk_pages_ok = 0;
		bool blk_bad = false;

		if (g7615_nand_is_bad_block(blk)) {
			res->bad_skipped++;
			(*cur_blk_p)++;
			continue;
		}

		g7615_wdt_kick();
		nand_led_set((blk & 1) == 0);
		ret = g7615_nand_erase_block_fenced(blk);
		if (ret == -EIO) {
			printf("g7615_nand: UBI runtime E_FAIL @ blk %u (0x%08x), marking bad & skipping\n",
			       blk, blk * G7615_NAND_BLOCK_SIZE);
			g7615_nand_mark_bad_fenced(blk);
			res->bad_marked++;
			res->bad_skipped++;
			(*cur_blk_p)++;
			continue;
		}
		if (ret) {
			res->err = ret;
			res->fail_off = blk * G7615_NAND_BLOCK_SIZE;
			return ret;
		}
		res->blocks_erased++;

		/* Program & verify page 0 (EC), page 1 (VID), and data pages 2..(2+data_pages-1) */
		for (p = 0; p < 2U + data_pages; p++) {
			u32 page = base_page + p;
			const u8 *wptr;
			u8 ecc = 0;

			if (p == 0) {
				wptr = ec_page;
			} else if (p == 1) {
				wptr = vid_page;
			} else {
				u32 doff = (p - 2U) * G7615_NAND_PAGE_SIZE;
				u32 rem = payload_len - doff;

				if (rem >= G7615_NAND_PAGE_SIZE) {
					wptr = payload + doff;
				} else {
					memset(g_page_buf, 0xff, G7615_NAND_PAGE_SIZE);
					memcpy(g_page_buf, payload + doff, rem);
					wptr = g_page_buf;
				}
			}

			ret = g7615_nand_program_page_fenced(page, wptr);
			if (ret == -EIO) {
				blk_bad = true;
				break;
			}
			if (ret) {
				res->err = ret;
				res->fail_off = page * G7615_NAND_PAGE_SIZE;
				return ret;
			}
			ret = g7615_nand_read_page(page, g_verify_buf, 0,
						   G7615_NAND_PAGE_SIZE, &ecc);
			if (ret || ecc == 2 || memcmp(wptr, g_verify_buf, G7615_NAND_PAGE_SIZE) != 0) {
				blk_bad = true;
				break;
			}
			blk_pages_ok++;
		}

		if (blk_bad) {
			printf("g7615_nand: UBI runtime P_FAIL/verify @ blk %u (0x%08x), retrying next blk\n",
			       blk, blk * G7615_NAND_BLOCK_SIZE);
			g7615_nand_mark_bad_fenced(blk);
			res->bad_marked++;
			res->bad_skipped++;
			(*cur_blk_p)++;
			continue;
		}

		res->pages_verified += blk_pages_ok;
		res->written_bytes += G7615_NAND_BLOCK_SIZE;
		(*cur_blk_p)++;
		return 0;
	}

	res->err = -ENOSPC;
	res->fail_off = end_blk * G7615_NAND_BLOCK_SIZE;
	return -ENOSPC;
}

int g7615_nand_write_ubi_fenced(const char *part_name,
				const struct g7615_ubi_vol_spec *vols,
				u32 nvols,
				struct g7615_nand_write_res *res)
{
	static u8 vtbl_img[G7615_UBI_VTBL_BYTES];
	const struct g7615_nand_part *part;
	u32 rpebs[G7615_UBI_MAX_VOLS_WRITE];
	u32 total_part_pebs, need_pebs = 2U;
	u32 cur_blk, end_blk, i, r, lnum, empty_crc, image_seq;
	ulong t0;
	int ret;

	if (!part_name || !vols || nvols == 0 || nvols > G7615_UBI_MAX_VOLS_WRITE || !res)
		return -EINVAL;
	memset(res, 0, sizeof(*res));

	part = g7615_nand_find_writable_part(part_name);
	if (!part) {
		res->err = -EROFS;
		return -EROFS;
	}
	res->offset = part->offset;

	if ((part->offset & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    (part->size & (G7615_NAND_BLOCK_SIZE - 1)) ||
	    part->size == 0) {
		res->err = -EINVAL;
		return -EINVAL;
	}
	if (part->offset < G7615_FENCE_MIN_OFF ||
	    (u64)part->offset + part->size > g7615_nand_fence_max_off()) {
		res->err = -EROFS;
		res->fail_off = part->offset;
		return -EROFS;
	}
	if (!g_nand.ready) {
		ret = g7615_nand_init();
		if (ret) {
			res->err = ret;
			return ret;
		}
	}
	if ((u64)part->offset + part->size > ((u64)g_nand.size_mib << 20)) {
		res->err = -ENOSPC;
		res->fail_off = part->offset;
		return -ENOSPC;
	}
	if (g_nand.sr1 != 0x00) {
		ret = spinand_unlock_sr1();
		if (ret) {
			res->err = ret;
			return ret;
		}
	}

	total_part_pebs = part->size / G7615_NAND_BLOCK_SIZE;
	for (i = 0; i < nvols; i++) {
		if (!vols[i].name || !vols[i].name[0]) {
			res->err = -EINVAL;
			return -EINVAL;
		}
		if (vols[i].data && vols[i].len > 0)
			rpebs[i] = (vols[i].len + G7615_UBI_LEB_SIZE - 1U) / G7615_UBI_LEB_SIZE;
		else
			rpebs[i] = 1U;
		need_pebs += rpebs[i];
	}
	/* Require 6 extra PEBs for UBI WL/atomic/bad-block minimum headroom */
	if (need_pebs + 6U > total_part_pebs) {
		res->err = -ENOSPC;
		res->fail_off = part->offset;
		return -ENOSPC;
	}

	/* Build 128-slot Linux UBI Volume Table (22,016 B) */
	memset(vtbl_img, 0, sizeof(vtbl_img));
	empty_crc = ubi_hdr_crc32(vtbl_img, 168);
	for (r = 0; r < G7615_UBI_VTBL_SLOTS; r++) {
		u8 *rec = vtbl_img + r * G7615_UBI_VTBL_REC_SIZE;

		if (r < nvols) {
			size_t nlen = strlen(vols[r].name);
			if (nlen > 127)
				nlen = 127;
			be32_wr(rec + 0, rpebs[r]);
			be32_wr(rec + 4, 1U);	/* alignment = 1 */
			be32_wr(rec + 8, 0U);	/* data_pad = 0 */
			rec[12] = 1;		/* UBI_VID_DYNAMIC */
			rec[13] = 0;		/* upd_marker = 0 */
			rec[14] = (u8)(nlen >> 8);
			rec[15] = (u8)(nlen & 0xff);
			memcpy(rec + 16, vols[r].name, nlen);
			rec[144] = vols[r].autoresize ? 0x01 : 0x00;
			be32_wr(rec + 168, ubi_hdr_crc32(rec, 168));
		} else {
			be32_wr(rec + 168, empty_crc);
		}
	}

	image_seq = crc32(0, vtbl_img, sizeof(vtbl_img)) ^ (u32)get_timer(0);
	if (vols[0].data && vols[0].len >= 64)
		image_seq ^= crc32(0, vols[0].data, vols[0].len < 256 ? vols[0].len : 256);
	if (!image_seq)
		image_seq = 0x47373631U;

	t0 = get_timer(0);
	cur_blk = part->offset / G7615_NAND_BLOCK_SIZE;
	end_blk = (part->offset + part->size) / G7615_NAND_BLOCK_SIZE;
	printf("g7615_nand: UBI-wrap flashing %u vols (%u PEBs, seq=0x%08x) into '%s' [0x%08x..0x%08x)...\n",
	       nvols, need_pebs, image_seq, part->name, part->offset, part->offset + part->size);

	/* 1. Write both VTBL copies (lnum 0 & lnum 1) */
	for (lnum = 0; lnum < 2U; lnum++) {
		ret = ubi_write_one_peb(&cur_blk, end_blk, image_seq,
					G7615_UBI_VTBL_VOL_ID, lnum, 5,
					vtbl_img, sizeof(vtbl_img), res);
		if (ret)
			goto out;
	}

	/* 2. Stream each populated volume's LEBs directly to Flash */
	for (i = 0; i < nvols; i++) {
		if (!vols[i].data || vols[i].len == 0)
			continue;
		for (lnum = 0; lnum < rpebs[i]; lnum++) {
			u32 off = lnum * G7615_UBI_LEB_SIZE;
			u32 chunk = vols[i].len - off;

			if (chunk > G7615_UBI_LEB_SIZE)
				chunk = G7615_UBI_LEB_SIZE;
			ret = ubi_write_one_peb(&cur_blk, end_blk, image_seq,
						i, lnum, 0,
						vols[i].data + off, chunk, res);
			if (ret)
				goto out;
			if ((res->blocks_erased & 7U) == 0)
				printf("  UBI-wrap '%s' LEB %u/%u (blks=%u bad_skip=%u)\n",
				       vols[i].name, lnum + 1, rpebs[i],
				       res->blocks_erased, res->bad_skipped);
		}
	}

	/* 3. Smart Clean-Tail Erase: wipe any remaining non-0xFF blocks so stale UBI headers never poison attach */
	while (cur_blk < end_blk) {
		u8 tecc = 0;
		u32 tbase;
		bool dirty;

		if ((cur_blk & 7U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(cur_blk)) {
			cur_blk++;
			continue;
		}
		tbase = cur_blk * G7615_NAND_PAGES_PER_BLK;
		dirty = (g7615_nand_read_page(tbase, g_verify_buf, 0, 64, &tecc) != 0 ||
			 tecc == 2 || !page_ff_n(g_verify_buf, 64));
		if (!dirty)
			dirty = (g7615_nand_read_page(tbase + 1, g_verify_buf, 0, 64, &tecc) != 0 ||
				 tecc == 2 || !page_ff_n(g_verify_buf, 64));
		if (dirty) {
			ret = g7615_nand_erase_block_fenced(cur_blk);
			if (ret == -EIO) {
				g7615_nand_mark_bad_fenced(cur_blk);
				res->bad_marked++;
			} else if (!ret) {
				res->tail_erased++;
			}
		}
		cur_blk++;
	}

	res->elapsed_ms = get_timer(t0);
	nand_led_set(false);
	printf("g7615_nand: UBI-wrap COMPLETE (%u B, %u blks, tail_clean=%u bad_skip=%u, %lu ms)\n",
	       res->written_bytes, res->blocks_erased, res->tail_erased, res->bad_skipped, res->elapsed_ms);
	return 0;

out:
	res->elapsed_ms = get_timer(t0);
	nand_led_set(false);
	printf("g7615_nand: UBI-wrap FAILED err=%d at 0x%08x\n", res->err, res->fail_off);
	return res->err;
}

/*
 * Check whether `part_name` already contains a valid self-contained UBI layout
 * whose VTBL includes `want_vol` (e.g. "rootfs_data") and does NOT include
 * foreign firmware volumes ("rootfs" / "kernel").
 *
 * Used by /flash-combo when switching from ZWRT (`zwrt-scheme-a`) back to
 * Syzygy (`prod-single-104`) without manual erase or reset_data=1:
 *   - Syzygy -> Syzygy: returns true in <2ms -> user config 100% preserved.
 *   - ZWRT   -> Syzygy: orphan UBI blocks (no VTBL, or VTBL with "rootfs")
 *     -> returns false -> U-Boot auto-repairs rootfs_data seamlessly!
 */
bool g7615_nand_part_has_standalone_ubi_vol(const char *part_name,
					    const char *want_vol)
{
	const struct g7615_nand_part *part;
	u32 start_blk, end_blk, blk;
	u8 hdr[64];

	if (!part_name || !want_vol || !want_vol[0])
		return false;
	part = g7615_nand_find_writable_part(part_name);
	if (!part || part->size < 2U * G7615_NAND_BLOCK_SIZE)
		return false;
	if (!g_nand.ready && g7615_nand_init())
		return false;

	start_blk = part->offset / G7615_NAND_BLOCK_SIZE;
	end_blk = (part->offset + part->size) / G7615_NAND_BLOCK_SIZE;
	for (blk = start_blk; blk < end_blk; blk++) {
		u32 base_page, vid_off, data_off, vpage, vpoff, r;
		u8 ecc = 0;
		bool found_want = false, found_foreign = false;

		if (((blk - start_blk) & 15U) == 0)
			g7615_wdt_kick();
		if (g7615_nand_is_bad_block(blk))
			continue;

		base_page = blk * G7615_NAND_PAGES_PER_BLK;
		if (g7615_nand_read_page(base_page, hdr, 0, 64, &ecc) || ecc == 2)
			continue;
		if (memcmp(hdr, "UBI#", 4) != 0 ||
		    be32_rd(hdr + 60) != ubi_hdr_crc32(hdr, 60))
			continue;

		vid_off = be32_rd(hdr + 16);
		data_off = be32_rd(hdr + 20);
		if (vid_off >= G7615_NAND_BLOCK_SIZE - 64 ||
		    data_off >= G7615_NAND_BLOCK_SIZE - G7615_UBI_VTBL_REC_SIZE ||
		    (data_off & (G7615_NAND_PAGE_SIZE - 1)))
			continue;

		vpage = vid_off / G7615_NAND_PAGE_SIZE;
		vpoff = vid_off % G7615_NAND_PAGE_SIZE;
		if (g7615_nand_read_page(base_page + vpage, hdr, vpoff, 64, &ecc) || ecc == 2)
			continue;
		if (memcmp(hdr, "UBI!", 4) != 0 ||
		    be32_rd(hdr + 60) != ubi_hdr_crc32(hdr, 60))
			continue;
		if (be32_rd(hdr + 8) != G7615_UBI_VTBL_VOL_ID)
			continue;

		/* Valid VTBL PEB inside this partition: inspect first 11 slots (page 0 of VTBL) */
		if (g7615_nand_read_page(base_page + data_off / G7615_NAND_PAGE_SIZE,
					 g_verify_buf, 0, G7615_NAND_PAGE_SIZE, &ecc) || ecc == 2)
			continue;
		for (r = 0; r < (G7615_NAND_PAGE_SIZE / G7615_UBI_VTBL_REC_SIZE); r++) {
			const u8 *rec = g_verify_buf + r * G7615_UBI_VTBL_REC_SIZE;
			u32 rpebs = be32_rd(rec + 0);
			u16 nlen = ((u16)rec[14] << 8) | rec[15];
			char vnm[32];

			if (be32_rd(rec + 168) != ubi_hdr_crc32(rec, 168))
				continue;
			if (rpebs == 0 || nlen == 0 || nlen > 127)
				continue;
			if (nlen >= sizeof(vnm))
				nlen = sizeof(vnm) - 1;
			memcpy(vnm, rec + 16, nlen);
			vnm[nlen] = '\0';
			if (!strcmp(vnm, want_vol))
				found_want = true;
			else if (!strcmp(vnm, "rootfs") || !strcmp(vnm, "kernel"))
				found_foreign = true;
		}
		if (found_want && !found_foreign)
			return true;
		if (found_foreign)
			return false;
	}
	return false;
}

/* Locate unique 16-byte G7615IP record inside uImage payload WITHOUT embedding literal magic in .rodata */
static u8 *find_lan_ip_rec(u8 *payload, u32 dsize, int *count_out)
{
	u8 *found = NULL;
	int cnt = 0;
	u32 i;

	if (dsize < 16) {
		*count_out = 0;
		return NULL;
	}
	for (i = 0; i <= dsize - 16; i += 4) {
		const u8 *p = payload + i;
		if (p[0] == 'G' && p[1] == '7' && p[2] == '6' && p[3] == '1' &&
		    p[4] == '5' && p[5] == 'I' && p[6] == 'P' && p[7] == 0 &&
		    p[12] == 0 && p[13] == 0 && p[14] == 0 && p[15] == 0) {
			found = payload + i;
			cnt++;
		}
	}
	*count_out = cnt;
	return found;
}

static int uboot_write_one_slot(u32 slot_off, const u8 *img, u32 raw_len,
				char *err_msg, size_t err_sz)
{
	u32 start_blk = slot_off / G7615_NAND_BLOCK_SIZE;
	u32 end_blk = (slot_off + G7615_UBOOT_SLOT_MAX_LEN) / G7615_NAND_BLOCK_SIZE;
	u32 start_page = slot_off / G7615_NAND_PAGE_SIZE;
	u32 end_page = (slot_off + G7615_UBOOT_SLOT_MAX_LEN) / G7615_NAND_PAGE_SIZE;
	u32 n_pages = (raw_len + G7615_NAND_PAGE_SIZE - 1U) / G7615_NAND_PAGE_SIZE;
	u32 blk, p;
	u8 sr3 = 0;
	int ret = 0;

	/* Hard double-check: ONLY Slot A (0x1c0000) or Slot B (0x220000) */
	if (slot_off != G7615_UBOOT_SLOT_A_OFF && slot_off != G7615_UBOOT_SLOT_B_OFF) {
		snprintf(err_msg, err_sz, "illegal uboot slot 0x%x", slot_off);
		return -EROFS;
	}
	for (blk = start_blk; blk < end_blk; blk++) {
		if (g7615_nand_is_bad_block(blk)) {
			snprintf(err_msg, err_sz, "bad block at 0x%x", blk * G7615_NAND_BLOCK_SIZE);
			return -EIO;
		}
	}

	/* Select die 0 & unlock SR1 block protect bits if needed */
	spinand_select_die(start_page);
	if (g_nand.sr1 != 0x00)
		spinand_unlock_sr1();

	/* Scoped Layer-3 unlock for ONLY this 256 KiB slot */
	g_uboot_unlock_min_page = start_page;
	g_uboot_unlock_max_page = end_page;

	for (blk = start_blk; blk < end_blk; blk++) {
		u32 page0 = blk * G7615_NAND_PAGES_PER_BLK;

		g7615_wdt_kick();
		ret = spinand_write_enable();
		if (!ret)
			ret = spifc_exec(SPINAND_CMD_BLK_ERASE, 3, page0, 0, 1, NULL, NULL, 0);
		if (!ret)
			ret = spinand_wait_ready(&sr3, 50000);
		if (ret || (sr3 & BIT(2))) {
			snprintf(err_msg, err_sz, "erase failed at 0x%x (ret=%d sr3=0x%x)",
				 blk * G7615_NAND_BLOCK_SIZE, ret, sr3);
			ret = -EIO;
			goto out_lock;
		}
	}

	for (p = 0; p < n_pages; p++) {
		u32 page = start_page + p;
		u32 off = p * G7615_NAND_PAGE_SIZE;
		u32 chunk = (raw_len - off >= G7615_NAND_PAGE_SIZE) ?
			    G7615_NAND_PAGE_SIZE : (raw_len - off);
		const u8 *src_page = img + off;
		u8 ecc = 0;

		if (chunk < G7615_NAND_PAGE_SIZE) {
			memset(g_page_buf, 0xff, G7615_NAND_PAGE_SIZE);
			memcpy(g_page_buf, src_page, chunk);
			src_page = g_page_buf;
		}
		if ((p & 15U) == 0)
			g7615_wdt_kick();
		ret = spinand_write_enable();
		if (!ret)
			ret = spifc_exec(SPINAND_CMD_PROG_LOAD, 2, spinand_plane_col(page, 0),
					 0, 1, NULL, src_page, G7615_NAND_PAGE_SIZE);
		if (!ret)
			ret = spifc_exec(SPINAND_CMD_PROG_EXEC, 3, page, 0, 1, NULL, NULL, 0);
		if (!ret)
			ret = spinand_wait_ready(&sr3, 20000);
		if (ret || (sr3 & BIT(3))) {
			snprintf(err_msg, err_sz, "program failed at page 0x%x (ret=%d sr3=0x%x)",
				 page, ret, sr3);
			ret = -EIO;
			goto out_lock;
		}
		ret = g7615_nand_read_page(page, g_verify_buf, 0, G7615_NAND_PAGE_SIZE, &ecc);
		if (ret || ecc == 2 ||
		    memcmp(g_verify_buf, src_page, G7615_NAND_PAGE_SIZE) != 0) {
			snprintf(err_msg, err_sz, "readback verify failed at page 0x%x (ecc=%u)",
				 page, ecc);
			ret = -EIO;
			goto out_lock;
		}
	}

	/* Verify remaining erased tail pages remain 0xFF */
	for (p = n_pages; p < (G7615_UBOOT_SLOT_MAX_LEN / G7615_NAND_PAGE_SIZE); p++) {
		u8 ecc = 0;
		u32 i;

		if (g7615_nand_read_page(start_page + p, g_verify_buf, 0, G7615_NAND_PAGE_SIZE, &ecc) ||
		    ecc == 2) {
			snprintf(err_msg, err_sz, "tail read failed at page 0x%x", start_page + p);
			ret = -EIO;
			goto out_lock;
		}
		for (i = 0; i < G7615_NAND_PAGE_SIZE; i++) {
			if (g_verify_buf[i] != 0xff) {
				snprintf(err_msg, err_sz, "tail non-FF at page 0x%x", start_page + p);
				ret = -EIO;
				goto out_lock;
			}
		}
	}

out_lock:
	g_uboot_unlock_min_page = 0;
	g_uboot_unlock_max_page = 0;
	return ret;
}

bool g7615_nand_is_uboot_uimage(const u8 *img, u32 len, char *name_out, size_t name_sz)
{
	u8 hdr_copy[64];
	u32 magic, hcrc, dsize, load, ep, dcrc, insn0;

	if (!img || len < 64 + 4096 || len > G7615_UBOOT_SLOT_MAX_LEN)
		return false;
	magic = be32_rd(img + 0);
	hcrc  = be32_rd(img + 4);
	dsize = be32_rd(img + 12);
	load  = be32_rd(img + 16);
	ep    = be32_rd(img + 20);
	dcrc  = be32_rd(img + 24);
	if (magic != 0x27051956U || load != 0x81000000U || ep != 0x81000000U ||
	    img[29] != 22 || img[30] != 1 || img[31] != 0)
		return false;
	if (dsize < 4096 || dsize > G7615_UBOOT_SLOT_MAX_LEN - 64 || 64U + dsize > len)
		return false;
	memcpy(hdr_copy, img, 64);
	memset(hdr_copy + 4, 0, 4);
	if (crc32(0, hdr_copy, 64) != hcrc)
		return false;
	insn0 = (u32)img[64] | ((u32)img[65] << 8) | ((u32)img[66] << 16) | ((u32)img[67] << 24);
	if ((insn0 & 0xfc000000U) != 0x14000000U)
		return false;
	if (crc32(0, img + 64, dsize) != dcrc)
		return false;
	if (name_out && name_sz > 0) {
		size_t k;
		for (k = 0; k < 32 && k + 1 < name_sz && img[32 + k]; k++) {
			u8 ch = img[32 + k];
			name_out[k] = (ch >= 0x20 && ch <= 0x7e && ch != '"' && ch != '\\') ? (char)ch : '_';
		}
		name_out[k] = '\0';
	}
	return true;
}

int g7615_nand_selfupdate_uboot(u32 slot_mask, u8 *img, u32 len,
				const u8 *override_ip,
				struct g7615_uboot_upd_res *res)
{
	u8 hdr_copy[64];
	u32 magic, hcrc, dsize, load, ep, dcrc, calc_hcrc, calc_dcrc;
	u32 padded_len;
	ulong t0;
	int ret;

	memset(res, 0, sizeof(*res));
	if (!g_nand.ready && g7615_nand_init()) {
		snprintf(res->err_msg, sizeof(res->err_msg), "nand not ready");
		res->err = -ENODEV;
		return -ENODEV;
	}
	if (!(slot_mask & G7615_UBOOT_MASK_BOTH) || (slot_mask & ~G7615_UBOOT_MASK_BOTH)) {
		snprintf(res->err_msg, sizeof(res->err_msg), "invalid slot mask");
		res->err = -EINVAL;
		return -EINVAL;
	}
	if (!img || len < 64 || len > G7615_UBOOT_SLOT_MAX_LEN) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "invalid size %u B (must be 64..262144 B)", len);
		res->err = -EINVAL;
		return -EINVAL;
	}

	/* 7-point strict ARM64 Legacy uImage validation BEFORE touching any Flash block */
	magic = be32_rd(img + 0);
	hcrc  = be32_rd(img + 4);
	dsize = be32_rd(img + 12);
	load  = be32_rd(img + 16);
	ep    = be32_rd(img + 20);
	dcrc  = be32_rd(img + 24);
	if (magic != 0x27051956U) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "not a uImage (magic=0x%08x, expect 0x27051956)", magic);
		res->err = -EINVAL;
		return -EINVAL;
	}
	memcpy(hdr_copy, img, 64);
	memset(hdr_copy + 4, 0, 4);
	calc_hcrc = crc32(0, hdr_copy, 64);
	if (calc_hcrc != hcrc) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "uImage header CRC32 mismatch (got 0x%08x want 0x%08x)", calc_hcrc, hcrc);
		res->err = -EINVAL;
		return -EINVAL;
	}
	/* os=17(u-boot), arch=22(IH_ARCH_ARM64), type=1(IH_TYPE_STANDALONE), comp=0(IH_COMP_NONE) */
	if (load != 0x81000000U || ep != 0x81000000U ||
	    img[29] != 22 || img[30] != 1 || img[31] != 0) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "wrong uImage params (load=0x%08x ep=0x%08x arch=%u type=%u comp=%u)",
			 load, ep, img[29], img[30], img[31]);
		res->err = -EINVAL;
		return -EINVAL;
	}
	if (dsize < 4096 || dsize > G7615_UBOOT_SLOT_MAX_LEN - 64 || 64U + dsize > len) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "invalid uImage payload size (dsize=%u len=%u)", dsize, len);
		res->err = -EINVAL;
		return -EINVAL;
	}
	/* Verify ARM64 U-Boot entry instruction (unconditional B imm26: 0x14xxxxxx) */
	{
		u32 insn0 = (u32)img[64] | ((u32)img[65] << 8) |
			    ((u32)img[66] << 16) | ((u32)img[67] << 24);
		if ((insn0 & 0xfc000000U) != 0x14000000U) {
			snprintf(res->err_msg, sizeof(res->err_msg),
				 "payload does not start with ARM64 U-Boot branch (0x%08x)", insn0);
			res->err = -EINVAL;
			return -EINVAL;
		}
	}
	calc_dcrc = crc32(0, img + 64, dsize);
	if (calc_dcrc != dcrc) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "uImage data CRC32 mismatch (got 0x%08x want 0x%08x)", calc_dcrc, dcrc);
		res->err = -EINVAL;
		return -EINVAL;
	}

	{
		unsigned int k;
		for (k = 0; k < 32 && img[32 + k]; k++) {
			u8 ch = img[32 + k];
			res->image_name[k] = (ch >= 0x20 && ch <= 0x7e && ch != '"' && ch != '\\') ?
					     (char)ch : '_';
		}
		res->image_name[k] = '\0';
	}
	/* Optional flash-time LAN IP override: patch unique G7615IP record + recompute data & header CRC32 */
	{
		int ip_cnt = 0;
		u8 *ip_rec = find_lan_ip_rec(img + 64, dsize, &ip_cnt);

		if (override_ip) {
			if (override_ip[0] != 192 || override_ip[1] != 168 ||
			    override_ip[2] > 254 || override_ip[3] != 1) {
				snprintf(res->err_msg, sizeof(res->err_msg),
					 "LAN IP must be 192.168.<0..254>.1 (got %u.%u.%u.%u)",
					 override_ip[0], override_ip[1], override_ip[2], override_ip[3]);
				res->err = -EINVAL;
				return -EINVAL;
			}
			if (ip_cnt != 1 || !ip_rec) {
				snprintf(res->err_msg, sizeof(res->err_msg),
					 "uImage lacks unique G7615IP config (found=%d)", ip_cnt);
				res->err = -EINVAL;
				return -EINVAL;
			}
			memcpy(ip_rec + 8, override_ip, 4);
			dcrc = crc32(0, img + 64, dsize);
			be32_wr(img + 24, dcrc);
			memcpy(hdr_copy, img, 64);
			memset(hdr_copy + 4, 0, 4);
			hcrc = crc32(0, hdr_copy, 64);
			be32_wr(img + 4, hcrc);
			memcpy(res->lan_ip, override_ip, 4);
			res->lan_ip_valid = true;
		} else if (ip_cnt == 1 && ip_rec) {
			memcpy(res->lan_ip, ip_rec + 8, 4);
			res->lan_ip_valid = true;
		}
	}
	res->data_size = dsize;
	res->data_crc32 = dcrc;
	/* Write exact 64 + dsize bytes padded cleanly with 0xFF to 2048B page boundary */
	padded_len = (64U + dsize + G7615_NAND_PAGE_SIZE - 1U) & ~(G7615_NAND_PAGE_SIZE - 1U);
	if (padded_len > G7615_UBOOT_SLOT_MAX_LEN) {
		snprintf(res->err_msg, sizeof(res->err_msg), "padded len overflow");
		res->err = -EINVAL;
		return -EINVAL;
	}
	res->written_bytes = padded_len;
	t0 = get_timer(0);

	/* ALWAYS write Slot B (backup 0x220000) FIRST, then Slot A (primary 0x1c0000) */
	if (slot_mask & G7615_UBOOT_MASK_B) {
		ret = uboot_write_one_slot(G7615_UBOOT_SLOT_B_OFF, img, 64U + dsize,
					   res->err_msg, sizeof(res->err_msg));
		if (ret) {
			res->err = ret;
			res->elapsed_ms = get_timer(t0);
			return ret;
		}
		res->slot_b_ok = true;
	}
	if (slot_mask & G7615_UBOOT_MASK_A) {
		ret = uboot_write_one_slot(G7615_UBOOT_SLOT_A_OFF, img, 64U + dsize,
					   res->err_msg, sizeof(res->err_msg));
		if (ret) {
			res->err = ret;
			res->elapsed_ms = get_timer(t0);
			return ret;
		}
		res->slot_a_ok = true;
	}

	res->elapsed_ms = get_timer(t0);
	printf("g7615_nand: U-Boot self-update OK (slot_b=%d slot_a=%d '%s' %u B crc=0x%08x %lu ms)\n",
	       res->slot_b_ok, res->slot_a_ok, res->image_name, padded_len, dcrc, res->elapsed_ms);
	return 0;
}

int g7615_nand_set_lan_ip(const u8 new_ip[4], struct g7615_uboot_upd_res *res)
{
	static const u32 slots[2] = { G7615_UBOOT_SLOT_A_OFF, G7615_UBOOT_SLOT_B_OFF };
	u8 *scratch = (u8 *)0x89000000UL;
	int s, last_ret = -ENOENT;
	char last_err[96] = "no valid M6.9 uImage in Flash Slot A/B";

	memset(res, 0, sizeof(*res));
	if (!new_ip || new_ip[0] != 192 || new_ip[1] != 168 ||
	    new_ip[2] > 254 || new_ip[3] != 1) {
		snprintf(res->err_msg, sizeof(res->err_msg),
			 "LAN IP must be 192.168.<0..254>.1 (got %u.%u.%u.%u)",
			 new_ip ? new_ip[0] : 0, new_ip ? new_ip[1] : 0,
			 new_ip ? new_ip[2] : 0, new_ip ? new_ip[3] : 0);
		res->err = -EINVAL;
		return -EINVAL;
	}
	if (!g_nand.ready && g7615_nand_init()) {
		snprintf(res->err_msg, sizeof(res->err_msg), "nand not ready");
		res->err = -ENODEV;
		return -ENODEV;
	}

	for (s = 0; s < 2; s++) {
		u32 start_page = slots[s] / G7615_NAND_PAGE_SIZE;
		u32 p;
		bool read_ok = true;

		for (p = 0; p < (G7615_UBOOT_SLOT_MAX_LEN / G7615_NAND_PAGE_SIZE); p++) {
			u8 ecc = 0;
			if (g7615_nand_read_page(start_page + p,
						 scratch + p * G7615_NAND_PAGE_SIZE,
						 0, G7615_NAND_PAGE_SIZE, &ecc) || ecc == 2) {
				read_ok = false;
				break;
			}
		}
		if (!read_ok || be32_rd(scratch) != 0x27051956U)
			continue;
		last_ret = g7615_nand_selfupdate_uboot(G7615_UBOOT_MASK_BOTH, scratch,
						       G7615_UBOOT_SLOT_MAX_LEN, new_ip, res);
		if (last_ret == 0) {
			char ipbuf[20], srvbuf[20];
			snprintf(ipbuf, sizeof(ipbuf), "192.168.%u.1", new_ip[2]);
			snprintf(srvbuf, sizeof(srvbuf), "192.168.%u.108", new_ip[2]);
			env_set("ipaddr", ipbuf);
			env_set("serverip", srvbuf);
			return 0;
		}
		strlcpy(last_err, res->err_msg, sizeof(last_err));
		/* If any Flash write already started and failed, do not silently retry */
		if (res->slot_b_ok || res->slot_a_ok)
			return last_ret;
	}
	strlcpy(res->err_msg, last_err, sizeof(res->err_msg));
	res->err = last_ret;
	return last_ret;
}

static int do_g7615ip(struct cmd_tbl *cmdtp, int flag, int argc, char *const argv[])
{
	struct g7615_uboot_upd_res res;
	const char *p;
	u8 ip[4] = { 0 };
	int oct, ret;

	if (argc < 2) {
		printf("Current LAN IP: %s (use: g7615ip 192.168.<0..254>.1)\n",
		       env_get("ipaddr") ?: "192.168.113.1");
		return CMD_RET_SUCCESS;
	}
	p = argv[1];
	for (oct = 0; oct < 4; oct++) {
		unsigned long v = 0;
		int nd = 0;
		while (*p >= '0' && *p <= '9' && nd < 3) {
			v = v * 10 + (unsigned long)(*p++ - '0');
			nd++;
		}
		if (nd == 0 || v > 255 || (oct < 3 && *p != '.') || (oct == 3 && *p != '\0')) {
			printf("g7615ip: invalid IPv4 (must be 192.168.<0..254>.1)\n");
			return CMD_RET_USAGE;
		}
		ip[oct] = (u8)v;
		if (oct < 3)
			p++;
	}
	ret = g7615_nand_set_lan_ip(ip, &res);
	if (ret) {
		printf("g7615ip: FAILED (%d): %s\n", ret, res.err_msg);
		return CMD_RET_FAILURE;
	}
	printf("g7615ip: SAVED 192.168.%u.1 to Slot B+A (crc=0x%08x, %lu ms)\n",
	       ip[2], res.data_crc32, res.elapsed_ms);
	return CMD_RET_SUCCESS;
}

U_BOOT_CMD(
	g7615ip, 2, 0, do_g7615ip,
	"get/set persistent M6.9 recovery LAN IP (192.168.<0..254>.1)",
	"[192.168.<0..254>.1] - show or save recovery LAN IP to both U-Boot slots"
);

static int do_g7615nand(struct cmd_tbl *cmdtp, int flag, int argc,
			char *const argv[])
{
	const struct g7615_nand_info *info;
	int ret;

	ret = g7615_nand_init();
	if (ret) {
		printf("g7615nand: init failed (%d)\n", ret);
		return CMD_RET_FAILURE;
	}
	info = g7615_nand_get_info();

	if (argc < 2 || !strcmp(argv[1], "info")) {
		unsigned int cnt = 0, i;
		const struct g7615_nand_part *parts = g7615_nand_get_parts(&cnt);

		printf("G7615 V1 SPI-NAND (M5 PERMANENT HARDWARE FENCE [0x%08x..0x%08x)):\n",
		       G7615_FENCE_MIN_OFF, g7615_nand_fence_max_off());
		printf("  SPIFC @ 0x%08lx: ver=0x%08x timing=0x%08x\n",
		       SPIFC_BASE, info->spifc_ver, info->spifc_timing);
		printf("  Chip: %s | ID=%02x:%02x:%02x | %u MiB (blk=%u KiB, page=%u B, oob=%u B)\n",
		       info->model, info->id[0], info->id[1], info->id[2],
		       info->size_mib, info->block_size / 1024,
		       info->page_size, info->oob_size);
		printf("  Features: SR1(prot)=0x%02x SR2(cfg)=0x%02x (ECC=%s BUF=%d) SR3(sts)=0x%02x\n",
		       info->sr1, info->sr2,
		       (info->sr2 & BIT(4)) ? "ON" : "OFF",
		       !!(info->sr2 & BIT(3)), info->sr3);
		printf("  Flash Map & Permanent Write-Protection Policy:\n");
		for (i = 0; i < cnt; i++) {
			printf("    [0x%08x..0x%08x) %6u KiB  %-14s  %s\n",
			       parts[i].offset, parts[i].offset + parts[i].size,
			       parts[i].size / 1024, parts[i].policy, parts[i].name);
		}
		return 0;
	}

	if (!strcmp(argv[1], "test-fence"))
		return g7615_nand_test_fence() ? CMD_RET_FAILURE : 0;

	if (!strcmp(argv[1], "verify-boot")) {
		struct g7615_nand_hash_res r_boot, r_slot, r_blk0;

		printf("g7615nand: read-only verifying block0 (128 KiB), boot+uboot (2.5 MiB), and M5 slot (768 KiB)...\n");
		ret = g7615_nand_hash_range(0x00000000U, 0x00020000U, &r_blk0);
		if (ret)
			return CMD_RET_FAILURE;
		ret = g7615_nand_hash_range(0x00000000U, 0x00280000U, &r_boot);
		if (ret)
			return CMD_RET_FAILURE;
		ret = g7615_nand_hash_range(0x001c0000U, 0x000c0000U, &r_slot);
		if (ret)
			return CMD_RET_FAILURE;
		printf("  [0x00000000..0x00020000) 128 KiB  sha256=%s (%lums, bad=%u ecc_c=%u ecc_u=%u)\n",
		       r_blk0.sha256, r_blk0.elapsed_ms, r_blk0.bad_blocks,
		       r_blk0.ecc_corrected, r_blk0.ecc_uncorrectable);
		printf("  [0x00000000..0x00280000) 2.5 MiB  sha256=%s (%lums, bad=%u ecc_c=%u ecc_u=%u)\n",
		       r_boot.sha256, r_boot.elapsed_ms, r_boot.bad_blocks,
		       r_boot.ecc_corrected, r_boot.ecc_uncorrectable);
		printf("  [0x001c0000..0x00280000) 768 KiB  sha256=%s (%lums, all_ff=%s bad=%u)\n",
		       r_slot.sha256, r_slot.elapsed_ms, r_slot.all_ff ? "YES" : "NO",
		       r_slot.bad_blocks);
		return 0;
	}

	if (!strcmp(argv[1], "sha") && argc >= 4) {
		u32 off = (u32)hextoul(argv[2], NULL);
		u32 len = (u32)hextoul(argv[3], NULL);
		struct g7615_nand_hash_res res;

		ret = g7615_nand_hash_range(off, len, &res);
		if (ret) {
			printf("g7615nand: sha failed (%d)\n", ret);
			return CMD_RET_FAILURE;
		}
		printf("  [0x%08x..0x%08x) %u B: sha256=%s (%lums, all_ff=%s bad=%u ecc_c=%u ecc_u=%u)\n",
		       off, off + len, len, res.sha256, res.elapsed_ms,
		       res.all_ff ? "YES" : "NO", res.bad_blocks,
		       res.ecc_corrected, res.ecc_uncorrectable);
		return 0;
	}

	if (!strcmp(argv[1], "dump") && argc >= 3) {
		u32 off = (u32)hextoul(argv[2], NULL);
		u32 len = (argc >= 4) ? (u32)hextoul(argv[3], NULL) : 64U;
		u32 page = off / G7615_NAND_PAGE_SIZE;
		u32 col = off % G7615_NAND_PAGE_SIZE;
		u8 ecc = 0;
		u32 i;

		if (len > 256)
			len = 256;
		if (col + len > G7615_NAND_PAGE_SIZE)
			len = G7615_NAND_PAGE_SIZE - col;
		ret = g7615_nand_read_page(page, g_page_buf, col, len, &ecc);
		if (ret) {
			printf("g7615nand: dump failed (%d)\n", ret);
			return CMD_RET_FAILURE;
		}
		printf("SPI-NAND @ 0x%08x (page=%u col=0x%x ecc=%u):\n", off, page, col, ecc);
		for (i = 0; i < len; i += 16) {
			u32 j;

			printf("  %08x:", off + i);
			for (j = 0; j < 16 && i + j < len; j++)
				printf(" %02x", g_page_buf[i + j]);
			printf("\n");
		}
		return 0;
	}

	if (!strcmp(argv[1], "health")) {
		struct g7615_nand_health h;
		unsigned int i, cnt = 0;
		const struct g7615_nand_part *p = g7615_nand_get_parts(&cnt);

		ret = g7615_nand_health_scan(&h);
		if (ret) {
			printf("g7615nand: health scan failed (%d)\n", ret);
			return CMD_RET_FAILURE;
		}
		printf("SPI-NAND Health [%s, score=%u/100] (%lu ms):\n",
		       h.verdict, h.health_score, h.elapsed_ms);
		printf("  Blocks : total=%u good=%u bad=%u (used=%u erased=%u)\n",
		       h.total_blocks, h.good_blocks, h.bad_blocks,
		       h.used_blocks, h.erased_blocks);
		printf("  ECC    : clean=%u corrected=%u high_wear=%u uncorrectable=%u\n",
		       h.ecc_clean, h.ecc_corrected, h.ecc_high_wear, h.ecc_uncorrectable);
		if (h.bad_blocks) {
			printf("  Bad blks:");
			for (i = 0; i < h.bad_blocks && i < G7615_HEALTH_BAD_LIST_MAX; i++)
				printf(" #%u(0x%08x)", h.bad_list[i], h.bad_list[i] * G7615_NAND_BLOCK_SIZE);
			printf("\n");
		}
		for (i = 0; i < cnt && i < G7615_MAX_PARTS; i++)
			printf("  %-18s 0x%08x..0x%08x (%3u MiB) %-14s bad=%u\n",
			       p[i].name, p[i].offset, p[i].offset + p[i].size,
			       p[i].size / (1024 * 1024), p[i].policy, h.part_bad[i]);
		return 0;
	}

	if (!strcmp(argv[1], "parts")) {
		unsigned int cnt = 0, i;
		const struct g7615_nand_part *p = g7615_nand_get_parts(&cnt);
		printf("G7615 Partitions (%s seq=%u, %u entries):\n",
		       g7615_nand_parts_is_custom() ? "custom-G76P" : "default",
		       g7615_nand_parts_seq(), cnt);
		for (i = 0; i < cnt; i++)
			printf("  [%2u] %-16s 0x%08x..0x%08x (%4u KiB) %-14s\n",
			       i, p[i].name, p[i].offset, p[i].offset + p[i].size,
			       p[i].size / 1024, p[i].policy);
		return 0;
	}

	if (!strcmp(argv[1], "part-preset") && argc >= 3) {
		bool save = (argc >= 4 && !strcmp(argv[3], "save"));
		ret = g7615_nand_parts_apply_preset(argv[2], save);
		printf("g7615nand part-preset %s save=%d -> %d (seq=%u)\n",
		       argv[2], save, ret, g7615_nand_parts_seq());
		return ret ? CMD_RET_FAILURE : 0;
	}

	if (!strcmp(argv[1], "part-spec") && argc >= 3) {
		bool save = (argc >= 4 && !strcmp(argv[3], "save"));
		char emsg[96] = {0};
		ret = g7615_nand_parts_apply_spec(argv[2], save, emsg, sizeof(emsg));
		printf("g7615nand part-spec save=%d -> %d (seq=%u %s)\n",
		       save, ret, g7615_nand_parts_seq(), ret ? emsg : "OK");
		return ret ? CMD_RET_FAILURE : 0;
	}

	if (!strcmp(argv[1], "write") && argc >= 5) {
		ulong ram = hextoul(argv[3], NULL);
		u32 len = (u32)hextoul(argv[4], NULL);
		struct g7615_nand_write_res wr;
		if (!strncmp(argv[2], "0x", 2)) {
			u32 off = (u32)hextoul(argv[2], NULL);
			u32 maxl = (argc >= 6) ? (u32)hextoul(argv[5], NULL) :
				   ((len + G7615_NAND_BLOCK_SIZE - 1) & ~(G7615_NAND_BLOCK_SIZE - 1));
			ret = g7615_nand_write_range_fenced(off, maxl, (const u8 *)ram, len, &wr);
		} else {
			ret = g7615_nand_write_part_fenced(argv[2], (const u8 *)ram, len, &wr);
		}
		printf("g7615nand write %s: err=%d written=%u blks=%u bad_skip=%u bad_mark=%u (%lu ms)\n",
		       argv[2], wr.err, wr.written_bytes, wr.blocks_erased,
		       wr.bad_skipped, wr.bad_marked, wr.elapsed_ms);
		return ret ? CMD_RET_FAILURE : 0;
	}

	if (!strcmp(argv[1], "erase") && argc >= 3) {
		const struct g7615_nand_part *pt = g7615_nand_find_writable_part(argv[2]);
		struct g7615_nand_erase_res er;

		if (!pt) {
			printf("g7615nand: FENCE_BLOCKED or unknown writable part '%s'\n", argv[2]);
			return CMD_RET_FAILURE;
		}
		ret = g7615_nand_erase_range_fenced(pt->offset, pt->size, &er);
		printf("g7615nand erase %s: err=%d erased=%u bad_skip=%u bad_mark=%u (%lu ms)\n",
		       pt->name, er.err, er.blocks_erased, er.bad_skipped, er.bad_marked, er.elapsed_ms);
		return ret ? CMD_RET_FAILURE : 0;
	}

	return CMD_RET_USAGE;
}

U_BOOT_CMD(
	g7615nand, 6, 0, do_g7615nand,
	"inspect/verify/fence-test G7615 V1 SPI-NAND (W25N02KVZEIR @ 0x10d0f000)",
	"info                  - probe SPI-NAND ID, ECC & permanent write-fence map\n"
	"g7615nand test-fence            - verify 3-layer fence blocks all locked regions (0 writes)\n"
	"g7615nand verify-boot           - read-only SHA-256 of block0, 2.5MiB boot & 768KiB M5 slot\n"
	"g7615nand sha <hex_off> <hex_len> - read-only SHA-256 of page-aligned Flash range\n"
	"g7615nand dump <hex_off> [len]  - read-only hex dump (max 256 B)"
);
