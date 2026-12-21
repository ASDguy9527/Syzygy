// SPDX-License-Identifier: GPL-2.0+
/*
 * ZTE ZXHN G7615 V1 (SoC ZX279132, VID=141) All-Port Bare-Metal NPU/IDM Ethernet Driver
 *
 * Supports ALL 4 physical LAN ports simultaneously:
 *   - lan1 (2.5GbE): XMAC1 (hw_port=6), XPCS1, UNI SerDes1, RTL8221B @ MDIO0 C45 addr 0x1
 *   - lan2 (1GbE):   SMAC1 (hw_port=2), internal GE PHY @ MDIO0 C22 addr 0xb
 *   - lan3 (1GbE):   SMAC2 (hw_port=3), internal GE PHY @ MDIO0 C22 addr 0xc
 *   - lan4 (1GbE):   SMAC3 (hw_port=4), internal GE PHY @ MDIO0 C22 addr 0xd
 *
 * Uses a dedicated 16 MiB Non-Cacheable (MT_NORMAL_NC) DDR DMA arena at 0x90000000
 * for zero-coherency-bug bare-metal polling TX/RX over the ZX279132 NPU/PPU/IDM engine.
 */

#include <command.h>
#include <dm.h>
#include <env.h>
#include <errno.h>
#include <net.h>
#include <time.h>
#include <asm/barriers.h>
#include <asm/io.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/string.h>

/* ==================== SoC MMIO Base Addresses ==================== */
#define TOPCRM_BASE		0x10e10000UL
#define LOCAL_RESET_REG		0x10e10070UL
#define LSP1_CLK_BASE		0x14f00000UL
#define MDIO0_BASE		0x14f01000UL
#define UNI_SERDES_BASE		0x16100000UL
#define PPS_BASE		0x18000000UL
#define NPPT_BASE		0x19000000UL
#define IDM_BASE		0x19280000UL
#define XPCS1_BASE		0x1b000000UL

/* Dedicated 16 MiB Non-Cacheable DMA arena (mapped MT_NORMAL_NC in g7615.c) */
#define ZX_DMA_BASE		0x90000000U
#define ZX_DMA_NORM_BP_OFF	0x000000U	/* 4096 x __be32 = 16 KiB */
#define ZX_DMA_JUMBO_BP_OFF	0x004000U	/* 4096 x __be32 = 16 KiB */
#define ZX_DMA_TX_DESC_OFF	0x008000U	/* 4 x 1024 x 32B = 128 KiB */
#define ZX_DMA_RX_DESC_OFF	0x028000U	/* 24 x 1024 x 32B = 768 KiB */
#define ZX_DMA_NORM_BUF_OFF	0x0e8000U	/* 1024 x 0x900 = 2.25 MiB */
#define ZX_DMA_TX_BUF_OFF	0x328000U	/* 512 x 0x900 = 1.125 MiB */
#define ZX_DMA_JUMBO_BUF_OFF	0x448000U	/* 256 x 0x3f00 = 3.9375 MiB */

#define ZX_TX_RING_SIZE		1024U
#define ZX_RX_RING_SIZE		1024U
#define ZX_BP_RING_SIZE		4096U
#define ZX_NORM_BUF_CNT		1024U
#define ZX_JUMBO_BUF_CNT	256U
#define ZX_TX_BUF_CNT		512U
#define ZX_NORM_BUF_STRIDE	0x900U
#define ZX_JUMBO_BUF_STRIDE	0x3f00U
#define ZX_RX_DATA_OFFSET	0x40U
#define ZX_TX_DATA_OFFSET	0x80U

/* Port HW indices */
#define HW_PORT_LAN2		2U	/* SMAC1, PHY 0xb */
#define HW_PORT_LAN3		3U	/* SMAC2, PHY 0xc */
#define HW_PORT_LAN4		4U	/* SMAC3, PHY 0xd */
#define HW_PORT_LAN1_2G5	6U	/* XMAC1, RTL8221B @ C45 0x1 */

/* G7615 V1 (VID=141 & VID=117) 2.5G port LED: GPIO 37 (bank2.5), active-low.
 * Use ONLY hardware-atomic SET (+0x18) / CLEAR (+0x1c) writes so sibling Bank 2
 * power/reset GPIOs (OP_TXPOWER_ON, WIFI_1DOT8V, PHY_RST, LED_WPS_G, LED_WLAN)
 * are never touched by RMW! */
#define ZX_GPIO_BANK2_DIR	0x10d10080UL
#define ZX_GPIO_BANK2_SET	0x10d10098UL
#define ZX_GPIO_BANK2_CLEAR	0x10d1009cUL
#define G7615_LED_2G5_MASK	((u16)BIT(5))

static inline void zx_led_2g5_set(bool on)
{
	writew(G7615_LED_2G5_MASK,
	       (void __iomem *)(on ? ZX_GPIO_BANK2_CLEAR : ZX_GPIO_BANK2_SET));
}

static inline void rmw32(ulong addr, u32 clr, u32 set)
{
	u32 v = readl((void __iomem *)addr);

	writel((v & ~clr) | set, (void __iomem *)addr);
}

/* ==================== Section A: MDIO0 (C22 & C45) ==================== */
#define MDIO_WDATA		(MDIO0_BASE + 0x04)
#define MDIO_RDATA		(MDIO0_BASE + 0x08)
#define MDIO_C45_REG		(MDIO0_BASE + 0x0c)
#define MDIO_STATUS		(MDIO0_BASE + 0x10)
#define MDIO_CTRL		(MDIO0_BASE + 0x14)

static void zx_mdio0_init(void)
{
	u32 v;

	/* Mux external MDIO0 pins p2-16/p2-17 (pm2[23:19]=0) for RTL8226B/RTL8221B */
	rmw32(0x10e20008UL, 0x00f80000U, 0);
	rmw32(TOPCRM_BASE + 0x38, 0, BIT(23) | BIT(20));
	v = readl((void __iomem *)(LSP1_CLK_BASE + 0x04));
	writel((v | BIT(0) | BIT(1)) & ~BIT(4),
	       (void __iomem *)(LSP1_CLK_BASE + 0x04));
	udelay(400);
	writel(v | BIT(0) | BIT(1) | BIT(4),
	       (void __iomem *)(LSP1_CLK_BASE + 0x04));
	udelay(400);
}

static int zx_mdio_xfer(u32 ctrl)
{
	int i;

	writel(0, (void __iomem *)MDIO_STATUS);
	writel(ctrl | BIT(14), (void __iomem *)MDIO_CTRL);
	for (i = 0; i < 10000; i++) {
		if (readl((void __iomem *)MDIO_STATUS) & BIT(0)) {
			writel(0, (void __iomem *)MDIO_STATUS);
			writel(ctrl, (void __iomem *)MDIO_CTRL);
			return 0;
		}
		udelay(1);
	}
	writel(ctrl, (void __iomem *)MDIO_CTRL);
	return -ETIMEDOUT;
}

static int zx_mdio_c22_read(u8 phy, u8 reg)
{
	u32 ctrl = BIT(12) | (2U << 10) | ((u32)(phy & 0x1f) << 5) | (reg & 0x1f);

	if (zx_mdio_xfer(ctrl))
		return -ETIMEDOUT;
	return readl((void __iomem *)MDIO_RDATA) & 0xffff;
}

static int zx_mdio_c22_write(u8 phy, u8 reg, u16 val)
{
	u32 ctrl = BIT(12) | (1U << 10) | ((u32)(phy & 0x1f) << 5) | (reg & 0x1f);

	writel(val, (void __iomem *)MDIO_WDATA);
	return zx_mdio_xfer(ctrl);
}

static int zx_mdio_c45_addr(u8 phy, u8 devad, u16 reg)
{
	u32 ctrl = BIT(13) | (0U << 10) | ((u32)(phy & 0x1f) << 5) | (devad & 0x1f);

	writel(reg, (void __iomem *)MDIO_C45_REG);
	return zx_mdio_xfer(ctrl);
}

static int zx_mdio_c45_read(u8 phy, u8 devad, u16 reg)
{
	u32 ctrl = BIT(13) | (3U << 10) | ((u32)(phy & 0x1f) << 5) | (devad & 0x1f);

	if (zx_mdio_c45_addr(phy, devad, reg))
		return -ETIMEDOUT;
	if (zx_mdio_xfer(ctrl))
		return -ETIMEDOUT;
	return readl((void __iomem *)MDIO_RDATA) & 0xffff;
}

static int zx_mdio_c45_write(u8 phy, u8 devad, u16 reg, u16 val)
{
	u32 ctrl = BIT(13) | (1U << 10) | ((u32)(phy & 0x1f) << 5) | (devad & 0x1f);

	if (zx_mdio_c45_addr(phy, devad, reg))
		return -ETIMEDOUT;
	writel(val, (void __iomem *)MDIO_WDATA);
	return zx_mdio_xfer(ctrl);
}

static int zx_mdio_c45_modify(u8 phy, u8 devad, u16 reg, u16 mask, u16 set)
{
	int v = zx_mdio_c45_read(phy, devad, reg);

	if (v < 0)
		return v;
	return zx_mdio_c45_write(phy, devad, reg, ((u16)v & ~mask) | set);
}

/* ==================== Section B: 2.5G Port (RTL8221B + SerDes1 + XPCS1 + XMAC1) ==================== */

/* Verified ZX279132 UNI SerDes Lane 1 profiles (word 22 = 0x08b80050!) */
static const u32 zx_uni_lane1_2500[27] = {
	0x04b25002, 0x05368003, 0x213a0b66, 0x047ba080,
	0x0000000f, 0x00000000, 0x00000000, 0x00000000,
	0x00000000, 0x0c010000, 0x00a07020, 0x00000220,
	0x00600000, 0x00842108, 0x00000000, 0x00000000,
	0x00000000, 0x08000000, 0x00000030, 0x00000000,
	0x00800e00, 0x40000142, 0x08b80050, 0x00000000,
	0x00a0c800, 0x00000000, 0x0000e066,
};

static const u32 zx_uni_lane1_sgmii[27] = {
	0x04b11002, 0x05168003, 0x212a0b66, 0x047ba080,
	0x0000000f, 0x00000000, 0x00000000, 0x00000000,
	0x00000000, 0x0c010000, 0x00a07020, 0x00000220,
	0x00600000, 0x00842108, 0x00000000, 0x00000000,
	0x00000000, 0x08000000, 0x00000030, 0x00000000,
	0x00800e00, 0x40000142, 0x08b80050, 0x00000000,
	0x0080c800, 0x00000000, 0x0000e066,
};

static int zx_uni_serdes1_bringup(bool is_2500)
{
	const u32 *tbl = is_2500 ? zx_uni_lane1_2500 : zx_uni_lane1_sgmii;
	u32 control;
	int i;

	rmw32(TOPCRM_BASE + 0x44, 0, BIT(4) | BIT(8) | BIT(9));

	/*
	 * Keep other lane control bits & analog calibration reg 0x16100228 intact
	 * (verified from G7615 V1 cold-boot g7615_init_uni1). Do NOT clobber
	 * LOCAL_RESET_REG (0x10e10070) BIT(5) which stays 0 on ZX279132!
	 */
	control = readl((void __iomem *)(UNI_SERDES_BASE + 0x400)) & ~0xc0U;
	writel(control, (void __iomem *)(UNI_SERDES_BASE + 0x400));
	udelay(1200);

	for (i = 0; i < 27; i++) {
		if (i == 10)	/* Skip 0x228 analog calibration register */
			continue;
		writel(tbl[i], (void __iomem *)(UNI_SERDES_BASE + 0x200 + i * 4));
	}

	writel(control | BIT(7), (void __iomem *)(UNI_SERDES_BASE + 0x400));
	udelay(1200);
	writel(tbl[0] | BIT(12), (void __iomem *)(UNI_SERDES_BASE + 0x200));
	udelay(1200);
	writel(control | 0xc0U, (void __iomem *)(UNI_SERDES_BASE + 0x400));
	udelay(1200);

	for (i = 0; i < 500; i++) {
		if (readl((void __iomem *)(UNI_SERDES_BASE + 0x294)) & BIT(23))
			break;
		mdelay(2);
	}
	if (!(readl((void __iomem *)(UNI_SERDES_BASE + 0x294)) & BIT(23))) {
		printf("zx_eth: UNI SerDes1 PLL lock timeout (mode=%s)\n",
		       is_2500 ? "2500base-x" : "sgmii");
		return -ETIMEDOUT;
	}

	for (i = 0; i < 100; i++) {
		if ((readl((void __iomem *)(UNI_SERDES_BASE + 0x26c)) & 0x5) == 0x5)
			break;
		mdelay(2);
	}
	udelay(2000);
	return 0;
}

static void zx_xpcs1_flush(void)
{
	(void)readl((void __iomem *)(XPCS1_BASE + 0x0c0000));
}

static void zx_xpcs1_soft_reset(void)
{
	int i;

	/* Verified from G7615 V1 cold-boot g7615_reset_xpcs1: assert DIG_CTRL BIT(15) */
	rmw32(XPCS1_BASE + 0x0e0000, 0, BIT(15));
	for (i = 0; i < 200; i++) {
		if (!(readl((void __iomem *)(XPCS1_BASE + 0x0e0000)) & BIT(15)))
			break;
		mdelay(1);
	}
	for (i = 0; i < 200; i++) {
		if (!(readl((void __iomem *)(XPCS1_BASE + 0x0c0000)) & BIT(15)))
			break;
		mdelay(1);
	}
	for (i = 0; i < 200; i++) {
		if (!(readl((void __iomem *)(XPCS1_BASE + 0x7c0000)) & BIT(15)))
			break;
		mdelay(1);
	}
	rmw32(XPCS1_BASE + 0x7e0004, BIT(3) | BIT(8), 0);
	zx_xpcs1_flush();
}

static void zx_xpcs1_2500basex(void)
{
	u32 pma;

	/* Match Linux 7.3.4 g7615_xpcs1_set_mode(is_2500=true) 1:1:
	 * Exit SGMII/AN cleanly BEFORE soft reset, then program fixed 2500BASE-X
	 * with XPCS_MII_AN_EN (BIT(12)) = 0 (0x0140, NOT 0x1140!) so XPCS1 does not
	 * deadlock waiting for Clause-37 AN frames that RTL8221B never sends at 2.5G.
	 */
	rmw32(XPCS1_BASE + 0x7c0000, BIT(12), 0);
	rmw32(XPCS1_BASE + 0x7e0004, BIT(0) | BIT(4), 0);
	rmw32(XPCS1_BASE + 0x7e0000, BIT(9) | BIT(2), 0);
	rmw32(XPCS1_BASE + 0x0e0000, BIT(2), 0);

	zx_xpcs1_soft_reset();

	rmw32(XPCS1_BASE + 0x7e0004, BIT(8) | BIT(3) | (3U << 1), 0);
	rmw32(XPCS1_BASE + 0x7c0000, 0x3060U, 0x0140U);
	writel(0x000e, (void __iomem *)(XPCS1_BASE + 0x0c001c));
	pma = readl((void __iomem *)(XPCS1_BASE + 0x040000)) & ~BIT(13);
	writel(pma | BIT(11), (void __iomem *)(XPCS1_BASE + 0x040000));
	udelay(300);
	writel(pma & ~BIT(11), (void __iomem *)(XPCS1_BASE + 0x040000));
	zx_xpcs1_flush();
}

static void zx_xpcs1_sgmii(int speed, bool full_duplex)
{
	u32 bmcr = BIT(12) | (full_duplex ? BIT(8) : 0);
	int i;

	if (speed == 1000)
		bmcr |= BIT(6);
	else if (speed == 100)
		bmcr |= BIT(13);

	zx_xpcs1_soft_reset();
	writel(0x0001, (void __iomem *)(XPCS1_BASE + 0x0c001c));
	writel(0x2000, (void __iomem *)(XPCS1_BASE + 0x0e0000));
	writel(0x0000, (void __iomem *)(XPCS1_BASE + 0x0e0010));
	writel(0x0000, (void __iomem *)(XPCS1_BASE + 0x0e0014));
	writel(0x0000, (void __iomem *)(XPCS1_BASE + 0x040000));

	/* Pulse PCS low-power cleanly, matching live G7615 V1 SGMII state */
	writel(0x0c40, (void __iomem *)(XPCS1_BASE + 0x0c0000));
	for (i = 0; i < 100; i++) {
		if (((readl((void __iomem *)(XPCS1_BASE + 0x0e0040)) >> 2) & 0x7) != 4)
			break;
		mdelay(1);
	}
	writel(0x0440, (void __iomem *)(XPCS1_BASE + 0x0c0000));

	/* Match live working 192.168.188.1 SGMII in-band AN regs */
	writel(0x0005, (void __iomem *)(XPCS1_BASE + 0x7e0004));
	writel(0x2200, (void __iomem *)(XPCS1_BASE + 0x7e0000));
	writel(bmcr, (void __iomem *)(XPCS1_BASE + 0x7c0000));
	zx_xpcs1_flush();
}

static void zx_xmac1_bringup(int speed, bool full_duplex, bool is_2500)
{
	u32 speed_code, gate;
	int i;

	if (speed == 2500)
		speed_code = 6;
	else if (speed == 1000)
		speed_code = 3;
	else if (speed == 100)
		speed_code = 4;
	else
		speed_code = 7;

	/* Exact verified G7615 V1 cold-boot order (g7615_init_xmac1):
	 * 1. Disable SOPC + XMAC1
	 * 2. Pulse XMAC1 reset (0x192c0004 BIT(11))
	 * 3. Soft-reset & configure XPCS1
	 * 4. Program XMAC1 registers
	 * 5. Bring up UNI SerDes1
	 * 6. Wait for NPPT_XMAC_LINK BIT(1)
	 * 7. Enable SOPC + XMAC1 RX/TX
	 */
	writel(0, (void __iomem *)0x190342c4);
	rmw32(0x19180000, BIT(0), 0);
	rmw32(0x19180010, BIT(0), 0);

	rmw32(0x192c0004, BIT(11), 0);
	udelay(1800);
	rmw32(0x192c0004, 0, BIT(11));

	if (is_2500)
		zx_xpcs1_2500basex();
	else
		zx_xpcs1_sgmii(speed, full_duplex);

	writel(0x00010000U | (speed_code << 29), (void __iomem *)0x19180000);
	writel(0x3e800086U, (void __iomem *)0x19180010);
	writel(0x80000001U, (void __iomem *)0x19180020);
	writel(2, (void __iomem *)0x19180280);
	rmw32(0x19180500, BIT(24), full_duplex ? 0 : BIT(24));
	rmw32(0x19183400, 0, BIT(9));
	rmw32(0x190343f0, BIT(5), full_duplex ? 0 : BIT(5));
	udelay(2000);

	/* Bring up UNI SerDes1 AFTER XPCS1/XMAC1 config */
	zx_uni_serdes1_bringup(is_2500);

	/* Poll NPPT_XMAC_LINK BIT(1) (up to 1.5s) */
	for (i = 0; i < 150; i++) {
		if (readl((void __iomem *)(NPPT_BASE + 0x84)) & BIT(1))
			break;
		mdelay(10);
	}

	gate = readl((void __iomem *)0x190000b8);
	if (gate & BIT(4))
		writel(gate & ~BIT(4), (void __iomem *)0x190000b8);
	for (i = 0; i < 10000; i++) {
		if (readl((void __iomem *)0x190342a8) & BIT(0))
			break;
		udelay(1);
	}
	udelay(4350);
	writel(1, (void __iomem *)0x190342c4);
	if (gate & BIT(4))
		writel(gate, (void __iomem *)0x190000b8);

	rmw32(0x19180010, 0, BIT(0));
	rmw32(0x19180000, 0, BIT(0));
	mdelay(20);
}

enum lan1_phy_kind {
	LAN1_PHY_NONE = 0,
	LAN1_PHY_RTL8221B,
	LAN1_PHY_YT8821,
	LAN1_PHY_GENERIC_C45,
};

extern void g7615_wdt_kick(void);

static enum lan1_phy_kind g_lan1_phy_kind;
static u8 g_lan1_phy_addr = 1;
static u16 g_lan1_phy_id1 = 0xffff;
static u16 g_lan1_phy_id2 = 0xffff;

void g7615_eth_get_lan1_phy_str(char *buf, size_t sz)
{
	const char *kn = (g_lan1_phy_kind == LAN1_PHY_RTL8221B) ?
			 (((g_lan1_phy_id2 & 0xfff0) == 0xc830) ? "RTL8226B" : "RTL8221B") :
			 (g_lan1_phy_kind == LAN1_PHY_YT8821) ? "YT8821" :
			 (g_lan1_phy_kind == LAN1_PHY_GENERIC_C45) ? "C45" : "NONE";

	snprintf(buf, sz, "%s(addr=%u id=%04x:%04x)", kn, g_lan1_phy_addr,
		 g_lan1_phy_id1, g_lan1_phy_id2);
}

static void zx_rtl8221b_init(void)
{
	static const u8 probe_addrs[] = { 1, 0, 2, 3, 4, 5, 6, 7 };
	int id1 = -1, id2 = -1, dly, opt, sds, v, i;
	unsigned int pi;
	u8 a = 1;

	g_lan1_phy_kind = LAN1_PHY_NONE;
	for (pi = 0; pi < ARRAY_SIZE(probe_addrs); pi++) {
		a = probe_addrs[pi];
		id1 = zx_mdio_c45_read(a, 1, 0x0002);
		id2 = zx_mdio_c45_read(a, 1, 0x0003);
		if (id1 > 0 && id1 != 0xffff && id2 >= 0 && id2 != 0xffff) {
			g_lan1_phy_addr = a;
			g_lan1_phy_id1 = (u16)id1;
			g_lan1_phy_id2 = (u16)id2;
			break;
		}
	}
	if (g_lan1_phy_id1 == 0x001c && (g_lan1_phy_id2 & 0xfc00) == 0xc800)
		g_lan1_phy_kind = LAN1_PHY_RTL8221B;
	else if (g_lan1_phy_id1 == 0x4f51 && g_lan1_phy_id2 == 0xea19)
		g_lan1_phy_kind = LAN1_PHY_YT8821;
	else if (g_lan1_phy_id1 != 0xffff && g_lan1_phy_id1 != 0x0000)
		g_lan1_phy_kind = LAN1_PHY_GENERIC_C45;

	printf("zx_eth: MDIO0 C45 lan1 PHY addr=%u ID=0x%04x:0x%04x (kind=%d)\n",
	       g_lan1_phy_addr, g_lan1_phy_id1, g_lan1_phy_id2, (int)g_lan1_phy_kind);

	if (g_lan1_phy_kind != LAN1_PHY_RTL8221B)
		return;

	a = g_lan1_phy_addr;
	/* Exact Linux g7615_mdio.c cold/warm-boot RTL8221B reset + SerDes init:
	 * 1. Sample initial link state (clear latched link-down).
	 * 2. Erratum guard: clear 30.0x75f3[0] & 30.0x697a[5:0] if not 0xdead.
	 * 3. Unconditional PMA soft reset (1.0x0000 BIT(15)) + SerDes option 0 + delay=BIT(3).
	 * 4. Wait for copper link return ONLY if copper was already linked (fast <100ms if unplugged!).
	 */
	(void)zx_mdio_c45_read(a, 1, 0x0001);
	dly = zx_mdio_c45_read(a, 1, 0x0001);
	opt = zx_mdio_c45_read(a, 30, 0x75f3);
	sds = zx_mdio_c45_read(a, 30, 0x697a);
	if (opt >= 0 && opt != 0xdead && (opt & BIT(0)))
		zx_mdio_c45_write(a, 30, 0x75f3, (u16)(opt & ~BIT(0)));
	if (sds >= 0 && sds != 0xdead && (sds & 0x003f))
		zx_mdio_c45_write(a, 30, 0x697a, (u16)(sds & ~0x003f));

	zx_mdio_c45_modify(a, 1, 0x0000, 0, BIT(15));	/* PMA soft reset */
	for (i = 0; i < 100; i++) {
		if ((i & 15) == 0)
			g7615_wdt_kick();
		v = zx_mdio_c45_read(a, 1, 0x0000);
		if (v >= 0 && v != 0xffff && !(v & BIT(15)))
			break;
		mdelay(5);
	}
	zx_mdio_c45_modify(a, 30, 0x75f3, BIT(0), 0);
	zx_mdio_c45_modify(a, 30, 0x697a, 0x003f, 0x0000);
	zx_mdio_c45_modify(a, 31, 0xa400, 0, BIT(14));	/* PHY_HOLD */
	for (i = 0; i < 200; i++) {
		if ((i & 15) == 0)
			g7615_wdt_kick();
		v = zx_mdio_c45_read(a, 31, 0xa434);
		if (v >= 0 && (v & BIT(2)))
			break;
		mdelay(10);
	}
	zx_mdio_c45_modify(a, 31, 0xa400, BIT(14), 0);
	zx_mdio_c45_modify(a, 7, 0x0000, 0, BIT(9));	/* AN restart */
	zx_mdio_c45_modify(a, 30, 0x75b5, 0x000f, BIT(3));
	if (dly >= 0 && (dly & BIT(2))) {
		for (i = 0; i < 60; i++) {
			if ((i & 7) == 0)
				g7615_wdt_kick();
			(void)zx_mdio_c45_read(a, 1, 0x0001);
			v = zx_mdio_c45_read(a, 1, 0x0001);
			if (v >= 0 && (v & BIT(2)))
				break;
			mdelay(50);
		}
	}
	zx_mdio_c45_modify(a, 1, 0x0000, BIT(11), 0);
	/* Program full verified RTL8221B LED regs (matching live Linux 7.3.4) +
	 * ensure front-panel LED_2.5GPHY (GPIO 37 = bank2.5) is configured as output */
	zx_mdio_c45_write(a, 31, 0xd032, 0x00a7);
	zx_mdio_c45_write(a, 31, 0xd034, 0x0004);
	zx_mdio_c45_write(a, 31, 0xd036, 0x0020);
	zx_mdio_c45_write(a, 31, 0xd040, 0x001f);
	zx_mdio_c45_write(a, 31, 0xd044, 0x00fe);
	if (!(readw((void __iomem *)ZX_GPIO_BANK2_DIR) & G7615_LED_2G5_MASK)) {
		zx_led_2g5_set(false);
		writew(readw((void __iomem *)ZX_GPIO_BANK2_DIR) | G7615_LED_2G5_MASK,
		       (void __iomem *)ZX_GPIO_BANK2_DIR);
	}
}

static bool zx_rtl8221b_poll(int *speed, bool *full_duplex, bool *is_2500)
{
	int s1, physr, sds;
	u16 sp;
	u8 a = g_lan1_phy_addr;

	if (g_lan1_phy_kind == LAN1_PHY_NONE)
		return false;
	(void)zx_mdio_c45_read(a, 1, 0x0001);
	s1 = zx_mdio_c45_read(a, 1, 0x0001);
	if (s1 < 0 || !(s1 & BIT(2)))
		return false;

	if (g_lan1_phy_kind == LAN1_PHY_RTL8221B) {
		physr = zx_mdio_c45_read(a, 31, 0xa434);
		if (physr < 0)
			return false;
		*full_duplex = !!(physr & BIT(3));
		sp = physr & 0x0630;
		if (sp == 0x0210)
			*speed = 2500;
		else if (sp == 0x0020 || sp == 0x0230)
			*speed = 1000;
		else if (sp == 0x0010)
			*speed = 100;
		else
			*speed = 10;
		sds = zx_mdio_c45_read(a, 30, 0x7580);
		if (sds >= 0 && (sds & 0x1f) == 0x16)
			*is_2500 = true;
		else if (sds >= 0 && (sds & 0x1f) == 0x02)
			*is_2500 = false;
		else
			*is_2500 = (*speed == 2500);
		return true;
	}

	/* YT8821 or generic C45 2.5G PHY: read standard C45 PMA speed (MMD1 0x0000) */
	physr = zx_mdio_c45_read(a, 1, 0x0000);
	*full_duplex = true;
	if (physr >= 0 && ((physr & 0x2040) == 0x2040) && (((physr >> 2) & 0xf) == 6)) {
		*speed = 2500;
		*is_2500 = true;
	} else {
		*speed = 1000;
		*is_2500 = false;
	}
	return true;
}

/* ==================== Section C: 3x 1G Ports (SMAC1..3, PHY 0xb..0xd) ==================== */
static void zx_gephy_init_all(void)
{
	u8 phy;

	rmw32(TOPCRM_BASE + 0x44, 0, BIT(4));
	rmw32(0x19200018, 0, BIT(12));	/* GEPHY 25 MHz refclk */

	for (phy = 0x0b; phy <= 0x0d; phy++) {
		int bmcr;

		zx_mdio_c22_write(phy, 0x17, 0x2448);
		zx_mdio_c22_write(phy, 0x15, 0x0000);
		bmcr = zx_mdio_c22_read(phy, 0x00);
		if (bmcr >= 0) {
			bmcr &= ~BIT(11);
			bmcr |= BIT(12);
			zx_mdio_c22_write(phy, 0x00, bmcr);
		}
	}
}

static bool zx_gephy_poll(u8 phy, int *speed, bool *full_duplex)
{
	int bmsr, adv, lpa, gcr, gsr;

	(void)zx_mdio_c22_read(phy, 0x01);
	bmsr = zx_mdio_c22_read(phy, 0x01);
	if (bmsr < 0 || !(bmsr & BIT(2)))
		return false;

	gcr = zx_mdio_c22_read(phy, 0x09);
	gsr = zx_mdio_c22_read(phy, 0x0a);
	if (gcr >= 0 && gsr >= 0) {
		if ((gcr & BIT(9)) && (gsr & BIT(11))) {
			*speed = 1000;
			*full_duplex = true;
			return true;
		}
		if ((gcr & BIT(8)) && (gsr & BIT(10))) {
			*speed = 1000;
			*full_duplex = false;
			return true;
		}
	}

	adv = zx_mdio_c22_read(phy, 0x04);
	lpa = zx_mdio_c22_read(phy, 0x05);
	if (adv >= 0 && lpa >= 0) {
		int common = adv & lpa;

		if (common & BIT(8)) {
			*speed = 100;
			*full_duplex = true;
		} else if (common & BIT(7)) {
			*speed = 100;
			*full_duplex = false;
		} else if (common & BIT(6)) {
			*speed = 10;
			*full_duplex = true;
		} else {
			*speed = 10;
			*full_duplex = false;
		}
		return true;
	}

	*speed = 1000;
	*full_duplex = true;
	return true;
}

static void zx_smac_link_up(u8 mac_idx, int speed, bool full_duplex)
{
	ulong base = NPPT_BASE + 0x40000UL * (mac_idx + 1);
	u32 v, conf, gate;
	int i;

	rmw32(0x19200018, 0, BIT(12));
	rmw32(NPPT_BASE + 0x14 + 4 * mac_idx, (7U << 23), 0);
	v = readl((void __iomem *)(NPPT_BASE + 0x34 + 4 * mac_idx));
	if (!v)
		v = 0x01010080U;
	writel(v & ~BIT(18), (void __iomem *)(NPPT_BASE + 0x34 + 4 * mac_idx));

	gate = readl((void __iomem *)(NPPT_BASE + 0xb8));
	if (gate & BIT(4))
		writel(gate & ~BIT(4), (void __iomem *)(NPPT_BASE + 0xb8));
	writel(0, (void __iomem *)(0x190342b0UL + 4 * mac_idx));
	writel(0x00ba2200U, (void __iomem *)base);

	rmw32(0x192c0004, BIT(mac_idx), 0);
	udelay(1800);
	rmw32(0x192c0004, 0, BIT(mac_idx));

	writel(0x00003fffU, (void __iomem *)(base + 0x0004));
	writel(0x80000001U, (void __iomem *)(base + 0x0008));
	writel(0xffff0006U, (void __iomem *)(base + 0x0018));
	writel(0x00011200U, (void __iomem *)(base + 0x00e0));
	rmw32(base + 0x0b00, 0, BIT(9));
	rmw32(base + 0x0d00, 0, BIT(1));
	rmw32(base + 0x0d30, 0, BIT(5));

	conf = 0x00fa0203U;
	if (full_duplex)
		conf |= BIT(13);
	if (speed == 100)
		conf |= BIT(15) | BIT(14);
	else if (speed == 10)
		conf |= BIT(15);
	writel(conf, (void __iomem *)base);

	rmw32(0x190343f0, BIT(mac_idx), full_duplex ? 0 : BIT(mac_idx));
	for (i = 0; i < 10000; i++) {
		if (readl((void __iomem *)(0x19034294UL + 4 * mac_idx)) & BIT(0))
			break;
		udelay(1);
	}
	udelay(4350);
	writel(1, (void __iomem *)(0x190342b0UL + 4 * mac_idx));
	if (gate & BIT(4))
		writel(gate, (void __iomem *)(NPPT_BASE + 0xb8));
}

static void zx_smac_link_down(u8 mac_idx)
{
	ulong base = NPPT_BASE + 0x40000UL * (mac_idx + 1);

	writel(0, (void __iomem *)(0x190342b0UL + 4 * mac_idx));
	rmw32(base, 0x3, 0);
}

/* ==================== Section D: Bare-Metal NPU / PPU / BMU / IDM Engine ==================== */

/* Stock-verified 23-instruction bare-metal PPU microcode (routes hw_ports 1..7 <-> CPU IDM) */
static const u32 zx_ppu_ucode[23][2] = {
	{ 0x00080000, 0x0408061f },
	{ 0x00084000, 0x0000041f },
	{ 0x04000004, 0x00000319 },
	{ 0x00180000, 0x00000007 },
	{ 0x01080002, 0x8001bfe0 },
	{ 0x04000000, 0x00000fd9 },
	{ 0x00180000, 0x00000001 },
	{ 0x04000008, 0x000002f8 },
	{ 0x00180000, 0x00000000 },
	{ 0x07000000, 0x18280523 },
	{ 0x07004000, 0x18300521 },
	{ 0x00000000, 0x00000000 },
	{ 0x05000408, 0x00000525 },
	{ 0x00000000, 0x00000000 },
	{ 0x04000000, 0x0000029b },
	{ 0x00180000, 0x00000000 },
	{ 0x07000000, 0x18280523 },
	{ 0x07004000, 0x18100523 },
	{ 0x01000400, 0x1e000525 },
	{ 0x01004e03, 0x26000528 },
	{ 0x04000000, 0x0000029b },
	{ 0x04000008, 0x0000011b },
	{ 0x00180000, 0x00000000 },
};

/* Stock-verified SPA port route table (ports 1..7 + CPU port 15; includes hw_port 2,3,4 & 6!) */
static const u32 zx_ppu_port_tbl[8] = {
	0x00310010, 0x00520010, 0x00730010, 0x00940010,
	0x00b50010, 0x00d60010, 0x00f70010, 0x01f80000,
};

struct zx_eth_priv {
	bool engine_ready;
	bool phy_inited;
	u8 mac[6];

	/* DMA rings (all inside Non-Cacheable ZX_DMA_BASE) */
	volatile u32 *norm_bp;
	volatile u32 *jumbo_bp;
	u32 norm_bp_prod;
	u32 jumbo_bp_prod;

	u32 tx_idx;
	u32 tx_buf_idx;
	u32 rx_idx[24];
	u8 rx_poll_q;

	/* Last delivered RX buffer awaiting free_pkt() */
	bool has_active_rx;
	u8 active_rx_q;
	u8 active_rx_jumbo;
	u32 active_rx_buf_phys;

	/* Port link state tracking */
	u32 active_port_mask;	/* bitmask of hw_port (bits 2,3,4,6) */
	u8 last_rx_hw_port;

	/* Cached link parameters to avoid needless re-init */
	bool lan1_up;
	int lan1_speed;
	bool lan1_duplex;
	bool lan1_is_2500;
	bool lan1_led_on;
	ulong lan1_led_ms;

	bool ge_up[3];		/* indices 0..2 -> SMAC1..3 (lan2..4) */
	int ge_speed[3];
	bool ge_duplex[3];

	/* Stats */
	u64 tx_pkts;
	u64 rx_pkts;
	u64 rx_by_port[8];
};

static struct zx_eth_priv *g_zx_eth;
bool g_zx_eth_fast_handoff;

static inline void zx_led_2g5_activity(struct zx_eth_priv *priv)
{
	ulong now = get_timer(0);

	if ((long)(now - priv->lan1_led_ms) >= 60L) {
		priv->lan1_led_on = !priv->lan1_led_on;
		zx_led_2g5_set(priv->lan1_led_on);
		priv->lan1_led_ms = now;
	}
}

static int zx_spa_ind_wait(void)
{
	int i;

	for (i = 0; i < 200; i++) {
		if (readl((void __iomem *)0x19008058) & BIT(0))
			return 0;
		udelay(5);
	}
	return -ETIMEDOUT;
}

static int zx_spa_port_init(u32 port)
{
	u32 v;

	writel((port << 20) | 0x0800000aU, (void __iomem *)0x19008054);
	if (zx_spa_ind_wait())
		return -ETIMEDOUT;
	v = (readl((void __iomem *)0x1900805c) & 0xf0000000U) | 0x0fffc00cU;
	if (zx_spa_ind_wait())
		return -ETIMEDOUT;
	writel((port << 20) | 0x0000000aU, (void __iomem *)0x19008054);
	writel(v, (void __iomem *)0x1900805c);
	return 0;
}

static int zx_spa_route_entry(u32 entry)
{
	u32 port = entry >> 21;
	u32 en = (entry >> 20) & 1U;
	u32 field2 = (entry >> 16) & 0xfU;
	u32 field1 = entry & 0xffffU;
	u32 v;

	writel((port << 20) | 0x08000000U, (void __iomem *)0x19008054);
	if (zx_spa_ind_wait())
		return -ETIMEDOUT;
	v = readl((void __iomem *)0x1900805c) & 0xff000000U;
	v |= en | (field1 << 1) | (field2 << 15);
	if (zx_spa_ind_wait())
		return -ETIMEDOUT;
	writel(port << 20, (void __iomem *)0x19008054);
	writel(v, (void __iomem *)0x1900805c);
	return 0;
}

static int zx_ppu_load_batch(u32 count, u32 start_idx, const u32 pairs[4][2])
{
	int i;

	for (i = 0; i < 200; i++) {
		if (readl((void __iomem *)0x18090d04) & BIT(0))
			break;
		udelay(5);
	}
	if (!(readl((void __iomem *)0x18090d04) & BIT(0)))
		return -ETIMEDOUT;

	for (i = 0; i < 4; i++) {
		u32 lo = (i < (int)count) ? pairs[i][1] : 0xffffffffU;
		u32 hi = (i < (int)count) ? pairs[i][0] : 0x07ffffffU;

		writel(lo, (void __iomem *)(0x18090d0cUL + i * 8));
		writel(hi, (void __iomem *)(0x18090d10UL + i * 8));
	}
	writel(start_idx >> 2, (void __iomem *)0x18090d00);

	for (i = 0; i < 200; i++) {
		if (readl((void __iomem *)0x18090d00) & BIT(0))
			return 0;
		udelay(5);
	}
	return -ETIMEDOUT;
}

static int zx_red_tbl_wait(void)
{
	int i;

	for (i = 0; i < 200; i++) {
		if (readl((void __iomem *)0x19020018) & BIT(0))
			return 0;
		udelay(2);
	}
	return -ETIMEDOUT;
}

static void zx_write_mac_hw(const u8 mac[6])
{
	u32 lo = ((u32)mac[2] << 24) | ((u32)mac[3] << 16) |
		 ((u32)mac[4] << 8) | mac[5];
	u32 hi = ((u32)mac[0] << 8) | mac[1];

	writel(lo, (void __iomem *)0x19008300);
	writel(hi, (void __iomem *)0x19008304);
}

static int zx_npu_engine_init(struct zx_eth_priv *priv)
{
	u32 i;
	int ret;

	/* Enable NPPT + TOPCRM clocks (do NOT touch TOPCRM+0x0c bits[26:24]!) */
	rmw32(TOPCRM_BASE + 0x0c, 0, 0x33);
	rmw32(TOPCRM_BASE + 0x44, 0, BIT(4) | BIT(8) | BIT(9));
	rmw32(TOPCRM_BASE + 0x48, 0, 0x1fd7);

	/* SIPC hold */
	writel(2, (void __iomem *)0x19004000);

	/* 1. BMU disable + QMG 4-bank RAM init */
	writel(0, (void __iomem *)0x1903c000);
	writel(0x00005000U, (void __iomem *)0x19024060);
	writel(0x4bb84fa0U, (void __iomem *)0x19024014);
	writel(0, (void __iomem *)0x19024018);
	writel(0x0f, (void __iomem *)0x19024000);
	for (i = 0; i < 400; i++) {
		if ((readl((void __iomem *)0x19024004) & 0x0f) == 0x0f)
			break;
		udelay(10);
	}
	if ((readl((void __iomem *)0x19024004) & 0x0f) != 0x0f) {
		printf("zx_eth: QMG RAM init timeout\n");
		return -ETIMEDOUT;
	}

	/* 2. RED/QMG table init (exact stock 0x88010928 sequence) */
	writel(4, (void __iomem *)0x19020004);
	writel(0x4eff4effU, (void __iomem *)0x19020084);
	writel(0x00004effU, (void __iomem *)0x19020088);

	for (i = 0; i < 0x191; i++) {
		if (zx_red_tbl_wait())
			return -ETIMEDOUT;
		writel(i, (void __iomem *)0x19020014);
		writel(0, (void __iomem *)0x19020028);
		writel(0, (void __iomem *)0x19020024);
		writel(0, (void __iomem *)0x19020020);
		writel(0, (void __iomem *)0x1902001c);
	}
	for (i = 0; i < 0x191; i++) {
		if (zx_red_tbl_wait())
			return -ETIMEDOUT;
		writel(i | 0x00800000U, (void __iomem *)0x19020014);
		writel(0, (void __iomem *)0x19020028);
		writel(0, (void __iomem *)0x19020024);
		writel(0, (void __iomem *)0x19020020);
		writel(0, (void __iomem *)0x1902001c);
	}
	for (i = 0x140; i <= 0x178; i++) {
		if (zx_red_tbl_wait())
			return -ETIMEDOUT;
		writel(i | 0x00800000U, (void __iomem *)0x19020014);
		writel(0, (void __iomem *)0x19020028);
		writel(0, (void __iomem *)0x19020024);
		writel(0, (void __iomem *)0x19020020);
		writel(0x020000b0U, (void __iomem *)0x1902001c);
	}
	writel(0x1fffU, (void __iomem *)0x19020050);
	writel(0x1fffU, (void __iomem *)0x19020064);
	writel(0x1fffU, (void __iomem *)0x19020068);

	rmw32(0x1902c000, 0, 0x3000);
	writel(0, (void __iomem *)0x190343c4);

	/* 3. Load 23-instruction PPU microcode + 8-entry port route table */
	for (i = 0; i < 23; i += 4) {
		u32 cnt = (23 - i >= 4) ? 4 : (23 - i);
		u32 batch[4][2];
		u32 k;

		for (k = 0; k < cnt; k++) {
			batch[k][0] = zx_ppu_ucode[i + k][0];
			batch[k][1] = zx_ppu_ucode[i + k][1];
		}
		ret = zx_ppu_load_batch(cnt, i, batch);
		if (ret) {
			printf("zx_eth: PPU microcode load failed at %u\n", i);
			return ret;
		}
	}
	for (i = 0; i < 8; i++) {
		ret = zx_spa_route_entry(zx_ppu_port_tbl[i]);
		if (ret) {
			printf("zx_eth: SPA route init failed at %u\n", i);
			return ret;
		}
	}
	for (i = 0; i < 200; i++) {
		if (readl((void __iomem *)0x180800d0) & BIT(0))
			break;
		udelay(5);
	}
	writel(0x00c00241U, (void __iomem *)0x180800d8);
	writel(0, (void __iomem *)0x180800d4);

	/* 4. Global & SPA port config */
	writel(0x0fa0000cU, (void __iomem *)0x19002040);
	writel(0x3e80000cU, (void __iomem *)0x19002044);
	writel(0x81008100U, (void __iomem *)0x19008284);
	writel(0x81008100U, (void __iomem *)0x19008288);
	writel(0x81008100U, (void __iomem *)0x1900828c);
	writel(0x81008100U, (void __iomem *)0x19008290);
	for (i = 0; i < 8; i++)
		zx_spa_port_init(i);
	zx_spa_port_init(15);
	writel(0, (void __iomem *)0x1900c008);

	/* 5. IDM ring & Non-Cacheable DMA arena setup (exact cold-boot order) */
	memset((void *)(uintptr_t)ZX_DMA_BASE, 0,
	       ZX_DMA_RX_DESC_OFF + 24U * ZX_RX_RING_SIZE * 32U);
	dsb();

	rmw32(IDM_BASE + 0x0000, 0, 0x000f0000U);
	rmw32(IDM_BASE + 0x0000, 0x0ff00000U, 0x01f00000U);
	writel(0x06060606U, (void __iomem *)(IDM_BASE + 0x0054));
	writel(0x00060606U, (void __iomem *)(IDM_BASE + 0x0058));
	writel(0x07070707U, (void __iomem *)(IDM_BASE + 0x005c));
	writel(0x07070707U, (void __iomem *)(IDM_BASE + 0x0060));
	writel(0x00000f49U, (void __iomem *)(IDM_BASE + 0x03fc));
	writel(0, (void __iomem *)(IDM_BASE + 0x00bc));
	rmw32(IDM_BASE + 0x02c8, 0x3f000000U, 0x12000000U);
	writel(ZX_RX_DATA_OFFSET, (void __iomem *)(IDM_BASE + 0x0124));
	writel(0x01ffffffU, (void __iomem *)(IDM_BASE + 0x0040));	/* mask all 25 IRQs */

	/* CRITICAL ZX279132 order: write 0x10c/0x110 BEFORE 0x104/0x108 */
	writel(0x100U, (void __iomem *)(IDM_BASE + 0x010c));
	writel(0x100U, (void __iomem *)(IDM_BASE + 0x0110));
	writel(ZX_DMA_BASE + ZX_DMA_NORM_BP_OFF, (void __iomem *)(IDM_BASE + 0x0104));
	writel(ZX_DMA_BASE + ZX_DMA_JUMBO_BP_OFF, (void __iomem *)(IDM_BASE + 0x0108));

	priv->norm_bp = (volatile u32 *)(uintptr_t)(ZX_DMA_BASE + ZX_DMA_NORM_BP_OFF);
	priv->jumbo_bp = (volatile u32 *)(uintptr_t)(ZX_DMA_BASE + ZX_DMA_JUMBO_BP_OFF);

	for (i = 0; i < ZX_NORM_BUF_CNT; i++) {
		u32 phys = ZX_DMA_BASE + ZX_DMA_NORM_BUF_OFF + i * ZX_NORM_BUF_STRIDE;

		priv->norm_bp[i] = cpu_to_be32(phys);
	}
	priv->norm_bp_prod = ZX_NORM_BUF_CNT;

	for (i = 0; i < ZX_JUMBO_BUF_CNT; i++) {
		u32 phys = ZX_DMA_BASE + ZX_DMA_JUMBO_BUF_OFF + i * ZX_JUMBO_BUF_STRIDE;

		priv->jumbo_bp[i] = cpu_to_be32(phys);
	}
	priv->jumbo_bp_prod = ZX_JUMBO_BUF_CNT;
	dsb();

	/* Publish initial normal (1024) + jumbo (256) free buffers */
	writel(ZX_NORM_BUF_CNT, (void __iomem *)(IDM_BASE + 0x0100));
	writel(ZX_JUMBO_BUF_CNT << 16, (void __iomem *)(IDM_BASE + 0x0100));

	writel(0, (void __iomem *)(IDM_BASE + 0x00c0));
	rmw32(IDM_BASE + 0x0000, 0x70000000U, 0);
	writel(0x04000000U, (void __iomem *)(IDM_BASE + 0x000c));
	writel(ZX_DMA_BASE + ZX_DMA_TX_DESC_OFF, (void __iomem *)(IDM_BASE + 0x0004));
	writel(ZX_DMA_BASE + ZX_DMA_RX_DESC_OFF, (void __iomem *)(IDM_BASE + 0x0008));

	priv->tx_idx = 0;
	priv->tx_buf_idx = 0;
	memset(priv->rx_idx, 0, sizeof(priv->rx_idx));
	priv->rx_poll_q = 0;
	priv->has_active_rx = false;

	zx_write_mac_hw(priv->mac);

	/* Release SIPC (RX_EN | SPA_13CLK) */
	writel(3, (void __iomem *)0x19004000);

	priv->engine_ready = true;
	return 0;
}

static void zx_sync_all_ports(struct zx_eth_priv *priv, bool verbose)
{
	int speed = 0;
	bool duplex = true, is_2500 = true;
	u32 mask = 0;
	int idx;

	if (!priv->phy_inited) {
		zx_mdio0_init();
		zx_rtl8221b_init();
		zx_gephy_init_all();
		priv->phy_inited = true;
	}

	/* 1. Check 2.5G port lan1 (XMAC1, hw_port=6) */
	if (zx_rtl8221b_poll(&speed, &duplex, &is_2500)) {
		bool need_cfg = !priv->lan1_up ||
				priv->lan1_speed != speed ||
				priv->lan1_duplex != duplex ||
				priv->lan1_is_2500 != is_2500 ||
				!(readl((void __iomem *)(NPPT_BASE + 0x84)) & BIT(1));
		if (need_cfg) {
			zx_xmac1_bringup(speed, duplex, is_2500);
			priv->lan1_up = true;
			priv->lan1_speed = speed;
			priv->lan1_duplex = duplex;
			priv->lan1_is_2500 = is_2500;
		}
		if (verbose) {
			u32 xsts = readl((void __iomem *)(NPPT_BASE + 0x84));
			u32 psts = readl((void __iomem *)(XPCS1_BASE + 0x7c0004));

			printf("  lan1 (2.5G XMAC1, hw=6): UP %dM/%s (%s, xpcs=0x%x, nppt_link=%d)\n",
			       speed, duplex ? "Full" : "Half",
			       is_2500 ? "2500base-x" : "sgmii",
			       psts & 0xffff, !!(xsts & BIT(1)));
		}
		if (!priv->lan1_led_on) {
			priv->lan1_led_on = true;
			zx_led_2g5_set(true);
		}
		mask |= BIT(HW_PORT_LAN1_2G5);
	} else {
		if (priv->lan1_up) {
			rmw32(0x19180010, BIT(0), 0);
			rmw32(0x19180000, BIT(0), 0);
			writel(0, (void __iomem *)0x190342c4);
			priv->lan1_up = false;
		}
		priv->lan1_led_on = false;
		zx_led_2g5_set(false);
		if (verbose)
			printf("  lan1 (2.5G XMAC1, hw=6): down\n");
	}

	/* 2. Check 3x 1G ports lan2..lan4 (SMAC1..3, hw_port=2..4, PHY 0xb..0xd) */
	for (idx = 0; idx < 3; idx++) {
		u8 mac_idx = idx + 1;
		u8 phy = 0x0b + idx;
		u8 hw_port = mac_idx + 1;

		if (zx_gephy_poll(phy, &speed, &duplex)) {
			if (!priv->ge_up[idx] ||
			    priv->ge_speed[idx] != speed ||
			    priv->ge_duplex[idx] != duplex) {
				zx_smac_link_up(mac_idx, speed, duplex);
				priv->ge_up[idx] = true;
				priv->ge_speed[idx] = speed;
				priv->ge_duplex[idx] = duplex;
			}
			if (verbose)
				printf("  lan%d (1G SMAC%u, hw=%u, phy=0x%x): UP %dM/%s\n",
				       idx + 2, mac_idx, hw_port, phy,
				       speed, duplex ? "Full" : "Half");
			mask |= BIT(hw_port);
		} else {
			if (priv->ge_up[idx]) {
				zx_smac_link_down(mac_idx);
				priv->ge_up[idx] = false;
			}
			if (verbose)
				printf("  lan%d (1G SMAC%u, hw=%u, phy=0x%x): down\n",
				       idx + 2, mac_idx, hw_port, phy);
		}
	}

	priv->active_port_mask = mask;
}

/* Periodic hot-plug link poll exported for bare-metal Web Recovery (`httpd`) */
void zx_eth_poll_links(void)
{
	u32 prev;

	if (!g_zx_eth || !g_zx_eth->engine_ready)
		return;
	prev = g_zx_eth->active_port_mask;
	zx_sync_all_ports(g_zx_eth, false);
	if (g_zx_eth->active_port_mask != prev) {
		printf("zx_eth: link change mask 0x%x -> 0x%x (lan1=%s lan2=%s lan3=%s lan4=%s)\n",
		       prev, g_zx_eth->active_port_mask,
		       g_zx_eth->lan1_up ? "UP" : "down",
		       g_zx_eth->ge_up[0] ? "UP" : "down",
		       g_zx_eth->ge_up[1] ? "UP" : "down",
		       g_zx_eth->ge_up[2] ? "UP" : "down");
	}
}

static void zx_idm_rx_release(u8 q, u32 cnt)
{
	int i;

	for (i = 0; i < 200; i++) {
		if (!(readl((void __iomem *)(IDM_BASE + 0x0088)) & BIT(31)))
			break;
		udelay(1);
	}
	writel((cnt & 0x7ffU) | ((u32)q << 12), (void __iomem *)(IDM_BASE + 0x0088));
	for (i = 0; i < 200; i++) {
		if (!(readl((void __iomem *)(IDM_BASE + 0x0088)) & BIT(31)))
			break;
		udelay(1);
	}
}

static void zx_idm_recycle_rx(struct zx_eth_priv *priv, u8 q, u8 is_jumbo,
			      u32 buf_phys)
{
	if (is_jumbo) {
		u32 idx = priv->jumbo_bp_prod & (ZX_BP_RING_SIZE - 1);

		priv->jumbo_bp[idx] = cpu_to_be32(buf_phys);
		priv->jumbo_bp_prod = (idx + 1) & (ZX_BP_RING_SIZE - 1);
	} else {
		u32 idx = priv->norm_bp_prod & (ZX_BP_RING_SIZE - 1);

		priv->norm_bp[idx] = cpu_to_be32(buf_phys);
		priv->norm_bp_prod = (idx + 1) & (ZX_BP_RING_SIZE - 1);
	}
	dsb();

	zx_idm_rx_release(q, 1);
	writel(is_jumbo ? (1U << 16) : 1U, (void __iomem *)(IDM_BASE + 0x0100));
}


/*
 * Strictly quiesce any active U-Boot NPU/IDM DMA AND ensure cold-boot MDIO0 /
 * RTL8221B / GEPHY / TOPCRM clocks are ready before handing off to Linux 7.3.4.
 * Guarantees ZERO DMA writes into 0x90000000 during Linux early boot!
 */
void zx_eth_prepare_for_linux(void)
{
	u8 idx;

	/* 1. Ensure TOPCRM clocks are active FIRST so NPPT/IDM/BMU registers are safely reachable */
	rmw32(TOPCRM_BASE + 0x0c, 0, 0x33);
	rmw32(TOPCRM_BASE + 0x44, 0, BIT(4) | BIT(8) | BIT(9));
	rmw32(TOPCRM_BASE + 0x48, 0, 0x1fd7);

	/* 2. UNCONDITIONALLY quiesce XMAC1, SMAC1..3, SIPC, BMU & IDM DMA (cold OR warm handoff!) */
	writel(0, (void __iomem *)0x190342c4);		/* XMAC1 SOPC off */
	rmw32(0x19180010, BIT(0), 0);			/* XMAC1 RX off */
	rmw32(0x19180000, BIT(0), 0);			/* XMAC1 TX off */
	for (idx = 1; idx <= 3; idx++)
		zx_smac_link_down(idx);
	writel(2, (void __iomem *)0x19004000);		/* SIPC hold */
	writel(0, (void __iomem *)0x1903c000);		/* BMU disable */
	writel(0x01ffffffU, (void __iomem *)(IDM_BASE + 0x0040)); /* Mask all IDM IRQs */
	writel(0, (void __iomem *)(IDM_BASE + 0x0000));	/* Halt IDM DMA */
	dsb();
	mdelay(15);
	if (g_zx_eth) {
		g_zx_eth->engine_ready = false;
		g_zx_eth->lan1_up = false;
		g_zx_eth->ge_up[0] = g_zx_eth->ge_up[1] = g_zx_eth->ge_up[2] = false;
	}

	/* 3. Ensure MDIO0 + GEPHY 25MHz refclk are warm (ZERO DMA armed, ~2 ms).
	 * Linux g7615_mdio.c immediately runs PMA reset + full RTL8221B SerDes init,
	 * so skipping zx_rtl8221b_init() here saves ~4.9 s without affecting HW init.
	 * (zx_eth_start() still runs full zx_rtl8221b_init() for Web Recovery!)
	 */
	if (!g_zx_eth || !g_zx_eth->phy_inited) {
		zx_mdio0_init();
		zx_gephy_init_all();
	}
	printf("zx_eth: unconditional DMA quiesced & PHY/MDIO ready for Linux handoff\n");
}

/* ==================== U-Boot DM Ethernet Ops ==================== */

static int zx_eth_recv(struct udevice *dev, int flags, uchar **packetp);
static int zx_eth_free_pkt(struct udevice *dev, uchar *packet, int length);

static int zx_eth_start(struct udevice *dev)
{
	struct zx_eth_priv *priv = dev_get_priv(dev);
	int wait;

	if (!priv->engine_ready) {
		int ret = zx_npu_engine_init(priv);

		if (ret)
			return ret;
	} else {
		/* Re-entering net/httpd after idle CLI: drain stale RX frames BEFORE link sync */
		uchar *stale = NULL;
		int drained = 0;

		while (drained < 1024) {
			int slen = zx_eth_recv(dev, 0, &stale);

			if (slen <= 0)
				break;
			zx_eth_free_pkt(dev, stale, slen);
			drained++;
		}
	}

	zx_write_mac_hw(priv->mac);
	zx_sync_all_ports(priv, false);

	/* Wait briefly (up to 2.5s) if copper AN is still finishing on cold boot */
	for (wait = 0; !g_zx_eth_fast_handoff && wait < 25 && !priv->active_port_mask; wait++) {
		mdelay(100);
		zx_sync_all_ports(priv, false);
	}

	printf("zx_eth: active ports mask=0x%x (lan1=%s lan2=%s lan3=%s lan4=%s)\n",
	       priv->active_port_mask,
	       priv->lan1_up ? "UP" : "down",
	       priv->ge_up[0] ? "UP" : "down",
	       priv->ge_up[1] ? "UP" : "down",
	       priv->ge_up[2] ? "UP" : "down");
	return 0;
}

static void zx_eth_stop(struct udevice *dev)
{
	/* Keep NPU engine & active links warm between U-Boot net commands */
}

static void zx_emit_tx_one(struct zx_eth_priv *priv, void *packet, int length,
			   u8 dest_hw_port)
{
	u32 slot = priv->tx_idx;
	u32 buf_slot = priv->tx_buf_idx;
	u32 buf_phys = ZX_DMA_BASE + ZX_DMA_TX_BUF_OFF + buf_slot * ZX_NORM_BUF_STRIDE;
	volatile u8 *desc = (volatile u8 *)(uintptr_t)(ZX_DMA_BASE + ZX_DMA_TX_DESC_OFF + slot * 32U);
	u8 *dst = (u8 *)(uintptr_t)(buf_phys + ZX_TX_DATA_OFFSET);
	int pad_len = (length < 60) ? 60 : length;
	u16 len_field = (u16)(pad_len << 1);
	int wait;

	/* Backpressure guard: never overwrite an in-flight TX buffer */
	for (wait = 0; wait < 5000; wait++) {
		u16 done = (u16)(readl((void __iomem *)(IDM_BASE + 0x0084)) & 0xffffU);

		if ((u16)((u16)priv->tx_pkts - done) < (ZX_TX_BUF_CNT - 32U))
			break;
		udelay(1);
	}

	priv->tx_idx = (slot + 1) % ZX_TX_RING_SIZE;
	priv->tx_buf_idx = (buf_slot + 1) % ZX_TX_BUF_CNT;

	memcpy(dst, packet, length);
	if (pad_len > length)
		memset(dst + length, 0, pad_len - length);

	memset((void *)desc, 0, 32);
	*(volatile u32 *)desc = buf_phys;
	desc[4] = len_field & 0xff;
	desc[5] = (len_field >> 8) & 0x7f;
	desc[6] = ZX_TX_DATA_OFFSET;
	desc[7] = 0x0f;
	desc[10] = 0x40 | (dest_hw_port & 0x3f);
	priv->tx_pkts++;
}

static int zx_eth_send(struct udevice *dev, void *packet, int length)
{
	struct zx_eth_priv *priv = dev_get_priv(dev);
	const u8 *p = packet;
	u32 sent = 0;

	if (length <= 0 || length > 1536)
		return -EINVAL;

	if (!priv->active_port_mask)
		zx_sync_all_ports(priv, false);
	if (!priv->active_port_mask)
		return -ENETDOWN;

	/* Unicast reply goes to last RX port if linked; broadcast/unknown floods all linked ports */
	if (!(p[0] & 0x01) && priv->last_rx_hw_port &&
	    (priv->active_port_mask & BIT(priv->last_rx_hw_port))) {
		zx_emit_tx_one(priv, packet, length, priv->last_rx_hw_port);
		sent = 1;
	} else {
		static const u8 ports[4] = {
			HW_PORT_LAN1_2G5, HW_PORT_LAN2, HW_PORT_LAN3, HW_PORT_LAN4
		};
		int i;

		for (i = 0; i < 4; i++) {
			if (priv->active_port_mask & BIT(ports[i])) {
				zx_emit_tx_one(priv, packet, length, ports[i]);
				sent++;
			}
		}
	}

	if (sent) {
		dsb();
		writel(sent << 17, (void __iomem *)(IDM_BASE + 0x0080));
		if (priv->lan1_up)
			zx_led_2g5_activity(priv);
	}
	return 0;
}

static int zx_eth_recv(struct udevice *dev, int flags, uchar **packetp)
{
	struct zx_eth_priv *priv = dev_get_priv(dev);
	int attempt;

	if (priv->has_active_rx)
		return -EAGAIN;

	/* Never sample RX pending while a previous IDM release command is in flight */
	if (readl((void __iomem *)(IDM_BASE + 0x0088)) & BIT(31))
		return -EAGAIN;

	for (attempt = 0; attempt < 4; attempt++) {
		int q = -1, word_idx;

		/* Live poll IDM RX pending registers (queues 0..23, no stale cache) */
		for (word_idx = 0; word_idx < 12; word_idx++) {
			u32 w = readl((void __iomem *)(IDM_BASE + 0x00c4 + word_idx * 4));

			if (w & 0xffffU) {
				q = word_idx * 2;
				break;
			}
			if (w >> 16) {
				q = word_idx * 2 + 1;
				break;
			}
		}
		if (q < 0) {
			if (priv->lan1_up && !priv->lan1_led_on &&
			    (long)(get_timer(0) - priv->lan1_led_ms) >= 120L) {
				priv->lan1_led_on = true;
				zx_led_2g5_set(true);
			}
			return -EAGAIN;
		}

		{
			u32 slot = priv->rx_idx[q];
			volatile u32 *desc = (volatile u32 *)(uintptr_t)(
				ZX_DMA_BASE + ZX_DMA_RX_DESC_OFF +
				(u32)q * (ZX_RX_RING_SIZE * 32U) + slot * 32U);
			u32 buf_phys, w1, len;
			u8 is_jumbo, src_port;

			dsb();
			buf_phys = desc[0];
			if (!buf_phys)
				return -EAGAIN;
			dsb();

			w1 = desc[1];
			len = w1 & 0x3fffU;
			is_jumbo = (w1 >> 14) & 1U;
			src_port = (w1 >> 16) & 0x3fU;

			/* Clear descriptor before advancing so stale slots can never be re-read */
			desc[0] = 0;
			priv->rx_idx[q] = (slot + 1) & (ZX_RX_RING_SIZE - 1);

			priv->rx_pkts++;
			if (src_port < 8)
				priv->rx_by_port[src_port]++;
			if (src_port == HW_PORT_LAN1_2G5 || src_port == HW_PORT_LAN2 ||
			    src_port == HW_PORT_LAN3 || src_port == HW_PORT_LAN4)
				priv->last_rx_hw_port = src_port;

			/* Internally recycle zero-length or control descriptors without wedging */
			if (len < 14 || (w1 & BIT(15))) {
				zx_idm_recycle_rx(priv, (u8)q, is_jumbo, buf_phys);
				continue;
			}

			priv->has_active_rx = true;
			priv->active_rx_q = (u8)q;
			priv->active_rx_jumbo = is_jumbo;
			priv->active_rx_buf_phys = buf_phys;

			if (src_port == HW_PORT_LAN1_2G5 && priv->lan1_up)
				zx_led_2g5_activity(priv);
			*packetp = (uchar *)(uintptr_t)(buf_phys + ZX_RX_DATA_OFFSET);
			return (int)len;
		}
	}
	return -EAGAIN;
}

static int zx_eth_free_pkt(struct udevice *dev, uchar *packet, int length)
{
	struct zx_eth_priv *priv = dev_get_priv(dev);

	if (!priv->has_active_rx)
		return 0;

	zx_idm_recycle_rx(priv, priv->active_rx_q, priv->active_rx_jumbo,
			  priv->active_rx_buf_phys);
	priv->has_active_rx = false;
	return 0;
}

static int zx_eth_write_hwaddr(struct udevice *dev)
{
	struct eth_pdata *pdata = dev_get_plat(dev);
	struct zx_eth_priv *priv = dev_get_priv(dev);

	memcpy(priv->mac, pdata->enetaddr, 6);
	if (priv->engine_ready)
		zx_write_mac_hw(priv->mac);
	return 0;
}

static int zx_eth_read_rom_hwaddr(struct udevice *dev)
{
	struct eth_pdata *pdata = dev_get_plat(dev);
	static const u8 def_mac[6] = { 0x00, 0xd0, 0xd0, 0x61, 0x62, 0x63 };

	memcpy(pdata->enetaddr, def_mac, 6);
	return 0;
}

static int zx_eth_probe(struct udevice *dev)
{
	struct zx_eth_priv *priv = dev_get_priv(dev);
	struct eth_pdata *pdata = dev_get_plat(dev);

	memset(priv, 0, sizeof(*priv));
	memcpy(priv->mac, pdata->enetaddr, 6);
	g_zx_eth = priv;
	return 0;
}

static const struct eth_ops zx_eth_ops = {
	.start = zx_eth_start,
	.send = zx_eth_send,
	.recv = zx_eth_recv,
	.free_pkt = zx_eth_free_pkt,
	.stop = zx_eth_stop,
	.write_hwaddr = zx_eth_write_hwaddr,
	.read_rom_hwaddr = zx_eth_read_rom_hwaddr,
};

static const struct udevice_id zx_eth_ids[] = {
	{ .compatible = "zte,zx279132-eth" },
	{ }
};

U_BOOT_DRIVER(zte_zx279132_eth) = {
	.name = "zte_zx279132_eth",
	.id = UCLASS_ETH,
	.of_match = zx_eth_ids,
	.probe = zx_eth_probe,
	.ops = &zx_eth_ops,
	.priv_auto = sizeof(struct zx_eth_priv),
	.plat_auto = sizeof(struct eth_pdata),
};

/* ==================== Diagnostic CLI Command: g7615net ==================== */
static int do_g7615net(struct cmd_tbl *cmdtp, int flag, int argc,
		       char *const argv[])
{
	struct udevice *dev;
	struct zx_eth_priv *priv;
	int id1, id2;

	if (!g_zx_eth) {
		if (uclass_first_device_err(UCLASS_ETH, &dev)) {
			printf("zx_eth: no ethernet device probed\n");
			return CMD_RET_FAILURE;
		}
	}
	priv = g_zx_eth;
	if (!priv)
		return CMD_RET_FAILURE;

	if (!priv->engine_ready) {
		int ret = zx_npu_engine_init(priv);

		if (ret)
			return CMD_RET_FAILURE;
	}

	printf("G7615 V1 All-Port Ethernet Status (engine=%s, DMA=0x%08x NC):\n",
	       priv->engine_ready ? "READY" : "off", ZX_DMA_BASE);
	zx_sync_all_ports(priv, true);

	id1 = zx_mdio_c45_read(g_lan1_phy_addr, 1, 0x0002);
	id2 = zx_mdio_c45_read(g_lan1_phy_addr, 1, 0x0003);
	printf("  LAN1 C45(addr=%u kind=%d) ID: 0x%04x:0x%04x, opt=0x%04x sds=0x%04x dly=0x%04x\n",
	       g_lan1_phy_addr, (int)g_lan1_phy_kind, id1 & 0xffff, id2 & 0xffff,
	       zx_mdio_c45_read(g_lan1_phy_addr, 30, 0x697a) & 0xffff,
	       zx_mdio_c45_read(g_lan1_phy_addr, 30, 0x7580) & 0xffff,
	       zx_mdio_c45_read(g_lan1_phy_addr, 30, 0x75b5) & 0xffff);
	printf("  SerDes1 PLL=%d RX=0x%x, XPCS1 STS=0x%04x DIG=0x%x, NPPT_XMAC_LINK=0x%x, LOCAL_RST=0x%x\n",
	       !!(readl((void __iomem *)(UNI_SERDES_BASE + 0x294)) & BIT(23)),
	       readl((void __iomem *)(UNI_SERDES_BASE + 0x26c)) & 0xf,
	       readl((void __iomem *)(XPCS1_BASE + 0x7c0004)) & 0xffff,
	       readl((void __iomem *)(XPCS1_BASE + 0x0e0040)) & 0xff,
	       readl((void __iomem *)(NPPT_BASE + 0x84)) & 0x3,
	       readl((void __iomem *)LOCAL_RESET_REG));
	printf("  XMAC1 MIB: tx_frames=%u tx_good=%u rx_frames=%u | IDM: tx_done0=%u\n",
	       readl((void __iomem *)0x19182070),
	       readl((void __iomem *)0x191820b0),
	       readl((void __iomem *)0x19182400),
	       readl((void __iomem *)(IDM_BASE + 0x0084)) & 0xffff);
	printf("  Stats: tx=%llu rx=%llu (last_rx_hw=%u; hw6=%llu hw2=%llu hw3=%llu hw4=%llu)\n",
	       priv->tx_pkts, priv->rx_pkts, priv->last_rx_hw_port,
	       priv->rx_by_port[6], priv->rx_by_port[2],
	       priv->rx_by_port[3], priv->rx_by_port[4]);
	return 0;
}

U_BOOT_CMD(
	g7615net, 2, 0, do_g7615net,
	"init/inspect all 4 G7615 V1 Ethernet ports (2.5G lan1 + 3x1G lan2..4)",
	""
);
