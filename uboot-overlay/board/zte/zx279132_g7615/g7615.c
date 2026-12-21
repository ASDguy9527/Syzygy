// SPDX-License-Identifier: GPL-2.0+
/*
 * ZTE ZXHN G7615 V1 (HW V1.3, VID=141, SoC ZX279132) minimal M1 board support
 */

#include <command.h>
#include <console.h>
#include <cpu_func.h>
#include <init.h>
#include <asm/armv8/mmu.h>
#include <asm/global_data.h>
#include <asm/io.h>
#include <asm/system.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <env.h>
#include <linux/sizes.h>
#include "g7615_spinand.h"
#include "g7615_boot.h"

DECLARE_GLOBAL_DATA_PTR;

/* Populated in lowlevel_init.S before relocation; must reside in .data (not .bss) */
u32 g_g7615_boot_mode __section(".data") = 0;

const char *g7615_boot_mode_str(void)
{
	if (g_g7615_boot_mode == 1)
		return "wps";
	if (g_g7615_boot_mode == 2)
		return "httpd-auto";
	if (g_g7615_boot_mode == 3)
		return "auto-directboot";
	return "manual";
}

#define ZX279132_DDR_BASE		0x80000000UL
/* Stay below 0x9e000000 so stock U-Boot (0x9ecf4000) & top reserved DDR stay untouched */
#define ZX279132_DDR_SAFE_SIZE		0x1e000000UL

#define ZX279132_TOPCRM_RESET_REG	0x10e10204UL
#define ZX279132_WDT_BASE		0x14f09000UL
#define ZX279132_WDT_STRIDE		0x1000UL
#define ZX279132_WDT_COUNT		4U
#define ZX279132_WDT_FEED		0x18
#define ZX279132_WDT_CONTROL		0x1c
#define ZX279132_WDT_KEY		0x12340000U
#define ZX279132_WDT_TOGGLE		0x0c

void g7615_wdt_kick(void)
{
	unsigned int i;

	for (i = 0; i < ZX279132_WDT_COUNT; i++) {
		void __iomem *wdt = (void __iomem *)(ZX279132_WDT_BASE + i * ZX279132_WDT_STRIDE);

		if (readl(wdt + ZX279132_WDT_CONTROL) & BIT(0))
			writel((readl(wdt + ZX279132_WDT_FEED) ^ ZX279132_WDT_TOGGLE) |
			       ZX279132_WDT_KEY, wdt + ZX279132_WDT_FEED);
	}
}
#define ZX279132_GPIO_BASE		0x10d10000UL
#define ZX279132_GPIO_BANK_STRIDE	0x40UL
#define ZX279132_GPIO_DIR		0x00
#define ZX279132_GPIO_DATA		0x14
#define ZX279132_GPIO_SET		0x18
#define ZX279132_GPIO_CLEAR		0x1c

#include "syzygy_board_config.h"

#define G7615_GPIO_KEY_WLAN		SYZYGY_GPIO_KEY_WLAN
#define G7615_GPIO_KEY_WPS		SYZYGY_GPIO_KEY_WPS
#define G7615_GPIO_KEY_RESET		SYZYGY_GPIO_KEY_RESET
#define G7615_GPIO_LED_WPS_G		SYZYGY_GPIO_LED_WPS
#define G7615_GPIO_LED_POWER		SYZYGY_GPIO_LED_POWER

static struct mm_region zx279132_mem_map[] = {
	{
		/* SoC MMIO peripherals (UART0, GPIO, TOPCRM, SPIFC, GIC, WDT) */
		.virt = 0x00000000UL,
		.phys = 0x00000000UL,
		.size = 0x40000000UL,
		.attrs = PTE_BLOCK_MEMTYPE(MT_DEVICE_NGNRNE) |
			 PTE_BLOCK_NON_SHARE |
			 PTE_BLOCK_PXN | PTE_BLOCK_UXN
	}, {
		/* Low 256 MiB DDR4 (cached) */
		.virt = 0x80000000UL,
		.phys = 0x80000000UL,
		.size = 0x10000000UL,
		.attrs = PTE_BLOCK_MEMTYPE(MT_NORMAL) |
			 PTE_BLOCK_INNER_SHARE
	}, {
		/* 16 MiB Non-Cacheable NPU/IDM DMA Arena */
		.virt = 0x90000000UL,
		.phys = 0x90000000UL,
		.size = 0x01000000UL,
		.attrs = PTE_BLOCK_MEMTYPE(MT_NORMAL_NC) |
			 PTE_BLOCK_NON_SHARE
	}, {
		/* Upper 240 MiB DDR4 (cached, relocated U-Boot @ ~0x9dfxxxxx) */
		.virt = 0x91000000UL,
		.phys = 0x91000000UL,
		.size = 0x0f000000UL,
		.attrs = PTE_BLOCK_MEMTYPE(MT_NORMAL) |
			 PTE_BLOCK_INNER_SHARE
	}, {
		0,
	}
};

struct mm_region *mem_map = zx279132_mem_map;

static inline void __iomem *g7615_gpio_bank(unsigned int gpio)
{
	return (void __iomem *)(ZX279132_GPIO_BASE +
				(unsigned long)(gpio >> 4) * ZX279132_GPIO_BANK_STRIDE);
}

static int g7615_gpio_get_dir(unsigned int gpio)
{
	u16 v = readw(g7615_gpio_bank(gpio) + ZX279132_GPIO_DIR);

	return !!(v & BIT(gpio & 0xf));
}

static int g7615_gpio_get(unsigned int gpio)
{
	u16 v = readw(g7615_gpio_bank(gpio) + ZX279132_GPIO_DATA);

	return !!(v & BIT(gpio & 0xf));
}

static void g7615_gpio_set_raw(unsigned int gpio, int high)
{
	void __iomem *bank = g7615_gpio_bank(gpio);
	u16 mask = BIT(gpio & 0xf);

	writew(mask, bank + (high ? ZX279132_GPIO_SET : ZX279132_GPIO_CLEAR));
}

static void g7615_gpio_dir_out(unsigned int gpio, int high)
{
	void __iomem *bank = g7615_gpio_bank(gpio);
	u16 mask = BIT(gpio & 0xf);
	u16 dir;

	g7615_gpio_set_raw(gpio, high);
	dir = readw(bank + ZX279132_GPIO_DIR);
	writew(dir | mask, bank + ZX279132_GPIO_DIR);
}

static void g7615_print_gpio_status(void)
{
	int rst = g7615_gpio_get(G7615_GPIO_KEY_RESET);
	int wps = g7615_gpio_get(G7615_GPIO_KEY_WPS);
	int wlan = g7615_gpio_get(G7615_GPIO_KEY_WLAN);
	int led_wps = g7615_gpio_get(G7615_GPIO_LED_WPS_G);
	int led_pwr = g7615_gpio_get(G7615_GPIO_LED_POWER);

	printf("G7615 Keys (active-low):\n");
	printf("  RESET (GPIO %2u, dir=%d): raw=%d -> %s\n",
	       G7615_GPIO_KEY_RESET, g7615_gpio_get_dir(G7615_GPIO_KEY_RESET),
	       rst, rst ? "released" : "PRESSED");
	printf("  WPS   (GPIO %2u, dir=%d): raw=%d -> %s\n",
	       G7615_GPIO_KEY_WPS, g7615_gpio_get_dir(G7615_GPIO_KEY_WPS),
	       wps, wps ? "released" : "PRESSED");
	printf("  WLAN  (GPIO %2u, dir=%d): raw=%d -> %s\n",
	       G7615_GPIO_KEY_WLAN, g7615_gpio_get_dir(G7615_GPIO_KEY_WLAN),
	       wlan, wlan ? "released" : "PRESSED");
	printf("G7615 LEDs (active-low):\n");
	printf("  WPS_G (GPIO %2u, dir=%d): raw=%d -> %s\n",
	       G7615_GPIO_LED_WPS_G, g7615_gpio_get_dir(G7615_GPIO_LED_WPS_G),
	       led_wps, led_wps ? "OFF" : "ON");
	printf("  POWER (GPIO %2u, dir=%d): raw=%d -> %s\n",
	       G7615_GPIO_LED_POWER, g7615_gpio_get_dir(G7615_GPIO_LED_POWER),
	       led_pwr, led_pwr ? "OFF" : "ON");
}

int print_cpuinfo(void)
{
	printf("CPU:   ZTE ZX279132 (4x Cortex-A53, running at EL%u)\n",
	       current_el());
	return 0;
}

static void g7615_board_pinmux_fixup(void)
{
	u32 pm1 = readl((void __iomem *)0x10e20004UL);
	u32 pm2 = readl((void __iomem *)0x10e20008UL);
	u32 pm3 = readl((void __iomem *)0x10e2000cUL);
	u32 pm4 = readl((void __iomem *)0x10e20010UL);

	/* 1. Ensure MDIO0 external pins p2-16/p2-17 (pm2[23:19]) are muxed to mdio0 (0).
	 *    VID=155 (HX5-FM1Pro) Stage 2 uses a G7610 table (pm2=0x0077fbff -> GPIO45/46),
	 *    blinding MDIO0 to external RTL8226B/RTL8221B. No-op on VID=141 (0x0007fbff). */
	if (pm2 & 0x00f80000U)
		writel(pm2 & ~0x00f80000U, (void __iomem *)0x10e20008UL);

	/* 2. VID=155 (HX5-FM1Pro) Stage 2 SPI-NAND (pm3=0x55000000) normalization:
	 *    Match stock HX5-FM1Pro Linux 4.19 & VID=141 G7615 pinmux/GPIOs so POWER LED
	 *    (GPIO 50), WLAN LED (GPIO 47), WPS (GPIO 20) and cold-booted Linux 7.3.4 work
	 *    cleanly. Pre-drive GPIO 47..54 BEFORE switching pm3 for zero glitch.
	 *    100% no-op on VID=141 (G7615 V1) where pm3 is already 0x5569b6db. */
	if ((pm3 & 0xff000000U) == 0x55000000U && (pm3 & 0x00ffffffU) == 0U) {
		if ((pm1 & 0x001f8000U) != 0x000d8000U)
			writel((pm1 & ~0x001f8000U) | 0x000d8000U,
			       (void __iomem *)0x10e20004UL);
		g7615_gpio_dir_out(47, 1);	/* LED_WLAN OFF */
		g7615_gpio_dir_out(48, 1);	/* WIFI_1V */
		g7615_gpio_dir_out(49, 1);	/* SLIC_RST */
		g7615_gpio_dir_out(50, 0);	/* LED_POWER ON */
		g7615_gpio_dir_out(52, 1);	/* BOB_CHIP_RESET */
		g7615_gpio_dir_out(53, 1);	/* GPIO_BOB_EN */
		g7615_gpio_dir_out(54, 1);	/* WIFI_3DOT3V */
		writel(0x5569b6dbU, (void __iomem *)0x10e2000cUL);
		writel(pm4 | BIT(10), (void __iomem *)0x10e20010UL);
	}
}

int board_init(void)
{
	g7615_board_pinmux_fixup();
	return 0;
}

int dram_init(void)
{
	gd->ram_size = ZX279132_DDR_SAFE_SIZE;
	return 0;
}

int dram_init_banksize(void)
{
	gd->bd->bi_dram[0].start = ZX279132_DDR_BASE;
	gd->bd->bi_dram[0].size = ZX279132_DDR_SAFE_SIZE;
	return 0;
}

/* Flash-time configurable recovery LAN IP (unique 16-byte record in .data;
 * patchable offline OR live via POST /uboot-update?ip=a.b.c.d with uImage CRC32 update) */
struct g7615_lan_ip_cfg {
	char magic[8];
	u8   ip[4];
	u8   reserved[4];
};

volatile struct g7615_lan_ip_cfg g_g7615_lan_ip_cfg = {
	.magic = { 'G', '7', '6', '1', '5', 'I', 'P', '\0' },
	.ip = { 192, 168, 113, 1 },
	.reserved = { 0, 0, 0, 0 },
};

int board_late_init(void)
{
	const struct g7615_nand_info *ni;

	printf("G7615 V1 (ZX279132, VID=141) Mainline U-Boot M6 Direct-Boot & Web Recovery (EL3 PSCI + Fenced SPI-NAND) ready (EL%u, mode=%s)\n",
	       current_el(), g7615_boot_mode_str());
	g7615_wdt_kick();
	g7615_print_gpio_status();

	if (!g7615_nand_init()) {
		char fstr[48];
		ni = g7615_nand_get_info();
		g7615_nand_fence_str(fstr, sizeof(fstr));
		printf("SPI-NAND (%s, %s): %s (%02x:%02x:%02x, %u MiB, timing=0x%08x, ECC=%s)\n",
		       g7615_nand_parts_active_name(), fstr, ni->model,
		       ni->id[0], ni->id[1], ni->id[2], ni->size_mib,
		       ni->spifc_timing, (ni->sr2 & BIT(4)) ? "ON" : "OFF");
		g7615_psci_capture();
	}

	/* Apply embedded flash-time recovery LAN IP before httpd / shell starts */
	{
		u8 a = g_g7615_lan_ip_cfg.ip[0], b = g_g7615_lan_ip_cfg.ip[1];
		u8 c = g_g7615_lan_ip_cfg.ip[2], d = g_g7615_lan_ip_cfg.ip[3];
		if (a == 192 && b == 168 && c <= 254 && d == 1) {
			char ipbuf[20], srvbuf[20];
			snprintf(ipbuf, sizeof(ipbuf), "192.168.%u.1", c);
			snprintf(srvbuf, sizeof(srvbuf), "192.168.%u.108", c);
			env_set("ipaddr", ipbuf);
			env_set("serverip", srvbuf);
		}
	}

	if (g_g7615_boot_mode == 1) {
		g7615_set_recovery_reason("wps_key");
		printf("G7615: WPS key held at boot -> auto-launching Web Recovery (`httpd`)!\n");
		env_set("bootcmd", "httpd");
	} else if (g_g7615_boot_mode == 2) {
		g7615_set_recovery_reason("forced_httpd_arg");
		printf("G7615: forced `httpd` boot arg -> auto-launching Web Recovery (`httpd 90`)!\n");
		env_set("bootcmd", "httpd 90");
	} else if (g_g7615_boot_mode == 3) {
		printf("G7615: auto-directboot mode -> launching `g7615boot auto`!\n");
		env_set("bootcmd", "g7615boot auto");
	} else {
		g7615_set_recovery_reason("manual_shell");
		env_set("bootcmd", NULL);
	}
	return 0;
}

void reset_cpu(void)
{
	/* Verified from stock U-Boot 0x88001f48: writel(1, 0x10e10204) */
	writel(1, (void __iomem *)ZX279132_TOPCRM_RESET_REG);
	while (1)
		asm volatile("wfi");
}

static int do_g7615key(struct cmd_tbl *cmdtp, int flag, int argc,
		       char *const argv[])
{
	if (argc >= 2 && !strcmp(argv[1], "watch")) {
		unsigned long sec = 5;
		unsigned long loops, i;
		int prev_rst, prev_wps, prev_wlan;

		if (argc >= 3)
			sec = simple_strtoul(argv[2], NULL, 10);
		if (sec == 0 || sec > 60)
			sec = 5;

		printf("Watching G7615 keys for %lu s (Ctrl-C to stop)...\n", sec);
		prev_rst = g7615_gpio_get(G7615_GPIO_KEY_RESET);
		prev_wps = g7615_gpio_get(G7615_GPIO_KEY_WPS);
		prev_wlan = g7615_gpio_get(G7615_GPIO_KEY_WLAN);
		printf("  initial: RESET=%d WPS=%d WLAN=%d\n",
		       prev_rst, prev_wps, prev_wlan);

		loops = sec * 50;
		for (i = 0; i < loops; i++) {
			int r = g7615_gpio_get(G7615_GPIO_KEY_RESET);
			int w = g7615_gpio_get(G7615_GPIO_KEY_WPS);
			int l = g7615_gpio_get(G7615_GPIO_KEY_WLAN);

			if (r != prev_rst) {
				printf("  [t=%lums] RESET -> %s (raw=%d)\n",
				       i * 20, r ? "released" : "PRESSED", r);
				prev_rst = r;
			}
			if (w != prev_wps) {
				printf("  [t=%lums] WPS   -> %s (raw=%d)\n",
				       i * 20, w ? "released" : "PRESSED", w);
				prev_wps = w;
			}
			if (l != prev_wlan) {
				printf("  [t=%lums] WLAN  -> %s (raw=%d)\n",
				       i * 20, l ? "released" : "PRESSED", l);
				prev_wlan = l;
			}
			if (ctrlc()) {
				printf("  stopped by Ctrl-C\n");
				break;
			}
			mdelay(20);
		}
		return 0;
	}

	g7615_print_gpio_status();
	return 0;
}

U_BOOT_CMD(
	g7615key, 3, 0, do_g7615key,
	"read G7615 V1 physical buttons (Reset/WPS/WLAN) & LED GPIO state",
	"         - print current GPIO state\n"
	"g7615key watch [sec] - live watch button press/release (default 5s)"
);

static int do_g7615led(struct cmd_tbl *cmdtp, int flag, int argc,
		       char *const argv[])
{
	unsigned int gpio;
	const char *name;
	int before, after;

	if (argc < 3)
		return CMD_RET_USAGE;

	if (!strcmp(argv[1], "wps")) {
		gpio = G7615_GPIO_LED_WPS_G;
		name = "WPS_G";
	} else if (!strcmp(argv[1], "power")) {
		gpio = G7615_GPIO_LED_POWER;
		name = "POWER";
	} else {
		return CMD_RET_USAGE;
	}

	before = g7615_gpio_get(gpio);

	if (!strcmp(argv[2], "on")) {
		g7615_gpio_dir_out(gpio, 0);
	} else if (!strcmp(argv[2], "off")) {
		g7615_gpio_dir_out(gpio, 1);
	} else if (!strcmp(argv[2], "toggle")) {
		g7615_gpio_dir_out(gpio, !before);
	} else if (!strcmp(argv[2], "blink")) {
		int i;

		printf("LED %s (GPIO %u): blinking 3x (before raw=%d)\n",
		       name, gpio, before);
		for (i = 0; i < 3; i++) {
			g7615_gpio_dir_out(gpio, 0);
			mdelay(200);
			g7615_gpio_dir_out(gpio, 1);
			mdelay(200);
		}
		g7615_gpio_dir_out(gpio, before);
		after = g7615_gpio_get(gpio);
		printf("LED %s (GPIO %u): blink done (restored raw=%d)\n",
		       name, gpio, after);
		return 0;
	} else {
		return CMD_RET_USAGE;
	}

	after = g7615_gpio_get(gpio);
	printf("LED %s (GPIO %u): dir=%d raw %d -> %d (%s)\n",
	       name, gpio, g7615_gpio_get_dir(gpio), before, after,
	       after ? "OFF" : "ON");
	return 0;
}

U_BOOT_CMD(
	g7615led, 3, 0, do_g7615led,
	"control G7615 V1 LEDs (wps/power, active-low)",
	"<wps|power> <on|off|toggle|blink>"
);
