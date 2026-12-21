// SPDX-License-Identifier: GPL-2.0+
/*
 * ZTE ZX279132/ZX279133 PL011-variant UART driver
 * Verified register offsets from G7615 V1 stock U-Boot & Linux amba-pl011:
 *   DR  = +0x04
 *   RSR = +0x08
 *   FR  = +0x14 (RXFE = BIT(4), TXFF = BIT(5))
 */

#include <dm.h>
#include <errno.h>
#include <serial.h>
#include <asm/io.h>
#include <linux/bitops.h>

#define ZTE_UART_DR		0x04
#define ZTE_UART_RSR		0x08
#define ZTE_UART_FR		0x14
#define ZTE_UART_FR_RXFE	BIT(4)
#define ZTE_UART_FR_TXFF	BIT(5)

struct zte_uart_plat {
	void __iomem *base;
};

static int zte_uart_setbrg(struct udevice *dev, int baudrate)
{
	/* Keep Stage 1 / stock U-Boot live 115200 8N1 setup intact */
	return 0;
}

static int zte_uart_putc(struct udevice *dev, const char ch)
{
	struct zte_uart_plat *plat = dev_get_plat(dev);

	if (readl(plat->base + ZTE_UART_FR) & ZTE_UART_FR_TXFF)
		return -EAGAIN;

	writel((u8)ch, plat->base + ZTE_UART_DR);
	return 0;
}

static int zte_uart_getc(struct udevice *dev)
{
	struct zte_uart_plat *plat = dev_get_plat(dev);
	u32 val;

	if (readl(plat->base + ZTE_UART_FR) & ZTE_UART_FR_RXFE)
		return -EAGAIN;

	val = readl(plat->base + ZTE_UART_DR);
	if (val & ~0xffU) {
		writel(0xffffffffU, plat->base + ZTE_UART_RSR);
		return -EAGAIN;
	}

	return val & 0xff;
}

static int zte_uart_pending(struct udevice *dev, bool input)
{
	struct zte_uart_plat *plat = dev_get_plat(dev);
	u32 fr = readl(plat->base + ZTE_UART_FR);

	if (input)
		return !(fr & ZTE_UART_FR_RXFE);
	return !!(fr & ZTE_UART_FR_TXFF);
}

static int zte_uart_of_to_plat(struct udevice *dev)
{
	struct zte_uart_plat *plat = dev_get_plat(dev);

	plat->base = dev_read_addr_ptr(dev);
	if (!plat->base)
		return -EINVAL;

	return 0;
}

static const struct dm_serial_ops zte_uart_ops = {
	.putc = zte_uart_putc,
	.pending = zte_uart_pending,
	.getc = zte_uart_getc,
	.setbrg = zte_uart_setbrg,
};

static const struct udevice_id zte_uart_ids[] = {
	{ .compatible = "zte,zx279132-uart" },
	{ }
};

U_BOOT_DRIVER(serial_zte_zx279132) = {
	.name = "serial_zte_zx279132",
	.id = UCLASS_SERIAL,
	.of_match = zte_uart_ids,
	.of_to_plat = zte_uart_of_to_plat,
	.plat_auto = sizeof(struct zte_uart_plat),
	.ops = &zte_uart_ops,
	.flags = DM_FLAG_PRE_RELOC,
};
