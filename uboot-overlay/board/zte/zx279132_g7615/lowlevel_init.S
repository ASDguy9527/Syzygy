/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Safe EL3 entry + WPS-key (GPIO 20) <1ms fast-return gate for ZTE G7615 V1 (ZX279132).
 *
 * Calling convention from stock U-Boot `go 81000000 [arg]`:
 *   start.S branches here via `b save_boot_params` (NOT `bl`), so on entry:
 *     x0  = argc (1 for `go 81000000`, >=2 when an argument is passed)
 *     x1  = argv (char **)
 *     x30 = stock U-Boot `do_go` return address (lr)
 *     sp, x19..x29, MMU, caches, IRQs = untouched stock U-Boot state
 *
 * Modes:
 *   - `go 81000000`       (argc < 2)       : mode=0 (interactive U-Boot shell)
 *   - `go 81000000 wps`   (argv[1][0]=='w'): check WPS button (GPIO 20, bank1 bit4, active-low):
 *       * released (bit4 == 1) -> `mov x0, #0; ret` in <5us, zero side effects!
 *       * PRESSED  (bit4 == 0) -> light WPS green LED (GPIO 38), mode=1 (auto-start `httpd`)
 *   - `go 81000000 httpd` (argv[1][0]=='h'): mode=2 (auto-start `httpd 90` for automated tests)
 */

#include <linux/linkage.h>
#include <asm/macro.h>

ENTRY(save_boot_params)
	mov	w10, #0				/* default mode=0 (interactive shell) */
	cmp	x0, #2
	b.lt	.Lcontinue_boot
	cbz	x1, .Lcontinue_boot
	ldr	x2, [x1, #8]			/* x2 = argv[1] */
	cbz	x2, .Lcontinue_boot
	ldrb	w3, [x2]			/* w3 = argv[1][0] */

	cmp	w3, #'h'
	b.ne	.Lcheck_boot
	mov	w10, #2				/* forced auto-httpd test mode */
	b	.Lcontinue_boot

.Lcheck_boot:
	cmp	w3, #'b'
	b.ne	.Lcheck_wps
	mov	w10, #3				/* auto-directboot mode */
	b	.Lcontinue_boot

.Lcheck_wps:
	cmp	w3, #'w'
	b.ne	.Lcontinue_boot

	/* Ensure p1-5 (GPIO 20 = WPS_SW, pm1 0x10e20004[17:15]) is muxed to GPIO (3).
	 * HX5-FM1Pro (VID=155) Stage 2 leaves pm1=0x09648258 (p1-5=1), causing false
	 * WPS=0 reads on cold boot. 100% no-op on VID=141 (already 3). */
	mov	x4, #0x0004
	movk	x4, #0x10e2, lsl #16
	ldr	w5, [x4]
	ubfx	w6, w5, #15, #3
	cmp	w6, #3
	b.eq	.Lwps_pinmux_ok
	mov	w6, #3
	bfi	w5, w6, #15, #3
	str	w5, [x4]
	dsb	sy
	/* Wait ~164us (4096 ticks @ 25 MHz) for GPIO 20 pull-up synchronizer settle */
	mrs	x6, cntpct_el0
	add	x6, x6, #0x1, lsl #12
.Lwps_mux_wait:
	mrs	x7, cntpct_el0
	cmp	x7, x6
	b.lo	.Lwps_mux_wait
.Lwps_pinmux_ok:

	/* Read GPIO bank 1 DATA (0x10d10054): WPS=GPIO20(bit4) OR RESET=GPIO26(bit10), active-low */
	mov	x4, #0x0054
	movk	x4, #0x10d1, lsl #16
	mov	w8, #0x0410			/* BIT(4) | BIT(10) = WPS | RESET */
	ldrh	w5, [x4]
	and	w5, w5, w8
	cmp	w5, w8
	b.eq	.Lwps_fast_ret			/* both released -> normal auto-directboot */

	/* 20ms EMI/bounce debounce (~500,000 ticks @ 25 MHz cntpct_el0) before committing */
	mrs	x6, cntpct_el0
	mov	x7, #0xa120
	movk	x7, #0x0007, lsl #16		/* 0x0007a120 = 500,000 ticks */
	add	x6, x6, x7
.Lwps_debounce:
	mrs	x7, cntpct_el0
	cmp	x7, x6
	b.lo	.Lwps_debounce
	ldrh	w5, [x4]
	and	w5, w5, w8
	cmp	w5, w8
	b.eq	.Lwps_fast_ret			/* bounced high -> glitch -> auto-directboot */

	/* WPS is PRESSED (active-low == 0): immediately light WPS green LED (GPIO 38, bank2 bit6) */
	mov	x4, #0x0080
	movk	x4, #0x10d1, lsl #16
	mov	w5, #(1 << 6)
	strh	w5, [x4, #0x1c]			/* CLEAR (+0x1c) -> LED ON (active-low) */
	ldrh	w6, [x4, #0x00]			/* DIR (+0x00) */
	orr	w6, w6, w5
	strh	w6, [x4, #0x00]
	mov	w10, #1				/* mode=1 (WPS recovery -> auto-start httpd) */
	b	.Lcontinue_boot

.Lwps_fast_ret:
	/* M6.2 Route 3: WPS released -> enter mode=3 (auto-directboot with 3x fail auto-recovery) */
	mov	w10, #3
	b	.Lcontinue_boot

.Lcontinue_boot:
	msr	daifset, #0xf

	/* Persist boot mode in .data before flushing caches & relocating */
	adrp	x9, g_g7615_boot_mode
	add	x9, x9, :lo12:g_g7615_boot_mode
	str	w10, [x9]

	/* Raw early heartbeat "[M6]\r\n" on ZTE UART0 (0x10d0d000) */
	mov	x2, #0xd000
	movk	x2, #0x10d0, lsl #16
1:	ldr	w1, [x2, #0x14]
	tbnz	w1, #5, 1b
	mov	w0, #'['
	str	w0, [x2, #0x04]
2:	ldr	w1, [x2, #0x14]
	tbnz	w1, #5, 2b
	mov	w0, #'M'
	str	w0, [x2, #0x04]
3:	ldr	w1, [x2, #0x14]
	tbnz	w1, #5, 3b
	mov	w0, #'6'
	str	w0, [x2, #0x04]
4:	ldr	w1, [x2, #0x14]
	tbnz	w1, #5, 4b
	mov	w0, #']'
	str	w0, [x2, #0x04]
5:	ldr	w1, [x2, #0x14]
	tbnz	w1, #5, 5b
	mov	w0, #'\r'
	str	w0, [x2, #0x04]
6:	ldr	w1, [x2, #0x14]
	tbnz	w1, #5, 6b
	mov	w0, #'\n'
	str	w0, [x2, #0x04]

	mrs	x0, CurrentEL
	lsr	x0, x0, #2
	cmp	x0, #3
	b.ne	9f

	mrs	x0, sctlr_el3
	mov	x1, #0x5			/* M (bit 0) or C (bit 2) */
	tst	x0, x1
	b.eq	8f
	bl	__asm_flush_dcache_all
8:
	mrs	x0, sctlr_el3
	bic	x0, x0, #(1 << 0)		/* M = 0 */
	bic	x0, x0, #(1 << 2)		/* C = 0 */
	bic	x0, x0, #(1 << 12)		/* I = 0 */
	msr	sctlr_el3, x0
	dsb	sy
	isb
	tlbi	alle3
	ic	iallu
	dsb	sy
	isb
9:
	b	save_boot_params_ret
ENDPROC(save_boot_params)
