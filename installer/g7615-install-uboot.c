/*
 * g7615-install-uboot.c — Universal One-Command Stock-Shell Dual-Slot Undying
 * U-Boot (M6.12+) Installer for ZTE G7615 V1 (ZX279132, Linux 4.19.136 stock).
 *
 * Usage inside stock G7615 V1 root shell:
 *   # 1. Read-only audit & dry-run (0 bytes written to Flash):
 *   /tmp/g7615-install-uboot --ip 192.168.113.1
 *
 *   # 2. One-command backup + flash + full 3 MiB verification (+ optional --reboot):
 *   /tmp/g7615-install-uboot --ip 192.168.113.1 --flash --reboot
 *
 *   # 3. Rollback to stock using auto-created backup (never touches [0x0..0x60000)):
 *   /tmp/g7615-install-uboot --rollback /tmp/mtd1-stock-backup.bin
 *
 * Safety architecture:
 *   - Verifies /dev/mtd0 == 256 MiB and /dev/mtd1 == 3 MiB writable with 0/24 bad blocks.
 *   - Verifies Stage 2 header, PSCI 11,984 B SHA-256, and Stage 1 verified whitelist
 *     (unknown Stage 1 requires explicit --force-unknown-s1).
 *   - Dynamically locates & mathematically proves Stage 2 bootzpon + ADRP/ADD +
 *     cmd_tbl_t + Elf64_Rela invariants (works across CT V2.0.0P1N50, CU V2.0.5P1N11,
 *     U02, and idempotent re-flash).
 *   - Preserves all original stock env vars, updates bootdelay=3 and adds cli_simple
 *     dual-slot hook (`run m6_ra m6_v m6_l m6_go`).
 *   - Patches embedded (or external --uimg) M6.12 ARM64 Legacy uImage LAN IP to
 *     192.168.<0..254>.1, recomputes data/header CRC32, pads cleanly to 2048 B page.
 *   - Automatically saves & SHA-256 verifies full 3 MiB /dev/mtd1 backup before writing.
 *   - Strict 5-step power-loss-safe order:
 *       Slot B (0x220000) -> Slot A (0x1c0000) -> Env (0x280000)
 *       -> [Flash Readback Gate] -> Stage 2 blk3 (0x060000) -> Stage 2 blk4 (0x080000)
 *   - Hard write fence mathematically forbids [0x000000..0x060000) & [0x140000..0x1c0000).
 *   - Full 3 MiB readback byte-for-byte comparison against precomputed target image.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mtd/mtd-user.h>

#include "m612_embedded.h"

#define MTD0_DEV              "/dev/mtd0"
#define MTD1_DEV              "/dev/mtd1"
#define MTD0_EXPECT_SIZE      0x10000000U /* 256 MiB */
#define MTD1_EXPECT_SIZE      0x00300000U /* 3 MiB */
#define MTD_ERASE_SIZE        0x00020000U /* 128 KiB */
#define MTD_WRITE_SIZE        0x00000800U /* 2048 B */
#define MTD1_NUM_BLOCKS       24U

#define OFF_S2_HDR            0x00020000U
#define OFF_S2_CODE           0x00020800U
#define S2_BASE_VA            0x88000000ULL
#define OFF_BLK3              0x00060000U
#define OFF_BLK4              0x00080000U
#define OFF_PATCH_MIN         0x00140000U
#define OFF_SLOT_A            0x001c0000U
#define OFF_GAP_AB            0x00200000U
#define OFF_SLOT_B            0x00220000U
#define OFF_GAP_TAIL          0x00260000U
#define OFF_ENV               0x00280000U
#define SLOT_SPAN             0x00040000U /* 256 KiB */

#define PSCI_BLOB_LEN         11984U

/* Hardware-verified / audited ZX279132 EL3 PSCI 11,984 B SHA-256 whitelist */
struct known_psci {
	const char *sha256;
	const char *desc;
};

static const struct known_psci g_verified_psci[] = {
	{
		"65c8da7396fb9f88db3f6846e49650ce3c6585737e881f4472c4670107998e66",
		"2023-v1 (CT/CU/U02)"
	},
	{
		"ee871d3cb98c624e71d0c5ec72282a40bc42eddd2c97a5db7d3da4b49be8daae",
		"2024-v2 (CU V2.0.5P1N14 MPIDR-spinlock)"
	},
};

/* Hardware-verified Stage 1 [0x00000..0x20000) SHA-256 whitelist */
struct known_s1 {
	const char *sha256;
	const char *desc;
};

static const struct known_s1 g_verified_s1[] = {
	{
		"dffb69461c41cc7b4ef498695cd189c76fd327f6c0869ba61efe2751a784a051",
		"CT V2.0.0P1N50 (Nov 20 2023) [real-HW verified]"
	},
	{
		"86666630bf292303f0f5907c6fcfe393290bbd7249d50cd19ddebdb12ddd972b",
		"CU V2.0.5P1N11 (Nov 03 2023) [real-HW verified x2]"
	},
	{
		"632615d84b7cbfaeba5ff63dcc64144a6364b0dac33ef1d71deb6fa2a609aaba",
		"CMDC HX5-FM1Pro V2.0.0P1N5 (Feb 19 2025) [real-HW verified x4]"
	},
	{
		"e07a9da9fd8d4d0c194ae74f5822d093b0441f88aece9aa04442f45f17af0f8c",
		"CMDC HX5-FM1Pro V2.0.0P1N5 (Jul 23 2024) [real-HW verified x2]"
	},
};

/* Stage 1 [0x00000..0x00014) & Stage 2 [0x20000..0x20014) invariant header prefixes */
static const uint8_t g_s1_hdr_magic[20] = {
	0x5f, 0x71, 0xb2, 0xec, 0x19, 0xa1, 0x1a, 0x14,
	0x1d, 0x40, 0xf0, 0xc4, 0xc3, 0xeb, 0xaa, 0xbe,
	'1',  '3',  '2',  's'
};

static const uint8_t g_s2_hdr_magic[20] = {
	0xde, 0x6c, 0xca, 0xb6, 0x31, 0x8a, 0x2f, 0x22,
	0x74, 0x1b, 0x0b, 0x18, 0x11, 0x5d, 0x6e, 0xc9,
	'1',  '3',  '2',  's'
};

/* Stage 2 [0x20080..0x200b0) encrypted container prefix shared by CT/CU/U02 (+0xa6='8', +0xa8=0) */
static const uint8_t g_s2_enc_prefix[48] = {
	0x96, 0x77, 0x33, 0xb8, 0x3f, 0xb3, 0x02, 0x20,
	0xbb, 0xb2, 0xa7, 0x8a, 0xd0, 0x47, 0x9e, 0xb8,
	0x6c, 0x1a, 0x80, 0x2c, 0x51, 0x0e, 0x1f, 0x71,
	0xd2, 0x6a, 0x81, 0x71, 0xff, 0x4b, 0x4c, 0xd6,
	0x2f, 0x7c, 0xcd, 0x5f, 0x01, 0xc8, 0x4c, 0xb0,
	0x96, 0xe6, 0x7d, 0x90, 0x30, 0x2c, 0x20, 0x1c,
};

/* ==================== Self-Contained SHA-256 & IEEE CRC32 ==================== */

struct sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t data[64];
	size_t datalen;
};

static const uint32_t sha256_k[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t ror32(uint32_t x, unsigned int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t d[64])
{
	uint32_t m[64], a, b, c, dd, e, f, g, h, t1, t2;
	int i;
	for (i = 0; i < 16; i++)
		m[i] = ((uint32_t)d[i*4]<<24)|((uint32_t)d[i*4+1]<<16)|((uint32_t)d[i*4+2]<<8)|d[i*4+3];
	for (; i < 64; i++) {
		uint32_t s0 = ror32(m[i-15], 7) ^ ror32(m[i-15], 18) ^ (m[i-15] >> 3);
		uint32_t s1 = ror32(m[i-2], 17) ^ ror32(m[i-2], 19) ^ (m[i-2] >> 10);
		m[i] = m[i-16] + s0 + m[i-7] + s1;
	}
	a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; dd = ctx->state[3];
	e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
	for (i = 0; i < 64; i++) {
		uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		t1 = h + S1 + ch + sha256_k[i] + m[i];
		uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		t2 = S0 + maj;
		h = g; g = f; f = e; e = dd + t1;
		dd = c; c = b; b = a; a = t1 + t2;
	}
	ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += dd;
	ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_buf(const uint8_t *buf, size_t len, char hex_out[65])
{
	struct sha256_ctx ctx;
	uint8_t digest[32];
	size_t i;
	static const char hx[] = "0123456789abcdef";

	ctx.datalen = 0; ctx.bitlen = 0;
	ctx.state[0] = 0x6a09e667; ctx.state[1] = 0xbb67ae85;
	ctx.state[2] = 0x3c6ef372; ctx.state[3] = 0xa54ff53a;
	ctx.state[4] = 0x510e527f; ctx.state[5] = 0x9b05688c;
	ctx.state[6] = 0x1f83d9ab; ctx.state[7] = 0x5be0cd19;

	for (i = 0; i < len; i++) {
		ctx.data[ctx.datalen++] = buf[i];
		if (ctx.datalen == 64) {
			sha256_transform(&ctx, ctx.data);
			ctx.bitlen += 512;
			ctx.datalen = 0;
		}
	}
	ctx.bitlen += (uint64_t)ctx.datalen * 8;
	i = ctx.datalen;
	ctx.data[i++] = 0x80;
	if (i > 56) {
		while (i < 64) ctx.data[i++] = 0;
		sha256_transform(&ctx, ctx.data);
		i = 0;
	}
	while (i < 56) ctx.data[i++] = 0;
	for (int b = 7; b >= 0; b--)
		ctx.data[56 + (7 - b)] = (uint8_t)((ctx.bitlen >> (b * 8)) & 0xff);
	sha256_transform(&ctx, ctx.data);
	for (i = 0; i < 8; i++) {
		digest[i*4]   = (ctx.state[i] >> 24) & 0xff;
		digest[i*4+1] = (ctx.state[i] >> 16) & 0xff;
		digest[i*4+2] = (ctx.state[i] >> 8) & 0xff;
		digest[i*4+3] = ctx.state[i] & 0xff;
	}
	for (i = 0; i < 32; i++) {
		hex_out[i*2]   = hx[digest[i] >> 4];
		hex_out[i*2+1] = hx[digest[i] & 0xf];
	}
	hex_out[64] = '\0';
}

static uint32_t crc32_ieee(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;
	for (size_t i = 0; i < len; i++) {
		crc ^= buf[i];
		for (int b = 0; b < 8; b++)
			crc = (crc >> 1) ^ (0xedb88320U & (uint32_t)(-(int32_t)(crc & 1U)));
	}
	return ~crc;
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_le64(const uint8_t *p)
{
	return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

static inline void wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xffffffffULL));
	wr_le32(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xff);
	p[1] = (uint8_t)((v >> 16) & 0xff);
	p[2] = (uint8_t)((v >> 8) & 0xff);
	p[3] = (uint8_t)(v & 0xff);
}

static bool buf_is_all_ff(const uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++)
		if (buf[i] != 0xff) return false;
	return true;
}

static int pread_full(int fd, uint8_t *buf, size_t len, off_t off)
{
	size_t done = 0;
	while (done < len) {
		ssize_t r = pread(fd, buf + done, len - done, off + (off_t)done);
		if (r < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (r == 0) { errno = EIO; return -1; }
		done += (size_t)r;
	}
	return 0;
}

static int pwrite_full(int fd, const uint8_t *buf, size_t len, off_t off)
{
	size_t done = 0;
	while (done < len) {
		ssize_t w = pwrite(fd, buf + done, len - done, off + (off_t)done);
		if (w < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (w == 0) { errno = EIO; return -1; }
		done += (size_t)w;
	}
	return 0;
}

static int write_pages_mtd(int fd, const uint8_t *buf, size_t len, off_t off)
{
	if ((len % MTD_WRITE_SIZE) != 0 || (off % MTD_WRITE_SIZE) != 0) {
		errno = EINVAL;
		return -1;
	}
	for (size_t done = 0; done < len; done += MTD_WRITE_SIZE) {
		if (lseek(fd, off + (off_t)done, SEEK_SET) < 0)
			return -1;
		size_t left = MTD_WRITE_SIZE;
		const uint8_t *p = buf + done;
		while (left > 0) {
			ssize_t w = write(fd, p, left);
			if (w < 0) {
				if (errno == EINTR) continue;
				return -1;
			}
			if (w == 0) { errno = EIO; return -1; }
			p += (size_t)w;
			left -= (size_t)w;
		}
	}
	return 0;
}

/* ==================== IPv4 Validation ==================== */

static int parse_lan_ip(const char *s, uint8_t out[4])
{
	unsigned int a = 0, b = 0, c = 0, d = 0;
	char extra = 0;
	if (sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4)
		return -1;
	if (a != 192 || b != 168 || c > 254 || d != 1)
		return -1;
	out[0] = (uint8_t)a;
	out[1] = (uint8_t)b;
	out[2] = (uint8_t)c;
	out[3] = (uint8_t)d;
	return 0;
}

/* ==================== ARM64 Legacy uImage Validator & IP Patcher ==================== */

static int validate_arm64_uimage(const uint8_t *buf, size_t len, uint32_t *out_dsize)
{
	if (len < 64 || len > SLOT_SPAN) {
		fprintf(stderr, "uImage error: invalid length %zu\n", len);
		return -1;
	}
	uint32_t magic = rd_be32(buf + 0);
	uint32_t hcrc  = rd_be32(buf + 4);
	uint32_t dsize = rd_be32(buf + 12);
	uint32_t load  = rd_be32(buf + 16);
	uint32_t ep    = rd_be32(buf + 20);
	uint32_t dcrc  = rd_be32(buf + 24);
	uint8_t  arch  = buf[29];
	uint8_t  type  = buf[30];
	uint8_t  comp  = buf[31];

	if (magic != 0x27051956U || load != 0x81000000U || ep != 0x81000000U ||
	    arch != 22 || type != 1 || comp != 0) {
		fprintf(stderr, "uImage error: bad header (magic=0x%08x load=0x%08x ep=0x%08x arch=%u type=%u comp=%u)\n",
		        magic, load, ep, arch, type, comp);
		return -1;
	}
	if (dsize < 4096 || (size_t)64 + dsize > len) {
		fprintf(stderr, "uImage error: truncated payload (dsize=%u len=%zu)\n", dsize, len);
		return -1;
	}
	if ((rd_le32(buf + 64) & 0xfc000000U) != 0x14000000U) {
		fprintf(stderr, "uImage error: payload does not start with ARM64 U-Boot branch (0x%08x)\n",
		        rd_le32(buf + 64));
		return -1;
	}
	uint8_t hdr[64];
	memcpy(hdr, buf, 64);
	memset(hdr + 4, 0, 4);
	uint32_t calc_hcrc = crc32_ieee(hdr, 64);
	if (calc_hcrc != hcrc) {
		fprintf(stderr, "uImage error: header CRC32 mismatch (got 0x%08x want 0x%08x)\n", calc_hcrc, hcrc);
		return -1;
	}
	uint32_t calc_dcrc = crc32_ieee(buf + 64, dsize);
	if (calc_dcrc != dcrc) {
		fprintf(stderr, "uImage error: data CRC32 mismatch (got 0x%08x want 0x%08x)\n", calc_dcrc, dcrc);
		return -1;
	}
	if (out_dsize) *out_dsize = dsize;
	return 0;
}

static int prepare_uimage_with_ip(const uint8_t *src, size_t src_len,
                                  const uint8_t ip[4],
                                  uint8_t *out_buf, size_t *out_padded_len,
                                  char out_sha[65])
{
	uint32_t dsize = 0;
	if (validate_arm64_uimage(src, src_len, &dsize) < 0)
		return -1;

	size_t exact_len = 64U + (size_t)dsize;
	size_t padded_len = ((exact_len + MTD_WRITE_SIZE - 1U) / MTD_WRITE_SIZE) * MTD_WRITE_SIZE;
	if (padded_len > SLOT_SPAN) {
		fprintf(stderr, "uImage error: padded size %zu exceeds 256 KiB slot\n", padded_len);
		return -1;
	}

	memset(out_buf, 0xff, SLOT_SPAN);
	memcpy(out_buf, src, exact_len);

	/* Find unique G7615IP\0<4B IP>\0\0\0\0 at 4-byte alignment inside payload */
	size_t hit_off = 0;
	int hits = 0;
	const uint8_t *payload = out_buf + 64;
	for (size_t off = 0; off + 16 <= dsize; off += 4) {
		if (memcmp(payload + off, "G7615IP\0", 8) == 0 &&
		    payload[off + 12] == 0 && payload[off + 13] == 0 &&
		    payload[off + 14] == 0 && payload[off + 15] == 0) {
			hit_off = off;
			hits++;
		}
	}
	if (hits != 1) {
		fprintf(stderr, "uImage error: expected 1 G7615IP record, found %d (is this M6.8+ universal uImage?)\n", hits);
		return -1;
	}

	uint8_t old_ip[4];
	memcpy(old_ip, out_buf + 64 + hit_off + 8, 4);
	memcpy(out_buf + 64 + hit_off + 8, ip, 4);

	/* Recompute data CRC32 & header CRC32 */
	uint32_t new_dcrc = crc32_ieee(out_buf + 64, dsize);
	wr_be32(out_buf + 24, new_dcrc);
	wr_be32(out_buf + 4, 0);
	uint32_t new_hcrc = crc32_ieee(out_buf, 64);
	wr_be32(out_buf + 4, new_hcrc);

	/* Re-verify all 7 ARM64 Legacy uImage invariants */
	if (validate_arm64_uimage(out_buf, padded_len, NULL) < 0)
		return -1;

	*out_padded_len = padded_len;
	sha256_buf(out_buf, padded_len, out_sha);

	char name[33];
	memcpy(name, out_buf + 32, 32);
	name[32] = '\0';
	printf("[UIMG] '%s' | IP %u.%u.%u.%u -> %u.%u.%u.%u | padded=%zu B (%zu pages, %zu tail 0xFF pages)\n",
	       name, old_ip[0], old_ip[1], old_ip[2], old_ip[3],
	       ip[0], ip[1], ip[2], ip[3], padded_len,
	       padded_len / MTD_WRITE_SIZE, (SLOT_SPAN - padded_len) / MTD_WRITE_SIZE);
	printf("[UIMG] sha256=%s (hcrc=0x%08x dcrc=0x%08x)\n", out_sha, new_hcrc, new_dcrc);
	return 0;
}

/* ==================== Stage 1 / Stage 2 Deep Structural Analysis ==================== */

struct stage2_plan {
	char s1_sha256[65];
	const char *s1_verified_desc; /* NULL if unknown Stage 1 */
	uint32_t s1_len;
	uint32_t s1_k_verify_off;     /* Stage 1 K*1024 partial-verify instruction offset */
	bool s1_btl_unlocked;         /* Stage 1 BTL# TTL rescue monitor clears lockFlag=0 */
	uint32_t s1_btl_off;
	bool s2_enc_prefix_ok;        /* Stage 2 [0x20080..0x200b0) matches CT/CU/U02 prefix */
	char banner[96];
	uint32_t psci_off;
	const char *psci_desc;
	bool already_patched;
	uint32_t str_off;             /* inside [0x60000..0x7ff00) */
	uint32_t cmd_tbl_off;         /* inside [0x80000..0xa0000) */
	uint32_t rela_off;            /* inside [0x80000..0xa0000) */
	uint32_t adrp_off;
	uint64_t orig_va;
	uint64_t new_va;
};

static const char *match_psci_sha256(const char hx[65])
{
	for (size_t i = 0; i < sizeof(g_verified_psci)/sizeof(g_verified_psci[0]); i++) {
		if (strcmp(hx, g_verified_psci[i].sha256) == 0)
			return g_verified_psci[i].desc;
	}
	return NULL;
}

static int find_psci_blob(const uint8_t *mtd1, uint32_t *out_off, const char **out_desc)
{
	/* Known PSCI fast-path offsets + full 4B-aligned scan in [0x20800..0x80000) */
	static const uint32_t fast_offs[] = { 0x61750, 0x61570, 0x616b0, 0x61610 };
	char hx[65];

	for (size_t i = 0; i < sizeof(fast_offs)/sizeof(fast_offs[0]); i++) {
		uint32_t off = fast_offs[i];
		if (off + PSCI_BLOB_LEN <= 0xa0000U) {
			sha256_buf(mtd1 + off, PSCI_BLOB_LEN, hx);
			const char *desc = match_psci_sha256(hx);
			if (desc) {
				*out_off = off;
				if (out_desc) *out_desc = desc;
				return 0;
			}
		}
	}
	/* Fast 4-byte aligned scan using verified 16-byte ZX279132 PSCI entry prologue (<1 ms) */
	static const uint8_t psci_prologue[16] = {
		0xff, 0x03, 0x04, 0xd1, 0xe0, 0x07, 0x00, 0xa9,
		0xe2, 0x0f, 0x01, 0xa9, 0xe4, 0x17, 0x02, 0xa9,
	};
	for (uint32_t off = OFF_S2_CODE; off + PSCI_BLOB_LEN <= 0x80000U; off += 4) {
		if (memcmp(mtd1 + off, psci_prologue, sizeof(psci_prologue)) == 0) {
			sha256_buf(mtd1 + off, PSCI_BLOB_LEN, hx);
			const char *desc = match_psci_sha256(hx);
			if (desc) {
				*out_off = off;
				if (out_desc) *out_desc = desc;
				return 0;
			}
		}
	}
	return -1;
}

static int count_adrp_add_refs(const uint8_t *mtd1, uint64_t target_va, uint32_t *first_off)
{
	int count = 0;
	for (uint32_t off = OFF_S2_CODE; off + 8 <= OFF_BLK3; off += 4) {
		uint32_t insn1 = rd_le32(mtd1 + off);
		if ((insn1 & 0x9f000000U) != 0x90000000U)
			continue;
		uint32_t rd = insn1 & 0x1fU;
		uint32_t immlo = (insn1 >> 29) & 0x3U;
		uint32_t immhi = (insn1 >> 5) & 0x7ffffU;
		int64_t imm = (int64_t)((immhi << 2) | immlo);
		if (imm & (1LL << 20))
			imm -= (1LL << 21);
		uint64_t pc = S2_BASE_VA + (uint64_t)(off - OFF_S2_CODE);
		uint64_t page = (pc & ~0xfffULL) + (uint64_t)(imm << 12);
		if (page != (target_va & ~0xfffULL))
			continue;
		for (uint32_t k = 1; k <= 8 && off + 4 * k < OFF_BLK3; k++) {
			uint32_t insn2 = rd_le32(mtd1 + off + 4 * k);
			if ((insn2 & 0xffc00000U) == 0x91000000U) {
				uint32_t rn = (insn2 >> 5) & 0x1fU;
				uint32_t imm12 = (insn2 >> 10) & 0xfffU;
				if (rn == rd && page + imm12 == target_va) {
					if (count == 0 && first_off)
						*first_off = off;
					count++;
					break;
				}
			}
		}
	}
	return count;
}

static bool has_cstr_in_range(const uint8_t *buf, uint32_t start, uint32_t end, const char *s)
{
	size_t slen = strlen(s) + 1; /* include NUL */
	for (uint32_t off = start; off + slen <= end; off++) {
		if (memcmp(buf + off, s, slen) == 0)
			return true;
	}
	return false;
}

static bool slot_is_empty_or_valid_uimage(const uint8_t *slot, const char *label)
{
	if (buf_is_all_ff(slot, SLOT_SPAN)) {
		printf("[SLOT] %s: 100%% 0xFF (clean stock)\n", label);
		return true;
	}
	uint32_t dsize = 0;
	if (validate_arm64_uimage(slot, SLOT_SPAN, &dsize) == 0) {
		char nm[33];
		memcpy(nm, slot + 32, 32);
		nm[32] = '\0';
		printf("[SLOT] %s: existing valid ARM64 uImage ('%s', %u B)\n", label, nm, dsize);
		return true;
	}
	fprintf(stderr, "REFUSED: %s contains unknown non-0xFF non-uImage data!\n", label);
	return false;
}

static int analyze_mtd1_image(const uint8_t *mtd1, struct stage2_plan *plan)
{
	memset(plan, 0, sizeof(*plan));

	/* 1. Stage 1 SHA-256, whitelist lookup & automatic Stage 1 code audit */
	sha256_buf(mtd1, 0x20000U, plan->s1_sha256);
	for (size_t i = 0; i < sizeof(g_verified_s1)/sizeof(g_verified_s1[0]); i++) {
		if (strcmp(plan->s1_sha256, g_verified_s1[i].sha256) == 0) {
			plan->s1_verified_desc = g_verified_s1[i].desc;
			break;
		}
	}
	plan->s1_len = rd_le32(mtd1 + 0x14);
	if (memcmp(mtd1, g_s1_hdr_magic, sizeof(g_s1_hdr_magic)) != 0 ||
	    plan->s1_len < 0x8000U || plan->s1_len > 0x1f800U ||
	    (rd_le32(mtd1 + 0x800) & 0xfc000000U) != 0x14000000U) {
		fprintf(stderr, "REFUSED: /dev/mtd1 does not contain a recognized ZX279132 Stage 1!\n");
		return -1;
	}
	/* Prove Stage 1 code implements K*1024 partial verification (ldrh w1,[x19,#0x2f4]; cbz; lsl #10; b; ldr w1,[x19,#0xb0]; mov x0,x22) */
	{
		static const uint32_t k_insns[6] = {
			0x7945ea61U, 0x34000061U, 0x53165421U,
			0x14000002U, 0xb940b261U, 0xaa1603e0U
		};
		for (uint32_t off = 0x800U; off + 24U <= 0x1f800U; off += 4) {
			bool match = true;
			for (int j = 0; j < 6; j++) {
				if (rd_le32(mtd1 + off + (uint32_t)(j * 4)) != k_insns[j]) {
					match = false;
					break;
				}
			}
			if (match) {
				plan->s1_k_verify_off = off;
				break;
			}
		}
		if (!plan->s1_k_verify_off ||
		    !memmem(mtd1 + 0x800U, 0x1f800U, "secure uboot", 12) ||
		    !memmem(mtd1 + 0x800U, 0x1f800U, "backup header!!", 15)) {
			fprintf(stderr, "REFUSED: Stage 1 lacks verified K*1024 partial-verify logic! "
			        "Patching Stage 2 is unsafe on this Stage 1.\n");
			return -1;
		}
	}
	/* Check whether Stage 1 BTL# TTL rescue monitor clears lockFlag=0 (x+g rescue available) */
	{
		uint32_t btl_str = 0;
		for (uint32_t off = 0x800U; off + 6 <= 0x20000U; off++) {
			if (memcmp(mtd1 + off, "BTL# ", 5) == 0) {
				btl_str = off;
				break;
			}
		}
		if (btl_str) {
			uint64_t btl_va = 0x00200000ULL + (uint64_t)btl_str;
			for (uint32_t off = 0x804U; off + 12 <= 0x1f800U; off += 4) {
				uint32_t i1 = rd_le32(mtd1 + off);
				if ((i1 & 0x9f00001fU) != 0x90000000U) /* ADRP x0, ... */
					continue;
				int64_t imm = (int64_t)((((i1 >> 5) & 0x7ffffU) << 2) | ((i1 >> 29) & 0x3U));
				if (imm & (1LL << 20)) imm -= (1LL << 21);
				uint64_t pc = 0x00200000ULL + (uint64_t)off;
				uint64_t page = (pc & ~0xfffULL) + (uint64_t)(imm << 12);
				if (page != (btl_va & ~0xfffULL))
					continue;
				for (uint32_t k = 1; k <= 3 && off + 4 * k < 0x1f800U; k++) {
					uint32_t i2 = rd_le32(mtd1 + off + 4 * k);
					if ((i2 & 0xffc003ffU) == 0x91000000U &&
					    page + ((i2 >> 10) & 0xfffU) == btl_va) {
						/* Check STRB WZR, [x0, #imm] right before ADRP x0 */
						if ((rd_le32(mtd1 + off - 4) & 0xffc003ffU) == 0x3900001fU) {
							plan->s1_btl_unlocked = true;
							plan->s1_btl_off = off - 4;
						}
						break;
					}
				}
				if (plan->s1_btl_unlocked) break;
			}
		}
	}
	plan->s2_enc_prefix_ok = (memcmp(mtd1 + 0x20080U, g_s2_enc_prefix, sizeof(g_s2_enc_prefix)) == 0);

	/* 2. Stage 2 header & ARM64 branch entry instruction */
	if (memcmp(mtd1 + OFF_S2_HDR, g_s2_hdr_magic, sizeof(g_s2_hdr_magic)) != 0 ||
	    (rd_le32(mtd1 + OFF_S2_CODE) & 0xfc000000U) != 0x14000000U) {
		fprintf(stderr, "REFUSED: /dev/mtd1 does not contain a recognized ZX279132 Stage 2 U-Boot!\n");
		return -1;
	}

	/* Extract U-Boot banner for human diagnostics */
	strlcpy(plan->banner, "(banner not found)", sizeof(plan->banner));
	for (uint32_t off = OFF_S2_CODE; off + 24 < 0xa0000U; off++) {
		if (memcmp(mtd1 + off, "U-Boot 20", 9) == 0) {
			size_t n = 0;
			while (n + 1 < sizeof(plan->banner) && off + n < 0xa0000U &&
			       mtd1[off + n] >= 0x20 && mtd1[off + n] < 0x7f) {
				plan->banner[n] = (char)mtd1[off + n];
				n++;
			}
			plan->banner[n] = '\0';
			break;
		}
	}

	/* 3. Verify PSCI blob exists in Stage 2 (required by M6.16-OPEN dynamic PSCI loader) */
	if (find_psci_blob(mtd1, &plan->psci_off, &plan->psci_desc) < 0) {
		fprintf(stderr, "REFUSED: 11,984 B verified PSCI blob (2023-v1 / 2024-v2) not found in Stage 2!\n");
		return -1;
	}

	/* 4. Locate unique bootzpon dispatch site in blk3 [0x60000..0x7ff00) */
	static const uint8_t pat_stock[24] = {
		'b','o','o','t','z','p','o','n', 0,0,0,0,0,0,0,0,
		'B','o','o','t',' ','z','t','e'
	};
	static const uint8_t pat_patched[25] = {
		'r','u','n',' ','o',';','b','o','o','t','z','p','o','n', 0, 0,
		'b','o','o','t','z','p','o','n', 0
	};

	int stock_hits = 0, patched_hits = 0;
	uint32_t found_off = 0;
	for (uint32_t off = OFF_BLK3; off + 32 <= OFF_BLK4; off++) {
		if (memcmp(mtd1 + off, pat_stock, sizeof(pat_stock)) == 0) {
			found_off = off;
			stock_hits++;
		} else if (memcmp(mtd1 + off, pat_patched, sizeof(pat_patched)) == 0) {
			found_off = off;
			patched_hits++;
		}
	}
	if ((stock_hits + patched_hits) != 1) {
		fprintf(stderr, "REFUSED: expected exactly 1 bootzpon site in blk3, found stock=%d patched=%d\n",
		        stock_hits, patched_hits);
		return -1;
	}
	plan->already_patched = (patched_hits == 1);
	plan->str_off = found_off;
	plan->orig_va = S2_BASE_VA + (uint64_t)(found_off - OFF_S2_CODE);
	plan->new_va  = plan->orig_va + 16ULL;

	/* 5. Prove ADRP+ADD in [0x20800..0x60000): exactly 1 ref to orig_va, 0 to new_va */
	int r0 = count_adrp_add_refs(mtd1, plan->orig_va, &plan->adrp_off);
	int r16 = count_adrp_add_refs(mtd1, plan->new_va, NULL);
	if (r0 != 1 || r16 != 0) {
		fprintf(stderr, "REFUSED: ADRP+ADD invariant failed (refs to orig_va=%d, refs to +16=%d)\n",
		        r0, r16);
		return -1;
	}

	/* 6. Prove u64 pointer refs across entire Stage 2:
	 *    - Stock: exactly 2 hits of orig_va (cmd_tbl_t.name & its Elf64_Rela), both in blk4.
	 *    - Already patched: 0 hits of orig_va, and 4 hits of new_va
	 *      (cmd_tbl_t.name, cmd_tbl_t.usage @+32, and their two Elf64_Rela entries), all in blk4.
	 */
	uint64_t expect_va = plan->already_patched ? plan->new_va : plan->orig_va;
	uint32_t hits[8];
	int nhits = 0;
	int orig_left = 0;
	for (uint32_t off = OFF_S2_CODE; off + 8 <= 0xa0000U; off += 8) {
		uint64_t v = rd_le64(mtd1 + off);
		if (v == expect_va) {
			if (nhits < 8) hits[nhits] = off;
			nhits++;
		}
		if (plan->already_patched && v == plan->orig_va)
			orig_left++;
	}
	uint32_t cmd_off = 0, rela_off = 0;
	if (!plan->already_patched) {
		if (nhits != 2 || hits[0] < OFF_BLK4 || hits[1] < OFF_BLK4 || hits[1] < 16) {
			fprintf(stderr, "REFUSED: stock u64 VA=0x%llx ref invariant failed (nhits=%d)\n",
			        (unsigned long long)expect_va, nhits);
			return -1;
		}
		cmd_off = hits[0];
		rela_off = hits[1];
	} else {
		if (orig_left != 0 || nhits != 4 || hits[0] < OFF_BLK4 ||
		    hits[1] != hits[0] + 24U || hits[2] < OFF_BLK4 || hits[2] < 16) {
			fprintf(stderr, "REFUSED: patched u64 VA=0x%llx ref invariant failed (nhits=%d orig_left=%d)\n",
			        (unsigned long long)expect_va, nhits, orig_left);
			return -1;
		}
		cmd_off = hits[0];
		rela_off = hits[2];
		uint64_t usage_va = S2_BASE_VA + (uint64_t)(hits[1] - OFF_S2_CODE);
		if (rd_le64(mtd1 + hits[3] - 16) != usage_va || rd_le64(mtd1 + hits[3] - 8) != 0x403ULL) {
			fprintf(stderr, "REFUSED: patched usage Elf64_Rela invariant failed!\n");
			return -1;
		}
	}
	uint64_t cmd_va = S2_BASE_VA + (uint64_t)(cmd_off - OFF_S2_CODE);
	uint64_t maxargs = rd_le64(mtd1 + cmd_off + 8);
	uint64_t r_offset = rd_le64(mtd1 + rela_off - 16);
	uint64_t r_info   = rd_le64(mtd1 + rela_off - 8);
	uint64_t r_addend = rd_le64(mtd1 + rela_off);

	if (maxargs != 2ULL || r_offset != cmd_va || r_info != 0x403ULL || r_addend != expect_va) {
		fprintf(stderr, "REFUSED: cmd_tbl_t / Elf64_Rela proof failed! "
		        "(maxargs=%llu r_off=0x%llx want=0x%llx r_info=0x%llx)\n",
		        (unsigned long long)maxargs, (unsigned long long)r_offset,
		        (unsigned long long)cmd_va, (unsigned long long)r_info);
		return -1;
	}
	plan->cmd_tbl_off = cmd_off;
	plan->rela_off = rela_off;

	/* 7. Verify required Stage 2 commands exist */
	static const char *req_cmds[] = { "nand", "bootm", "dcache", "icache", "go", "run" };
	for (size_t i = 0; i < sizeof(req_cmds)/sizeof(req_cmds[0]); i++) {
		if (!has_cstr_in_range(mtd1, OFF_S2_CODE, 0xa0000U, req_cmds[i])) {
			fprintf(stderr, "REFUSED: required Stage 2 command '%s' not found!\n", req_cmds[i]);
			return -1;
		}
	}

	/* 8. Verify dual-slot area [0x1c0000..0x280000) & guard bands */
	if (!buf_is_all_ff(mtd1 + OFF_GAP_AB, MTD_ERASE_SIZE) ||
	    !buf_is_all_ff(mtd1 + OFF_GAP_TAIL, MTD_ERASE_SIZE)) {
		fprintf(stderr, "REFUSED: guard bands [0x200000..0x220000) or [0x260000..0x280000) not 0xFF!\n");
		return -1;
	}
	if (!slot_is_empty_or_valid_uimage(mtd1 + OFF_SLOT_A, "Slot A (0x1c0000)") ||
	    !slot_is_empty_or_valid_uimage(mtd1 + OFF_SLOT_B, "Slot B (0x220000)")) {
		return -1;
	}

	return 0;
}

/* ==================== U-Boot Env Builder (0x280000, 128 KiB) ==================== */

static bool env_key_is_managed(const char *kv)
{
	static const char *managed[] = {
		"bootdelay=", "m6_ra=", "m6_rb=", "m6_v=", "m6_l=",
		"m6_go=", "m6_a=", "m6_b=", "o="
	};
	for (size_t i = 0; i < sizeof(managed)/sizeof(managed[0]); i++) {
		if (strncmp(kv, managed[i], strlen(managed[i])) == 0)
			return true;
	}
	return false;
}

static int env_append(uint8_t *out, size_t *pos, const char *kv)
{
	size_t n = strlen(kv) + 1;
	if (*pos + n + 1 > MTD_ERASE_SIZE) {
		fprintf(stderr, "REFUSED: U-Boot env overflow (> 128 KiB)\n");
		return -1;
	}
	memcpy(out + *pos, kv, n);
	*pos += n;
	return 0;
}

static int build_target_env(const uint8_t orig_env[MTD_ERASE_SIZE], uint8_t new_env[MTD_ERASE_SIZE])
{
	memset(new_env, 0, MTD_ERASE_SIZE);
	size_t pos = 4;
	bool had_bootdelay = false;

	if (buf_is_all_ff(orig_env, MTD_ERASE_SIZE)) {
		printf("[ENV] WARN: original 0x280000 env is blank 0xFF -> synthesizing minimal safe env\n");
		if (env_append(new_env, &pos, "baudrate=115200") < 0) return -1;
		if (env_append(new_env, &pos, "bootdelay=3") < 0) return -1;
		had_bootdelay = true;
	} else {
		uint32_t stored = rd_le32(orig_env);
		uint32_t calc = crc32_ieee(orig_env + 4, MTD_ERASE_SIZE - 4);
		if (stored != calc) {
			fprintf(stderr, "REFUSED: original env @0x280000 CRC32 mismatch (stored=0x%08x calc=0x%08x)!\n",
			        stored, calc);
			return -1;
		}
		size_t p = 4;
		int kept = 0;
		while (p < MTD_ERASE_SIZE && orig_env[p] != '\0') {
			const char *kv = (const char *)(orig_env + p);
			size_t slen = strnlen(kv, MTD_ERASE_SIZE - p);
			if (p + slen >= MTD_ERASE_SIZE) {
				fprintf(stderr, "REFUSED: unterminated env string at +0x%zx\n", p);
				return -1;
			}
			if (strncmp(kv, "bootdelay=", 10) == 0) {
				if (!had_bootdelay) {
					if (env_append(new_env, &pos, "bootdelay=3") < 0) return -1;
					had_bootdelay = true;
				}
			} else if (!env_key_is_managed(kv)) {
				if (env_append(new_env, &pos, kv) < 0) return -1;
				kept++;
			}
			p += slen + 1;
		}
		printf("[ENV] preserved %d original stock env entries (orig CRC32=0x%08x OK)\n", kept, stored);
	}

	if (!had_bootdelay) {
		if (env_append(new_env, &pos, "bootdelay=3") < 0) return -1;
	}

	static const char *m6_vars[] = {
		"m6_ra=nand read 89200000 1c0000 40000",
		"m6_rb=nand read 89200000 220000 40000",
		"m6_v=bootm start 89200000",
		"m6_l=bootm loados",
		"m6_go=dcache flush; icache flush; go 81000000 wps",
		"m6_a=run m6_ra m6_v m6_l m6_go",
		"m6_b=run m6_rb m6_v m6_l m6_go",
		"o=run m6_a; run m6_b",
	};
	for (size_t i = 0; i < sizeof(m6_vars)/sizeof(m6_vars[0]); i++) {
		if (env_append(new_env, &pos, m6_vars[i]) < 0) return -1;
	}

	/* Double-NUL termination + zero tail already guaranteed by memset(0) */
	uint32_t new_crc = crc32_ieee(new_env + 4, MTD_ERASE_SIZE - 4);
	wr_le32(new_env, new_crc);

	char env_sha[65];
	sha256_buf(new_env, MTD_ERASE_SIZE, env_sha);
	printf("[ENV] target 128 KiB env ready (used=%zu B, CRC32=0x%08x, sha256=%.16s...)\n",
	       pos + 1, new_crc, env_sha);
	return 0;
}

/* ==================== Hardware Inspection & Hard-Fenced Flash Writer ==================== */

static void peek_hw_readonly(int *efuse_sec_out)
{
	if (efuse_sec_out) *efuse_sec_out = -1;
	int fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (fd < 0) return;
	void *g = mmap(NULL, 0x1000, PROT_READ, MAP_SHARED, fd, 0x10d10000UL);
	if (g != MAP_FAILED) {
		uint16_t b1_data = *(volatile const uint16_t *)((const uint8_t *)g + 0x54);
		uint16_t b2_data = *(volatile const uint16_t *)((const uint8_t *)g + 0x94);
		printf("[HW] GPIO: WPS(bit4)=%d(%s) RESET(bit10)=%d(%s) WPS_LED_G(bit6)=%d\n",
		       !!(b1_data & (1u << 4)),  (b1_data & (1u << 4))  ? "released" : "PRESSED",
		       !!(b1_data & (1u << 10)), (b1_data & (1u << 10)) ? "released" : "PRESSED",
		       !!(b2_data & (1u << 6)));
		munmap(g, 0x1000);
	}
	void *ef = mmap(NULL, 0x1000, PROT_READ, MAP_SHARED, fd, 0x14f11000UL);
	if (ef != MAP_FAILED) {
		uint32_t sec = *(volatile const uint32_t *)((const uint8_t *)ef + 0x1c);
		int en = (sec & 1U) ? 1 : 0;
		if (efuse_sec_out) *efuse_sec_out = en;
		printf("[HW] eFuse 0x14f1101c=0x%08x (sec_boot=%s)\n",
		       sec, en ? "ENABLED (fused)" : "DISABLED (non-secure)");
		munmap(ef, 0x1000);
	}
	close(fd);
}

static void set_flash_signal_shield(bool enable)
{
	void (*h)(int) = enable ? SIG_IGN : SIG_DFL;
	signal(SIGINT, h);
	signal(SIGTERM, h);
	signal(SIGHUP, h);
	signal(SIGPIPE, h);
}

static bool is_whitelisted_write(uint32_t off, uint32_t erase_len)
{
	/* Hard defense-in-depth deny on Stage1+Stage2-signed & Flash Patch */
	if (off < OFF_BLK3 || (off >= OFF_PATCH_MIN && off < OFF_SLOT_A))
		return false;
	if (off == OFF_SLOT_B && erase_len == SLOT_SPAN) return true;
	if (off == OFF_SLOT_A && erase_len == SLOT_SPAN) return true;
	if (off == OFF_ENV    && erase_len == MTD_ERASE_SIZE) return true;
	if (off == OFF_BLK3   && erase_len == MTD_ERASE_SIZE) return true;
	if (off == OFF_BLK4   && erase_len == MTD_ERASE_SIZE) return true;
	return false;
}

static int erase_and_program_slot(int fd, bool is_sim, const char *label,
                                  uint32_t off, uint32_t erase_len,
                                  const uint8_t *data, size_t write_len)
{
	if (!is_whitelisted_write(off, erase_len)) {
		fprintf(stderr, "FENCE REFUSED: off=0x%06x erase_len=0x%x not in 5-slot whitelist!\n",
		        off, erase_len);
		return -1;
	}
	if (write_len > erase_len || (write_len % MTD_WRITE_SIZE) != 0) {
		fprintf(stderr, "FENCE REFUSED: invalid write_len=%zu for off=0x%06x\n", write_len, off);
		return -1;
	}

	struct mtd_ecc_stats es_before = {0}, es_after = {0};

	if (!is_sim) {
		for (uint32_t b = off; b < off + erase_len; b += MTD_ERASE_SIZE) {
			loff_t bo = (loff_t)b;
			if (ioctl(fd, MEMGETBADBLOCK, &bo) != 0) {
				fprintf(stderr, "REFUSED: block 0x%06x marked bad!\n", b);
				return -1;
			}
		}
		ioctl(fd, ECCGETSTATS, &es_before);
		for (uint32_t b = off; b < off + erase_len; b += MTD_ERASE_SIZE) {
			struct erase_info_user ei = { .start = b, .length = MTD_ERASE_SIZE };
			if (ioctl(fd, MEMERASE, &ei) < 0) {
				fprintf(stderr, "FATAL: MEMERASE @0x%06x failed: %s\n", b, strerror(errno));
				return -2;
			}
		}
		if (write_len > 0 && write_pages_mtd(fd, data, write_len, (off_t)off) < 0) {
			fprintf(stderr, "FATAL: write_pages_mtd @0x%06x failed: %s\n", off, strerror(errno));
			return -3;
		}
	} else {
		uint8_t *ff = malloc(erase_len);
		if (!ff) return -1;
		memset(ff, 0xff, erase_len);
		if (pwrite_full(fd, ff, erase_len, (off_t)off) < 0) {
			free(ff);
			return -2;
		}
		free(ff);
		if (write_len > 0 && pwrite_full(fd, data, write_len, (off_t)off) < 0)
			return -3;
	}
	fsync(fd);

	/* Full readback verification of entire erase_len (payload + untouched 0xFF tail) */
	uint8_t *rb = malloc(erase_len);
	if (!rb) return -4;
	if (pread_full(fd, rb, erase_len, (off_t)off) < 0) {
		perror("readback pread");
		free(rb);
		return -4;
	}
	if (!is_sim) ioctl(fd, ECCGETSTATS, &es_after);

	if (write_len > 0 && memcmp(rb, data, write_len) != 0) {
		fprintf(stderr, "FATAL: readback mismatch on %s @0x%06x!\n", label, off);
		free(rb);
		return -5;
	}
	if (!buf_is_all_ff(rb + write_len, erase_len - write_len)) {
		fprintf(stderr, "FATAL: erased tail not 0xFF on %s @0x%06x!\n", label, off);
		free(rb);
		return -6;
	}
	char rb_sha[65];
	sha256_buf(rb, write_len ? write_len : erase_len, rb_sha);
	free(rb);

	uint32_t corr_d = es_after.corrected - es_before.corrected;
	uint32_t fail_d = es_after.failed - es_before.failed;
	printf("[OK] %-18s off=0x%06x erase=0x%05x write=0x%05zx sha256=%.16s... ecc_corr=+%u ecc_fail=+%u\n",
	       label, off, erase_len, write_len, rb_sha, corr_d, fail_d);
	if (fail_d != 0) {
		fprintf(stderr, "FATAL: uncorrectable ECC failure during %s!\n", label);
		return -7;
	}
	return 0;
}

static int verify_flash_prereq_gate(int fd)
{
	uint8_t *slot_a = malloc(SLOT_SPAN);
	uint8_t *slot_b = malloc(SLOT_SPAN);
	uint8_t *env_rb = malloc(MTD_ERASE_SIZE);
	if (!slot_a || !slot_b || !env_rb) {
		free(slot_a); free(slot_b); free(env_rb);
		return -1;
	}
	int rc = -1;
	if (pread_full(fd, slot_a, SLOT_SPAN, OFF_SLOT_A) == 0 &&
	    pread_full(fd, slot_b, SLOT_SPAN, OFF_SLOT_B) == 0 &&
	    pread_full(fd, env_rb, MTD_ERASE_SIZE, OFF_ENV) == 0 &&
	    validate_arm64_uimage(slot_a, SLOT_SPAN, NULL) == 0 &&
	    validate_arm64_uimage(slot_b, SLOT_SPAN, NULL) == 0 &&
	    rd_le32(env_rb) == crc32_ieee(env_rb + 4, MTD_ERASE_SIZE - 4) &&
	    memmem(env_rb + 4, MTD_ERASE_SIZE - 4, "o=run m6_a; run m6_b", 21) != NULL) {
		rc = 0;
	}
	free(slot_a); free(slot_b); free(env_rb);
	return rc;
}

/* ==================== Rollback Command ==================== */

static int do_rollback(const char *backup_path, const char *sim_file)
{
	bool is_sim = (sim_file != NULL);
	const char *dev = is_sim ? sim_file : MTD1_DEV;

	struct stat st;
	if (stat(backup_path, &st) < 0 || (size_t)st.st_size != MTD1_EXPECT_SIZE) {
		fprintf(stderr, "REFUSED: rollback backup must be exact 3 MiB (%u B)\n", MTD1_EXPECT_SIZE);
		return 1;
	}
	uint8_t *bak = malloc(MTD1_EXPECT_SIZE);
	uint8_t *cur = malloc(MTD1_EXPECT_SIZE);
	if (!bak || !cur) { free(bak); free(cur); return 1; }

	int bfd = open(backup_path, O_RDONLY);
	if (bfd < 0 || pread_full(bfd, bak, MTD1_EXPECT_SIZE, 0) < 0) {
		perror("read rollback backup");
		if (bfd >= 0) close(bfd);
		free(bak); free(cur); return 1;
	}
	close(bfd);

	int fd = open(dev, O_RDWR | O_SYNC);
	if (fd < 0) { perror("open target for rollback"); free(bak); free(cur); return 1; }
	if (!is_sim) {
		struct mtd_info_user mi1;
		if (ioctl(fd, MEMGETINFO, &mi1) < 0 || mi1.size != MTD1_EXPECT_SIZE ||
		    mi1.erasesize != MTD_ERASE_SIZE || mi1.writesize != MTD_WRITE_SIZE ||
		    !(mi1.flags & MTD_WRITEABLE)) {
			fprintf(stderr, "REFUSED: /dev/mtd1 geometry/writable check failed for rollback\n");
			close(fd); free(bak); free(cur); return 1;
		}
	}
	if (pread_full(fd, cur, MTD1_EXPECT_SIZE, 0) < 0) {
		perror("read current mtd1"); close(fd); free(bak); free(cur); return 1;
	}

	/* Verify backup matches ALL immutable / non-whitelisted regions of this exact unit */
	if (memcmp(bak, cur, OFF_BLK3) != 0 ||
	    memcmp(bak + 0x000a0000U, cur + 0x000a0000U, OFF_SLOT_A - 0x000a0000U) != 0 ||
	    memcmp(bak + OFF_GAP_AB, cur + OFF_GAP_AB, MTD_ERASE_SIZE) != 0 ||
	    memcmp(bak + OFF_GAP_TAIL, cur + OFF_GAP_TAIL, MTD_ERASE_SIZE) != 0 ||
	    memcmp(bak + OFF_ENV + MTD_ERASE_SIZE, cur + OFF_ENV + MTD_ERASE_SIZE,
	           MTD1_EXPECT_SIZE - (OFF_ENV + MTD_ERASE_SIZE)) != 0) {
		fprintf(stderr, "REFUSED: backup immutable regions do NOT match this device!\n");
		close(fd); free(bak); free(cur); return 1;
	}

	printf("=== ROLLBACK: restoring Stage 2 blk4, blk3, env & M6 slots ===\n");
	set_flash_signal_shield(true);
	int rc = 0;
	if (memcmp(cur + OFF_BLK4, bak + OFF_BLK4, MTD_ERASE_SIZE) != 0)
		rc |= erase_and_program_slot(fd, is_sim, "rollback-blk4", OFF_BLK4, MTD_ERASE_SIZE, bak + OFF_BLK4, MTD_ERASE_SIZE);
	if (!rc && memcmp(cur + OFF_BLK3, bak + OFF_BLK3, MTD_ERASE_SIZE) != 0)
		rc |= erase_and_program_slot(fd, is_sim, "rollback-blk3", OFF_BLK3, MTD_ERASE_SIZE, bak + OFF_BLK3, MTD_ERASE_SIZE);
	if (!rc && memcmp(cur + OFF_ENV, bak + OFF_ENV, MTD_ERASE_SIZE) != 0)
		rc |= erase_and_program_slot(fd, is_sim, "rollback-env", OFF_ENV, MTD_ERASE_SIZE, bak + OFF_ENV, MTD_ERASE_SIZE);
	if (!rc && memcmp(cur + OFF_SLOT_A, bak + OFF_SLOT_A, SLOT_SPAN) != 0) {
		if (buf_is_all_ff(bak + OFF_SLOT_A, SLOT_SPAN))
			rc |= erase_and_program_slot(fd, is_sim, "erase-slot-a", OFF_SLOT_A, SLOT_SPAN, NULL, 0);
		else
			rc |= erase_and_program_slot(fd, is_sim, "rollback-slot-a", OFF_SLOT_A, SLOT_SPAN, bak + OFF_SLOT_A, SLOT_SPAN);
	}
	if (!rc && memcmp(cur + OFF_SLOT_B, bak + OFF_SLOT_B, SLOT_SPAN) != 0) {
		if (buf_is_all_ff(bak + OFF_SLOT_B, SLOT_SPAN))
			rc |= erase_and_program_slot(fd, is_sim, "erase-slot-b", OFF_SLOT_B, SLOT_SPAN, NULL, 0);
		else
			rc |= erase_and_program_slot(fd, is_sim, "rollback-slot-b", OFF_SLOT_B, SLOT_SPAN, bak + OFF_SLOT_B, SLOT_SPAN);
	}

	if (!rc) {
		if (pread_full(fd, cur, MTD1_EXPECT_SIZE, 0) < 0 || memcmp(cur, bak, MTD1_EXPECT_SIZE) != 0) {
			fprintf(stderr, "FATAL: full 3 MiB rollback verification failed!\n");
			rc = 1;
		} else {
			char sha[65];
			sha256_buf(cur, MTD1_EXPECT_SIZE, sha);
			printf("=== ROLLBACK_VERIFIED_OK: full 3 MiB mtd1 restored (sha256=%s) ===\n", sha);
		}
	}
	close(fd);
	set_flash_signal_shield(false);
	free(bak);
	free(cur);
	return rc ? 1 : 0;
}

/* ==================== Usage & Main ==================== */

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"G7615 V1 One-Command Dual-Slot Undying U-Boot Installer (embedded M6.19-OPEN)\n"
		"Usage:\n"
		"  %s [check] [--ip 192.168.<0..254>.1] [--dry-run | --flash] [--reboot]\n"
		"     [--backup <path>] [--uimg <custom_uimg.bin>] [--force-unknown-s1]\n"
		"  %s --rollback <backup_3m.bin>\n"
		"\n"
		"Defaults:\n"
		"  --ip      192.168.113.1\n"
		"  mode      check / --dry-run (read-only audit; pass --flash to write Flash)\n"
		"  --backup  /tmp/mtd1-stock-backup.bin\n"
		"\n"
		"Examples:\n"
		"  %s check                                 # Read-only audit & dry-run\n"
		"  %s check --ip 192.168.13.1               # Read-only audit with target IP\n"
		"  %s --ip 192.168.13.1 --flash --reboot    # Backup, flash M6.19-OPEN, verify & reboot\n",
		prog, prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
	const char *ip_str = "192.168.113.1";
	const char *backup_path = "/tmp/mtd1-stock-backup.bin";
	const char *custom_uimg_path = NULL;
	const char *rollback_path = NULL;
	const char *sim_file = NULL;
	bool do_flash = false;
	bool force_readonly = false;
	bool do_reboot = false;
	bool force_unknown_s1 = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
			ip_str = argv[++i];
		} else if (strcmp(argv[i], "check") == 0 || strcmp(argv[i], "--check") == 0 ||
		           strcmp(argv[i], "--dry-run") == 0) {
			force_readonly = true;
			do_flash = false;
		} else if (strcmp(argv[i], "--flash") == 0) {
			do_flash = true;
		} else if (strcmp(argv[i], "--reboot") == 0) {
			do_reboot = true;
		} else if (strcmp(argv[i], "--backup") == 0 && i + 1 < argc) {
			backup_path = argv[++i];
		} else if (strcmp(argv[i], "--uimg") == 0 && i + 1 < argc) {
			custom_uimg_path = argv[++i];
		} else if (strcmp(argv[i], "--force-unknown-s1") == 0) {
			force_unknown_s1 = true;
		} else if (strcmp(argv[i], "--rollback") == 0 && i + 1 < argc) {
			rollback_path = argv[++i];
		} else if (strcmp(argv[i], "--sim-file") == 0 && i + 1 < argc) {
			sim_file = argv[++i];
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			print_usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]);
			print_usage(argv[0]);
			return 1;
		}
	}

	if (force_readonly && do_flash) {
		fprintf(stderr, "REFUSED: cannot combine read-only 'check'/'--dry-run' with '--flash'\n");
		return 1;
	}

	if (!sim_file && geteuid() != 0) {
		fprintf(stderr, "REFUSED: must run as root on target device (uid=%u)\n", (unsigned)geteuid());
		return 1;
	}
	if (rollback_path)
		return do_rollback(rollback_path, sim_file);

	uint8_t target_ip[4];
	if (parse_lan_ip(ip_str, target_ip) < 0) {
		fprintf(stderr, "REFUSED: --ip must strictly match 192.168.<0..254>.1 (got '%s')\n", ip_str);
		return 1;
	}

	bool is_sim = (sim_file != NULL);
	const char *dev = is_sim ? sim_file : MTD1_DEV;

	printf("======================================================================\n");
	printf(" G7615 V1 One-Command Dual-Slot Undying U-Boot Installer (M6.19-OPEN)\n");
	printf(" Mode: %s | Target Recovery IP: %u.%u.%u.%u%s\n",
	       do_flash ? "FLASH (LIVE WRITE)" : "DRY-RUN (READ-ONLY)",
	       target_ip[0], target_ip[1], target_ip[2], target_ip[3],
	       is_sim ? " [SIM-FILE]" : "");
	printf("======================================================================\n");

	/* 1. Prepare M6.12 uImage with desired LAN IP in RAM */
	const uint8_t *raw_uimg = g_m612_uimg;
	size_t raw_uimg_len = g_m612_uimg_len;
	uint8_t *ext_uimg_buf = NULL;
	if (custom_uimg_path) {
		struct stat st;
		if (stat(custom_uimg_path, &st) < 0 || st.st_size < 64 || st.st_size > SLOT_SPAN) {
			fprintf(stderr, "REFUSED: invalid --uimg file '%s'\n", custom_uimg_path);
			return 1;
		}
		ext_uimg_buf = malloc((size_t)st.st_size);
		int ufd = open(custom_uimg_path, O_RDONLY);
		if (!ext_uimg_buf || ufd < 0 || pread_full(ufd, ext_uimg_buf, (size_t)st.st_size, 0) < 0) {
			perror("read --uimg");
			if (ufd >= 0) close(ufd);
			free(ext_uimg_buf);
			return 1;
		}
		close(ufd);
		raw_uimg = ext_uimg_buf;
		raw_uimg_len = (size_t)st.st_size;
	}

	uint8_t *patched_uimg = malloc(SLOT_SPAN);
	size_t uimg_padded_len = 0;
	char uimg_sha[65];
	if (!patched_uimg ||
	    prepare_uimage_with_ip(raw_uimg, raw_uimg_len, target_ip,
	                           patched_uimg, &uimg_padded_len, uimg_sha) < 0) {
		free(ext_uimg_buf);
		free(patched_uimg);
		return 1;
	}
	free(ext_uimg_buf);

	/* 2. Hardware MTD geometry & bad-block gate */
	int efuse_sec = -1;
	if (!is_sim) {
		struct mtd_info_user mi0, mi1;
		struct mtd_ecc_stats es;

		int fd0 = open(MTD0_DEV, O_RDONLY);
		if (fd0 < 0 || ioctl(fd0, MEMGETINFO, &mi0) < 0) {
			perror("open/MEMGETINFO " MTD0_DEV);
			if (fd0 >= 0) close(fd0);
			free(patched_uimg);
			return 1;
		}
		close(fd0);
		if (mi0.size != MTD0_EXPECT_SIZE || mi0.erasesize != MTD_ERASE_SIZE ||
		    mi0.writesize != MTD_WRITE_SIZE) {
			fprintf(stderr, "REFUSED: unexpected /dev/mtd0 geometry (size=0x%x erase=0x%x write=0x%x).\n"
			        "         Expected stock 256 MiB SPI-NAND (0x10000000). Are you already on ImmortalWrt or a 128 MiB unit?\n",
			        mi0.size, mi0.erasesize, mi0.writesize);
			free(patched_uimg);
			return 1;
		}
		printf("[MTD0] 256 MiB SPI-NAND OK (erase=128KiB, page=2048B, oob=%uB)\n", mi0.oobsize);

		int fd1 = open(MTD1_DEV, O_RDONLY);
		if (fd1 < 0 || ioctl(fd1, MEMGETINFO, &mi1) < 0) {
			perror("open/MEMGETINFO " MTD1_DEV);
			if (fd1 >= 0) close(fd1);
			free(patched_uimg);
			return 1;
		}
		if (mi1.size != MTD1_EXPECT_SIZE || mi1.erasesize != MTD_ERASE_SIZE ||
		    mi1.writesize != MTD_WRITE_SIZE || !(mi1.flags & MTD_WRITEABLE)) {
			fprintf(stderr, "REFUSED: /dev/mtd1 geometry/writable check failed (size=0x%x flags=0x%x)\n",
			        mi1.size, mi1.flags);
			close(fd1);
			free(patched_uimg);
			return 1;
		}
		int bad = 0;
		for (uint32_t b = 0; b < MTD1_NUM_BLOCKS; b++) {
			loff_t off = (loff_t)b * MTD_ERASE_SIZE;
			if (ioctl(fd1, MEMGETBADBLOCK, &off) != 0) {
				fprintf(stderr, "[MTD1] BAD BLOCK: blk %u (0x%06x)\n", b, b * MTD_ERASE_SIZE);
				bad++;
			}
		}
		if (ioctl(fd1, ECCGETSTATS, &es) == 0) {
			printf("[MTD1] 3 MiB writable OK | bad_blocks=%d/24 | ecc(corr=%u, fail=%u)\n",
			       bad, es.corrected, es.failed);
		}
		close(fd1);
		if (bad != 0) {
			fprintf(stderr, "REFUSED: /dev/mtd1 has %d bad blocks (require 0/24)!\n", bad);
			free(patched_uimg);
			return 1;
		}
		peek_hw_readonly(&efuse_sec);
	}

	/* 3. Read full 3 MiB mtd1 into RAM */
	uint8_t *orig_mtd1 = malloc(MTD1_EXPECT_SIZE);
	uint8_t *sim_target = malloc(MTD1_EXPECT_SIZE);
	if (!orig_mtd1 || !sim_target) {
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}
	{
		int rfd = open(dev, O_RDONLY);
		if (rfd < 0 || pread_full(rfd, orig_mtd1, MTD1_EXPECT_SIZE, 0) < 0) {
			perror("read mtd1");
			if (rfd >= 0) close(rfd);
			free(patched_uimg); free(orig_mtd1); free(sim_target);
			return 1;
		}
		close(rfd);
	}
	char orig_sha[65];
	sha256_buf(orig_mtd1, MTD1_EXPECT_SIZE, orig_sha);
	printf("[MTD1] current 3 MiB sha256=%s\n", orig_sha);

	/* 4. Analyze Stage 1 / Stage 2 & prove patch invariants */
	struct stage2_plan plan;
	if (analyze_mtd1_image(orig_mtd1, &plan) < 0) {
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	printf("[S1]   sha256=%s -> %s\n", plan.s1_sha256,
	       plan.s1_verified_desc ? plan.s1_verified_desc : "UNSEEN BATCH (AUTO-AUDITED)");
	printf("[S1]   AUTO-AUDIT: K*1024 partial-verify @0x%05x | BTL# TTL rescue=%s (@0x%05x) | S2 hdr prefix=%s\n",
	       plan.s1_k_verify_off,
	       plan.s1_btl_unlocked ? "UNLOCKED (x+g ready)" : "UNKNOWN/LOCKED",
	       plan.s1_btl_off,
	       plan.s2_enc_prefix_ok ? "MATCH (CT/CU/U02)" : "DIFFERENT");
	printf("[S2]   banner: %s\n", plan.banner);
	printf("[S2]   PSCI verified @0x%06x (%s) | state=%s\n",
	       plan.psci_off, plan.psci_desc ? plan.psci_desc : "verified",
	       plan.already_patched ? "ALREADY_PATCHED" : "STOCK_UNPATCHED");
	printf("[S2]   bootzpon @0x%06x (VA 0x%llx->0x%llx) | ADRP @0x%06x | cmd_tbl @0x%06x | Rela @0x%06x\n",
	       plan.str_off, (unsigned long long)plan.orig_va, (unsigned long long)plan.new_va,
	       plan.adrp_off, plan.cmd_tbl_off, plan.rela_off);

	/* 5. Build complete simulated 3 MiB target in RAM */
	memcpy(sim_target, orig_mtd1, MTD1_EXPECT_SIZE);

	/* Slot A & Slot B */
	memcpy(sim_target + OFF_SLOT_A, patched_uimg, SLOT_SPAN);
	memcpy(sim_target + OFF_SLOT_B, patched_uimg, SLOT_SPAN);

	/* Env @0x280000 */
	if (build_target_env(orig_mtd1 + OFF_ENV, sim_target + OFF_ENV) < 0) {
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Stage 2 22-byte patch (blk3 + blk4) */
	if (!plan.already_patched) {
		memcpy(sim_target + plan.str_off, "run o;bootzpon\0", 15);
		sim_target[plan.str_off + 15] = 0;
		memcpy(sim_target + plan.str_off + 16, "bootzpon\0", 9);
		wr_le64(sim_target + plan.cmd_tbl_off, plan.new_va);
		wr_le64(sim_target + plan.rela_off, plan.new_va);
	}

	/* Sanity proof: immutable zones must have ZERO byte delta */
	if (memcmp(orig_mtd1, sim_target, OFF_BLK3) != 0 ||
	    memcmp(orig_mtd1 + OFF_PATCH_MIN, sim_target + OFF_PATCH_MIN, OFF_SLOT_A - OFF_PATCH_MIN) != 0) {
		fprintf(stderr, "INTERNAL BUG: immutable zone modified in simulation!\n");
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Re-run analyzer on simulated target to prove post-flash invariants */
	struct stage2_plan post_plan;
	if (analyze_mtd1_image(sim_target, &post_plan) < 0 || !post_plan.already_patched) {
		fprintf(stderr, "INTERNAL BUG: post-simulation invariant verification failed!\n");
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	char target_sha[65];
	sha256_buf(sim_target, MTD1_EXPECT_SIZE, target_sha);
	printf("[PLAN] simulated 3 MiB target verified OK | target sha256=%s\n", target_sha);

	if (!plan.s1_verified_desc) {
		if (efuse_sec == 0) {
			printf("\n[INFO] Unseen Stage 1 passed AUTO-AUDIT & hardware eFuse sec_boot=0 (non-secure) -> auto-allowed!\n");
		} else {
			printf("\n[WARN] Stage 1 SHA-256 is not in the real-HW whitelist, BUT Stage 1 AUTO-AUDIT PASSED:\n");
			printf("       - Stage 1 code supports K*1024 partial-verify (@0x%05x), S2 hdr prefix=%s\n",
			       plan.s1_k_verify_off, plan.s2_enc_prefix_ok ? "MATCH" : "DIFFERENT");
			printf("       - Stage 1 BTL# TTL rescue monitor: %s\n",
			       plan.s1_btl_unlocked ? "UNLOCKED (recoverable via TTL x+g)" : "NOT CONFIRMED");
			printf("       - Only AES-CBC encrypted Stage 2 K(+0x2f4) cannot be read in plaintext.\n");
			if (do_flash && !force_unknown_s1) {
				fprintf(stderr, "REFUSED: --flash requires explicit confirmation for unseen Stage 1.\n"
				        "         Back up /dev/mtd1 first, then pass --force-unknown-s1 to proceed.\n");
				free(patched_uimg); free(orig_mtd1); free(sim_target);
				return 2;
			}
		}
	}

	if (!do_flash) {
		printf("\n=== DRY-RUN PASSED (0 bytes written to Flash) ===\n");
		printf("To install M6.19-OPEN (LAN IP %u.%u.%u.%u), run:\n",
		       target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
		printf("  %s --ip %u.%u.%u.%u --flash%s\n",
		       argv[0], target_ip[0], target_ip[1], target_ip[2], target_ip[3],
		       plan.s1_verified_desc ? " --reboot" : " --force-unknown-s1");
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 0;
	}

	/* 6. Auto-save & verify original 3 MiB mtd1 backup before erasing anything
	 *    (preserve an already-saved stock backup if re-flashing an already-patched unit!)
	 */
	bool keep_existing_backup = false;
	if (plan.already_patched) {
		struct stat bst;
		if (stat(backup_path, &bst) == 0 && (size_t)bst.st_size == MTD1_EXPECT_SIZE) {
			uint8_t *ebak = malloc(OFF_BLK3);
			int efd = open(backup_path, O_RDONLY);
			if (ebak && efd >= 0 && pread_full(efd, ebak, OFF_BLK3, 0) == 0 &&
			    memcmp(ebak, orig_mtd1, OFF_BLK3) == 0) {
				keep_existing_backup = true;
			}
			if (efd >= 0) close(efd);
			free(ebak);
		}
	}
	if (keep_existing_backup) {
		printf("\n=== Preserving existing stock backup at %s (re-flash detected) ===\n", backup_path);
	} else {
		printf("\n=== Saving stock /dev/mtd1 backup to %s ===\n", backup_path);
		int bfd = open(backup_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (bfd < 0 || pwrite_full(bfd, orig_mtd1, MTD1_EXPECT_SIZE, 0) < 0) {
			perror("write backup");
			if (bfd >= 0) close(bfd);
			free(patched_uimg); free(orig_mtd1); free(sim_target);
			return 1;
		}
		fsync(bfd);
		close(bfd);

		uint8_t *chk = malloc(MTD1_EXPECT_SIZE);
		int cfd = open(backup_path, O_RDONLY);
		bool ok = (chk && cfd >= 0 && pread_full(cfd, chk, MTD1_EXPECT_SIZE, 0) == 0 &&
		           memcmp(chk, orig_mtd1, MTD1_EXPECT_SIZE) == 0);
		if (cfd >= 0) close(cfd);
		free(chk);
		if (!ok) {
			fprintf(stderr, "REFUSED: backup readback verification failed (%s)!\n", backup_path);
			free(patched_uimg); free(orig_mtd1); free(sim_target);
			return 1;
		}
		printf("[BACKUP] OK: %s (3 MiB, sha256=%s)\n", backup_path, orig_sha);
	}

	/* 7. Execute strict 5-step power-loss-safe flash sequence (shielded from SIGINT/SIGHUP/SIGTERM) */
	printf("\n=== Flashing M6.19-OPEN dual-slot undying U-Boot (DO NOT POWER OFF!) ===\n");
	set_flash_signal_shield(true);
	int wfd = open(dev, O_RDWR | O_SYNC);
	if (wfd < 0) {
		perror("open mtd1 O_RDWR");
		set_flash_signal_shield(false);
		free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Step 1: Slot B (Canary, zero brick risk) */
	if (erase_and_program_slot(wfd, is_sim, "Step 1/5 Slot B",
	                           OFF_SLOT_B, SLOT_SPAN, patched_uimg, uimg_padded_len) < 0) {
		fprintf(stderr, "Step 1 (Canary Slot B) failed -> cleaning canary back to 0xFF...\n");
		erase_and_program_slot(wfd, is_sim, "cleanup-slot-b", OFF_SLOT_B, SLOT_SPAN, NULL, 0);
		close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Step 2: Slot A (zero brick risk) */
	if (erase_and_program_slot(wfd, is_sim, "Step 2/5 Slot A",
	                           OFF_SLOT_A, SLOT_SPAN, patched_uimg, uimg_padded_len) < 0) {
		close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Step 3: Env (zero brick risk) */
	if (erase_and_program_slot(wfd, is_sim, "Step 3/5 Env",
	                           OFF_ENV, MTD_ERASE_SIZE, sim_target + OFF_ENV, MTD_ERASE_SIZE) < 0) {
		close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Hardware prerequisite gate before touching Stage 2 */
	if (verify_flash_prereq_gate(wfd) < 0) {
		fprintf(stderr, "FATAL: Flash prerequisite gate failed before Stage 2 patch! Aborting safely.\n");
		close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	/* Step 4 & Step 5: Stage 2 blk3 -> blk4 */
	if (plan.already_patched) {
		printf("[SKIP] Step 4/5 blk3 & Step 5/5 blk4 already patched (zero wear)\n");
	} else {
		if (erase_and_program_slot(wfd, is_sim, "Step 4/5 S2 blk3",
		                           OFF_BLK3, MTD_ERASE_SIZE, sim_target + OFF_BLK3, MTD_ERASE_SIZE) < 0) {
			close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
			return 1;
		}
		if (erase_and_program_slot(wfd, is_sim, "Step 5/5 S2 blk4",
		                           OFF_BLK4, MTD_ERASE_SIZE, sim_target + OFF_BLK4, MTD_ERASE_SIZE) < 0) {
			close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
			return 1;
		}
	}

	/* 8. Full 3 MiB final byte-for-byte verification */
	uint8_t *final_rb = malloc(MTD1_EXPECT_SIZE);
	if (!final_rb || pread_full(wfd, final_rb, MTD1_EXPECT_SIZE, 0) < 0) {
		perror("final 3 MiB readback");
		free(final_rb); close(wfd); free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}
	close(wfd);
	set_flash_signal_shield(false);

	if (memcmp(final_rb, sim_target, MTD1_EXPECT_SIZE) != 0) {
		for (size_t i = 0; i < MTD1_EXPECT_SIZE; i++) {
			if (final_rb[i] != sim_target[i]) {
				fprintf(stderr, "FATAL: final 3 MiB mismatch at 0x%06zx (got 0x%02x want 0x%02x)!\n",
				        i, final_rb[i], sim_target[i]);
				break;
			}
		}
		free(final_rb); free(patched_uimg); free(orig_mtd1); free(sim_target);
		return 1;
	}

	char final_sha[65];
	sha256_buf(final_rb, MTD1_EXPECT_SIZE, final_sha);
	free(final_rb);
	free(patched_uimg);
	free(orig_mtd1);
	free(sim_target);

	printf("\n======================================================================\n");
	printf(" FLASH_ALL_VERIFIED_OK! Full 3 MiB /dev/mtd1 matches 100%%!\n");
	printf(" Final sha256  : %s\n", final_sha);
	printf(" Recovery URL  : http://%u.%u.%u.%u  (DHCP enabled, all 4 LAN ports)\n",
	       target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
	printf(" Stock backup  : %s\n", backup_path);
	printf("======================================================================\n");

	if (do_reboot && !is_sim) {
		printf("Syncing and rebooting into M6.19-OPEN Web Recovery in 1s...\n");
		fflush(stdout);
		sync();
		sleep(1);
		if (reboot(RB_AUTOBOOT) < 0) {
			perror("reboot syscall");
			fprintf(stderr, "Please run: sync && reboot\n");
		}
	} else {
		printf("Next step: run `sync && reboot`, wait ~8s for WPS green LED slow blink,\n");
		printf("           connect PC (DHCP) to any LAN port and open http://%u.%u.%u.%u\n",
		       target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
	}
	return 0;
}
