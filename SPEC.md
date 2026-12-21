# Syzygy Open Boot Standard (SOBS) v1.0

> **Reference Implementation**: `M6.19-OPEN` (Mainline U-Boot 2025.01, ZTE `ZX279132` — G7615 V1 / HX5-FM1Pro / G301-XG)
> **Board Config Header**: [`syzygy_board_config.h`](uboot-overlay/board/zte/zx279132_g7615/syzygy_board_config.h)
> **Linux Companion CLI**: [`tools/syzygy-bootctl`](tools/syzygy-bootctl)

---

## 1. Design Philosophy

**Syzygy Open Boot Standard (SOBS) v1.0** defines a clean, vendor-neutral, zero-wear bootloader contract for ZTE `ZX279132` (`132s`) / `ZX279133` (`133s`) and similar ARM64 SPI-NAND optical-network-terminal (ONT) / router platforms.

Its five non-negotiable invariants are:

1. **Zero Bootloader Metadata Inside the OS Pool**: The entire writable OS region `[FENCE_MIN, FENCE_MAX)` belongs 100% to the operating system (OpenWrt / ZWRT / mainline Linux). Bootloader configuration lives exclusively in the platform tail pool (`syzygy-cfg`), never splitting or occupying OS MTD partitions.
2. **Three-Layer Hardware-Aligned Write Fence**: Every erase and program path is gated by Layer 1 (partition whitelist), Layer 2 (chip-dynamic `[FENCE_MIN, FENCE_MAX)` byte fence), and Layer 3 (low-level SPI-NAND page fence). Factory Stage 1/2 signatures, OEM U-Boot environment, PON/BOB calibration (`parameter tags`), WLAN EEPROM (`wlan` / `wlan_ext`), and the tail NAND BBT region can never be overwritten by normal firmware flashing.
3. **Zero-Wear Boot Path**: Normal cold/warm boot performs **0 Flash erases and 0 Flash writes**. One-shot recovery entry uses a volatile DDR warm-reboot cookie (`SYZH`) rather than burning NAND blocks.
4. **Dual-Slot Unbrickable Bootloader**: Two independent 256 KiB U-Boot slots (`Slot A` + `Slot B`) in `mtd1` with CRC32-verified uImage payloads, atomic slot-by-slot online updates, and automatic fallback.
5. **Standard OS Formats Only**: Boots standard FIT images (`FDT`), UBI `kernel` volumes, and standard OpenWrt `sysupgrade.bin` TAR bundles (with streaming `SquashFS → UBI` encapsulation). Non-standard private OEM/vendor web-boot blobs are explicitly out of scope.

---

## 2. Storage Layout & Fence Derivation Rule

### 2.1 General Derivation Rule (For Community Porting)

When porting SOBS v1.0 to a new ZTE `ZX279132` / `ZX279133` board:

1. Boot stock firmware (read-only) and record `/proc/mtd`.
2. Identify the **last immutable factory / calibration / pre-OS partition** (such as `u-boot`, `others`, `parameter tags`, `wlan`, `wlan_ext`, `usercfg`, `preplugin`).
3. Set `SYZYGY_FENCE_MIN_OFF` to the **128 KiB-aligned end address** of that last protected partition.
4. Derive `FENCE_MAX` **dynamically at boot** from the probed SPI-NAND chip size:
   ```text
   FENCE_MAX = min(chip_size - SYZYGY_BBT_TAIL_SIZE, SYZYGY_FENCE_MAX_CAP_OFF)
   ```
   where `SYZYGY_BBT_TAIL_SIZE = 1 MiB` (8 × 128 KiB blocks) reserves the factory/kernel tail Bad Block Table (BBT):
   - **128 MiB SPI-NAND**: `FENCE_MAX = 0x07f00000` (127 MiB)
   - **256 MiB SPI-NAND**: `FENCE_MAX = 0x0ff00000` (255 MiB)
5. Never place bootloader state inside `[FENCE_MIN, FENCE_MAX)`.

### 2.2 Reference Platform Maps

| Platform | SoC | Immutable Platform Zone `[0, FENCE_MIN)` | `FENCE_MIN` | OS Pool (256 MiB NAND) | `FENCE_MAX` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **G7615 V1 / HX5-FM1Pro / G301-XG** *(Reference)* | `ZX279132` | `u-boot`(3M) + `others`(2M) + `parameter tags`(2M) + `wlan`(2M) + `wlan_ext`(4M) | `0x00d00000` (13 MiB) | `242 MiB` `[0x00d00000..0x0ff00000)` | `0x0ff00000` |
| **G7615 V2** *(Reference Example)* | `ZX279133` | `u-boot`(3M) + `others`(2M) + `parameter tags`(2M) + `wlan`(2M) + `usercfg`(8M) + `preplugin`(6M) | `0x01700000` (23 MiB) | `232 MiB` `[0x01700000..0x0ff00000)` | `0x0ff00000` |

### 2.3 Reference `mtd1` (`u-boot`, 3 MiB) Sub-Layout (`ZX279132`)

| Offset Range | Size | Blocks | Access Policy | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x000000..0x060000` | 384 KiB | Blk 0..2 | **HARD-LOCKED (RO)** | Stock encrypted Stage 1 + signed Stage 2 prefix (`K=128 KiB`) |
| `0x060000..0x140000` | 896 KiB | Blk 3..9 | **HARD-LOCKED (RO)** | Stock Stage 2 tail (22 B dispatch hook installed once by installer) |
| `0x140000..0x1c0000` | 512 KiB | Blk 10..13 | **HARD-LOCKED (RO)** | Stock Flash Patch primary + backup |
| `0x1c0000..0x200000` | 256 KiB | Blk 14..15 | **UBOOT-SLOT ONLY** | Syzygy U-Boot **Slot A** (`uImage`, verified via `/uboot-update`) |
| `0x200000..0x220000` | 128 KiB | Blk 16 | **HARD-LOCKED (RO)** | Guard gap |
| `0x220000..0x260000` | 256 KiB | Blk 17..18 | **UBOOT-SLOT ONLY** | Syzygy U-Boot **Slot B** (`uImage`, verified via `/uboot-update`) |
| `0x260000..0x280000` | 128 KiB | Blk 19 | **HARD-LOCKED (RO)** | Guard gap |
| `0x280000..0x2a0000` | 128 KiB | Blk 20 | **HARD-LOCKED (RO)** | Stock U-Boot `env` (`o=run m6_a; run m6_b`) |
| `0x2a0000..0x300000` | 384 KiB | Blk 21..23 | **SYSTEM CFG POOL** | `syzygy-cfg`: 3-block reverse-priority low-wear `G76P` pool |

### 2.4 Standard Built-In Partition Presets (`[FENCE_MIN, FENCE_MAX)`)

| Preset Name | Partitions (on 256 MiB `ZX279132`) | Intended Use |
| :--- | :--- | :--- |
| `prod-single-104` *(default)* | `kernel` (`0x00d00000`, 12M), `rootfs` (`0x01a00000`, 104M), `rootfs_data` (`0x08200000`, 125M) | Syzygy / dual-UBI Linux builds |
| `zwrt-full` / `openwrt-nand-ubi` | `kernel` (`0x00d00000`, 12M), `ubi` (`0x01a00000`, 229M) | Unmodified upstream ZWRT / OpenWrt (`kernel` + `ubi`) |
| `unified-242m` / `openwrt-16m-226m` | `kernel` (`0x00d00000`, 16M), `ubi` (`0x01d00000`, 226M) | Large-kernel (>12 MiB) OpenWrt / Linux builds |
| `openwrt-single-ubi` | `ubi` (`0x00d00000`, 242M) | Pure single-UBI OpenWrt images (`kernel` + `rootfs` + `rootfs_data` volumes inside one UBI) |

> **Note**: Under `prod-single-104` and `zwrt-full`, the 1 MiB gap `[0x01900000..0x01a00000)` keeps full backwards-compatible offset alignment with existing ZWRT DTS (`rootfs`/`ubi` @ `0x01a00000`) while holding zero active metadata.

---

## 3. Low-Wear `syzygy-cfg` Pool (`G76P` v1)

Bootloader partition configuration is persisted in `mtd1` tail blocks `21..23` (`[0x002a0000..0x00300000)`):

- **Reverse-Priority Allocation**: Blocks are scanned and allocated in descending order `Blk 23 → Blk 22 → Blk 21` to maximize distance from stock `env` (`Blk 20`).
- **Foreign-Data Protection**: A block is eligible for the pool **only** if it is factory-clean (not bad-marked) AND either all-`0xFF` or already begins with a valid CRC32-checked `"G76P"` record. Any block containing non-`G76P` data is permanently left untouched.
- **Append-Only Page Rotation**: Each save appends a single 2048 B page (up to 64 updates per erase cycle) and only erases a block after all 64 pages are consumed, alternating across healthy blocks (`cfg_blks` up to `3/3`) for power-fail atomicity.
- **Record Format (`struct g7615_part_table_rec`, little-endian, packed)**:
  - `0x00`: `magic[4]` = `"G76P"`
  - `0x04`: `ver` = `1` (`u32`)
  - `0x08`: `seq` = monotonically increasing sequence number (`u32`)
  - `0x0c`: `count` = active partition count (`1..10`, `u32`)
  - `0x10`: `entries[10]` — each `32 B`: `char name[24]`, `u32 offset`, `u32 size`
  - `0x150`: `crc32` = IEEE 802.3 CRC32 over `[0x00..0x150)` (`u32`)

---

## 4. Bootloader → OS Handoff Contract

Before branching to the ARM64 Linux kernel entry point (`x0 = dtb_phys`, `x1 = x2 = x3 = 0`):

1. **Exception Level & MMU**: Drops cleanly from EL3 to **EL2** (standard Linux ARM64 boot protocol); I-cache, D-cache, and MMU disabled; D-cache cleaned & invalidated.
2. **SMP / PSCI**: Resident EL3 PSCI v0.2/v1.0 monitor active (`CPU_ON`, `CPU_OFF`, `SYSTEM_RESET`, `SYSTEM_OFF`); secondary cores parked cleanly in WFE/PSCI mailbox.
3. **Peripheral Quiescence**:
   - Ethernet / BTTL / switch DMA rings halted before handoff.
   - SPI-NAND controller left in clean idle state (no in-flight DMA / ECC lock).
   - Watchdog timer not left armed with a short expiry.
   - UART0 console configured at `115200 8N1`.
4. **Non-Intrusive DTB Synchronization**:
   - If the active layout defines `ubi` and the kernel FIT DTB contains a `fixed-partitions` node with a `ubi` subnode whose geometry differs from the active `G76P` table, U-Boot updates only the post-fence (`>= FENCE_MIN`) partition nodes so unmodified upstream ZWRT/OpenWrt images immediately see the full 229–242 MiB `ubi` capacity.
   - Pre-fence partitions (`< FENCE_MIN`) are clamped at `FENCE_MIN` and never deleted.

---

## 5. Device Tree `/chosen/syzygy,*` Binding & Zero-Wear Warm Recovery

Every OS booted by a SOBS v1.0 bootloader receives the following read-only properties under `/proc/device-tree/chosen/`:

| Property | Type | Reference Value (`M6.19-OPEN`) | Description |
| :--- | :--- | :--- | :--- |
| `syzygy,spec-version` | `string` | `"1.0"` | SOBS specification version |
| `syzygy,uboot-version` | `string` | `"M6.19-OPEN"` | Running bootloader build tag |
| `syzygy,soc` | `string` | `"zx279132"` | SoC identifier |
| `syzygy,layout` | `string` | e.g. `"zwrt-full"` | Active writable partition layout name |
| `syzygy,cfg-region` | `<u32 u32>` | `<0x002a0000 0x00060000>` | Flash offset & size of `syzygy-cfg` pool |
| `syzygy,warm-cookie` | `<u32 u32>` | `<0x9fffff80 0x00000020>` | Physical DDR address & size of warm-reboot cookie |

### Zero-Wear Warm-Reboot-to-Recovery Protocol

To reboot from Linux directly into the U-Boot Web Recovery UI **without touching Flash or holding a hardware button**:

1. Read `<addr, size>` from `/proc/device-tree/chosen/syzygy,warm-cookie` (big-endian `u32` pair).
2. Write four little-endian 32-bit words to physical DDR `[addr .. addr+15]` (uncached / flushed to PoC):
   - `*(u32 *)(addr + 0x0) = 0x53595a48` (`"SYZH"`)
   - `*(u32 *)(addr + 0x4) = 0xaca6a5b7` (`~0x53595a48`)
   - `*(u32 *)(addr + 0x8) = 0x00000000`
   - `*(u32 *)(addr + 0xc) = 0x00000000`
3. Trigger a normal warm `reboot` (`PSCI SYSTEM_RESET` / WDT reset; DDR stays powered).
4. On next boot, U-Boot invalidates D-cache for `[addr .. addr+63]`, detects `SYZH` + `~SYZH`, **immediately zeroes the cookie** (single-shot!), and launches the HTTP Web Recovery server.

Reference implementation: [`tools/syzygy-bootctl`](tools/syzygy-bootctl).

> **Kernel Requirement Note**: Userspace `syzygy-bootctl recovery` writes the DDR cookie via `/dev/mem` (requires `CONFIG_DEVMEM=y`). On hardened OpenWrt/ZWRT kernels built with `CONFIG_DEVMEM=n`, `syzygy-bootctl status` still reads all `/chosen/syzygy,*` properties cleanly, while OS distributions that want one-shot `reboot recovery` without `/dev/mem` can implement a ~20-line kernel `register_reboot_notifier` writing `SYZH`/`~SYZH` to the physical address advertised in `syzygy,warm-cookie`. Hardware `WPS`/`RESET` key entry always remains available regardless of kernel config.

---

## 6. Supported Firmware Formats & Misflash Guardrails

| Uploaded Image Kind | Detection Signature | Allowed Flash Endpoints |
| :--- | :--- | :--- |
| **OpenWrt / ZWRT Sysupgrade TAR** | POSIX `ustar` containing `*/kernel` (+ optional `*/root` `hsqs`/`UBI#`) | `POST /flash-combo` (auto-wraps `hsqs` into UBI `rootfs` + `rootfs_data` if needed) |
| **Raw FIT / G76B / G76F Bundle** | `0xd00dfeed` (FDT) / `"G76B"` / `"G76F"` | `POST /flash-write?target=kernel` or `POST /flash-combo` |
| **Raw UBI Image** | `"UBI#"` (`0x55424923`) | `POST /flash-write?target=ubi` or `target=rootfs` |
| **Bootloader U-Boot `uImage`** | Legacy `0x27051956` + valid header/data CRC32 + ARM64 Linux/Firmware + `<= 256 KiB` + `G7615IP` record | **`POST /uboot-update` ONLY!** |

### `UBOOT_UIMAGE_MISFLASH` Hard Guardrail

If a user uploads a U-Boot `uImage` (`kind="UBOOT-UIMAGE"`):
- The Web UI displays an amber warning banner and automatically disables firmware flash buttons.
- Even via raw `curl`, `POST /flash-write` and `POST /flash-combo` **unconditionally return HTTP `400` (`UBOOT_UIMAGE_MISFLASH`)** with **0 Flash writes**, preventing accidental flashing of a bootloader image into the OS `kernel`/`ubi` partition.

---

## 7. HTTP Recovery API Contract

Default recovery address: `http://192.168.113.1/` (or the board's configured `G7615IP` address, e.g. `192.168.188.1`).

| Method & Route | Description | Safety Gate |
| :--- | :--- | :--- |
| `GET /` or `/index.html` | Single-page Web Recovery UI (`Content-Encoding: gzip`, `Vary: Accept-Encoding`, ~6.5 KiB) | Read-only |
| `GET /status` | Full JSON state (`spec:"SOBS-1.0"`, `uboot_version`, `layout`, `guard`, `cfg_good_blks`, uploaded image inspection + `is_uboot_uimage`) | Read-only |
| `GET /flash` | Active partition table + dynamic fence bounds + chip geometry | Read-only |
| `GET /nand-health` | Full-chip SPI-NAND bad-block & ECC wear diagnostic scan | Read-only |
| `GET /dump?off=&len=` | Read-only binary dump of NAND ranges (for full backup before modifications) | Read-only |
| `POST /upload` | Upload image into RAM staging buffer (`multipart/form-data` or raw body); returns SHA-256 + 8-hex `confirm` token + format analysis | RAM-only |
| `POST /flash-combo?confirm=<8hex>` | Atomic combo flash (`kernel` + `rootfs`/`ubi`, streaming `hsqs → UBI`, cross-OS foreign UBI cleanup) | 8-hex SHA-256 confirm + rejects `UBOOT-UIMAGE` |
| `POST /flash-write?target=<part>&confirm=<8hex>` | Write staged RAM image to a single whitelisted post-fence partition | 8-hex SHA-256 confirm + rejects `UBOOT-UIMAGE` |
| `POST /flash-erase?target=<part>&confirm=ERASE` | Erase a single whitelisted post-fence partition | Explicit confirm |
| `POST /part-table?preset=<name>&save=1` | Switch preset (`prod-single-104`, `zwrt-full`, `unified-242m`, `openwrt-single-ubi`) or custom `spec=` (omit `save=1` for RAM-only preview; pass `save=1` to persist to `syzygy-cfg`) | Fence validation + explicit `save=1` |
| `POST /uboot-update?slot=<a\|b\|both>&confirm=<8hex>[&ip=<ip>]` | Online atomic U-Boot upgrade with 7-point uImage validation + optional `G7615IP` patch + readback verify | 8-hex confirm + strict uImage check |
| `POST /boot-ctrl?action=<boot\|force-httpd\|clear-fail>` | Immediate boot, arm warm-cookie for next reboot, or clear warm-cookie | Local |
| `POST /reboot` | Clean warm reboot (`reset`) | Local |

---

## 8. Community Board Porting Checklist

To adapt `M6.19-OPEN` to another ZTE `ZX279132` or `ZX279133` model:

1. **Copy & Edit [`syzygy_board_config.h`](uboot-overlay/board/zte/zx279132_g7615/syzygy_board_config.h)**:
   - Set `SYZYGY_SOC_NAME`, `SYZYGY_BOARD_MODEL`, `SYZYGY_FENCE_MIN_OFF` (derived from stock `/proc/mtd`), `SYZYGY_DEFAULT_KERNEL_SIZE` (e.g. `12 MiB` or `16 MiB`), `SYZYGY_KERNEL_DATA_GAP` (`0` on new boards; `1 MiB` on G7615 V1 for legacy ZWRT DTS compatibility), `SYZYGY_DEFAULT_NAND_MIB`, `SYZYGY_UBOOT_SLOT_{A,B}_OFF`, `SYZYGY_CFG_{MIN,MAX}_BLK`, `SYZYGY_WARM_COOKIE_ADDR`, and key/LED GPIOs. All built-in partition presets derive their offsets automatically from these macros, and compact (`<= 128 MiB`) chips collapse the default layout cleanly to `kernel + ubi`.
2. **Verify SPI-NAND Chip Entry**:
   - Check JEDEC ID & 2-plane / ECC layout in `g7615_spinand.c` (`g_nand_chips[]`). Dynamic `FENCE_MAX` automatically adapts to 128 MiB / 256 MiB / 512 MiB chip sizes.
3. **Verify Ethernet / 2.5G PHY Driver**:
   - Tested V1 boards (`G7615 V1` / `HX5-FM1Pro` / `G301-XG`) use `RTL8221B` / `RTL8226B` (`drivers/net/zte_zx279132_eth.c`).
   - Boards with other external 2.5G PHYs (e.g. `YT8821`, `ZX279051`, `EN8811H`) must add the corresponding MDIO Clause-45 / SerDes init hook and verify link-up on real hardware — never assume untested PHY register sequences.
4. **Build & Verify Within Slot Budget**:
   - Keep final unpadded `uImage` strictly `<= 262,144 B` (256 KiB). Reference `M6.19-OPEN` builds to `249,048 B` (**13,096 B free headroom**).
   - Run host tests (`test_m619_host.py`, `test_m618_cfg_pool.c`) and on-target `g7615nand test-fence` before flashing to persistent slots.
