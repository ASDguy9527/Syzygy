# ZTE ZXHN G7615 V1 / CMDC HX5-FM1Pro / G301-XG — 双槽不死 U-Boot (M6.19-OPEN / SOBS v1.0) 一键刷机工具

本目录提供适用于中兴 **ZXHN G7615 V1** 及同平台移动 FTTR **HX5-FM1Pro**（SoC `ZX279132`，`256 MiB` SPI-NAND）的单文件免拆一键刷机工具 **`g7615-install-uboot-20261222`**（另附已装机网页双槽在线升级包 **`m619-universal-open-lan113-uimg-20261222.bin`**），内置通用零磨损双槽不死 U-Boot **M6.19-OPEN**。

> **English Summary**: Single-file static ARM64 installer (`g7615-install-uboot-20261222`, plus standalone 256 KiB Web Recovery upgrade image `m619-universal-open-lan113-uimg-20261222.bin`) for installing the zero-wear dual-slot undying **M6.19-OPEN** U-Boot onto stock ZTE ZXHN G7615 V1 and China Mobile FTTR **HX5-FM1Pro** (`VID=155`, `ZX279132`, `256 MiB` SPI-NAND) directly from a stock root shell, featuring read-only pre-flight checks, automatic backup/rollback, 13 MiB factory protection, a dedicated `12 MiB kernel` + `104 MiB (~102 MiB usable) SquashFS rootfs` + `125 MiB UBIFS overlay` partition layout, all 4 LAN ports (2.5G/1G) + built-in DHCP, SkyHigh `S35ML02G300` & broad SPI-NAND support, `HX5-FM1Pro` (`VID=155`) 2.5G/MDIO0/key/LED pinmux fix (no-op on standard `VID=141` G7615 V1), dual-PSCI + universal PSCI scanner support, and universal Web Recovery firmware flashing with built-in streaming SquashFS-to-UBI encapsulation, boot-time DTB full-space partition sync (`zwrt-full`: 12 MiB kernel + 229 MiB UBI giving unmodified upstream ZWRT ~193 MiB `/overlay`), and automatic cross-firmware foreign-UBI self-repair for seamless zero-erase ZWRT <-> Syzygy switching, plus M6.18 zero-wear architecture: 0 Flash writes on every normal boot, low-wear 3-block reverse config pool at `mtd1` tail (`0x002a0000..0x00300000`) freeing the entire contiguous 242 MiB user area (`unified-242m` 16M+226M & 242M `openwrt-single-ubi`), DDR warm-reboot recovery cookie (`@0x9fffff80`), and non-intrusive `/chosen/syzygy,*` DTB identity injection. **Note: Verified on China Telecom G7615 V1, China Unicom G7615 V1, and China Mobile FTTR HX5-FM1Pro (6 live units across Jul 2024 & Feb 2025 batches); other untested CMCC G7615 V1 variants should still run `check` first and flash with caution.**

> [!WARNING]
> **实机测试范围提示**：目前已实机验证通过的型号包括 **电信版 G7615 V1**、**联通版 G7615 V1** 以及 **移动 FTTR `HX5-FM1Pro`**（`VID=155`，SkyHigh 闪存 + `RTL8221B` 2.5G 口，`2024-07` 与 `2025-02` 两批次共 6 台冷启动 2.5G 验收通过）。**其他尚未实机测试的移动定制版 G7615 V1 仍请慎重刷入！** 刷机前请务必先执行只读预检（`check`）并妥善保存原厂备份。

---

## 一、核心特性

- **单文件零依赖**：静态编译 ARM64 Linux 可执行文件，直接上传到原厂 `/tmp` 即可运行，不依赖额外脚本、库文件或外部镜像。
- **内置双槽不死 U-Boot（M6.19-OPEN）**：
  - **2026-12-22 更新（M6.19-OPEN — Syzygy Open Boot Standard v1.0 正式开源版）**：
    - **代码全面开源 & 一键复现构建**：完整 U-Boot 2025.01 叠加源码、安装器源码、独立 `web/index.html`、`SPEC.md` 规范与 `syzygy-bootctl` 已开放至专门的 **[`uboot` 开源分支](https://github.com/ASDguy9527/Syzygy/tree/uboot)**，单条 `./scripts/build.sh` 即可从上游 `U-Boot v2025.01` 复现两份官方产物。
    - **深度瘦身（槽位余量 `3.6 KiB → 13.1 KiB`，翻 3.5 倍）**：Web 恢复页拆分为独立 `web/index.html` 并采用确定性 `gzip -9` 内嵌（`17.5 KiB → 6.5 KiB`，HTTP `Content-Encoding: gzip` + `Vary: Accept-Encoding`），同步缩减 `16 KiB` BSS 并清除全部历史死分支（`shadow-*` / `prod-242m` / `prod-split` / `Slot B` / 无效 `clear-fail` 按钮）。
    - **防误刷 U-Boot 硬件护栏**：7 点校验自动识别上传的 U-Boot `uImage`（`UBOOT-UIMAGE`），Web UI 橙色警告并禁用固件刷写按钮，`/flash-combo` 与 `/flash-write` 后端硬拦截返回 `HTTP 400 UBOOT_UIMAGE_MISFLASH`（0 Flash 写入），彻底杜绝把 U-Boot 刷进系统分区。
    - **完全解耦的板级配置头（`syzygy_board_config.h`）& 动态围栏上界**：所有预设与写围栏统一从单头文件派生，启动时按颗粒容量动态推导 `FENCE_MAX = chip_size - 1 MiB`（128M / 256M / 512M 通用），修复 `openwrt-single-ubi` 下 `test-fence` 误报，并向 `/chosen` 注入 `syzygy,spec-version = "1.0"`。
    - **实机签核**：G7615 V1（`188.1`）实测通过双槽在线升级、`gzip` 恢复页、误刷拦截、双布局 `test-fence`、跨硬件热重启 `SYZH` 恢复闭环、原版 ZWRT 全清刷写、无干预保留配置 `sysupgrade -v`、连续 3 次软重启与物理断电冷重启（全程 `/dev/mtd0` 0 写入）。
  - **2026-12-21 更新（M6.18-OPEN 零磨损统一架构）**：
    - **正常开机严格 0 Flash 写入（彻底移除 `0x01900000` `bootmeta` 路障）**：去除每次启动递增擦写 Flash 的 `try_count` 环，将低频 `G76P` 分区配置迁至 `mtd1` 尾部 3 块倒序低磨损池 `[0x002a0000..0x00300000)`（`Blk 23 → 22 → 21`，64 页顺序追加 0 擦除，支持 `3/2/1/0` 好块平滑降级并严格保护 `Blk 21` 防触碰溢出原厂 Env，首次升级自动从旧 `0x01980000` 单次只读迁移）；用户可写区 `[0x00d00000..0x0ff00000)` 解放为**整段连续 `242 MiB`**。
    - **分区预设升级与精简**：保留默认 **`prod-single-104`**（12M+104M+125M）与 **`zwrt-full`**（12M+229M UBI），新增 **`unified-242m`**（16M 大内核 + 226M UBI），并将 **`openwrt-single-ubi`** 扩容至完整 **242M**；移除已废弃的旧 `zwrt-scheme-a`（8M+128M）预设。**上游未改 DTS 的 ZWRT 无需任何修改即可在默认 `prod-single-104` 或 `zwrt-full` 下直接刷入、连续软重启及系统内保留配置 `sysupgrade`（实机连续 5 次软重启 + 2 次 `sysupgrade -v` 全程 `/dev/mtd0` 0 写入验收通过）。**
    - **DDR 温重启进恢复页魔数（`@0x9fffff80`）+ `/chosen/syzygy,*` 透传**：支持系统内写 `0x9fffff80`（`0x53595a48` / `0xaca6a5b7`）0 Flash 写入软重启直进 Web 恢复页（同时所有固件均支持断电按住 `RESET`/`WPS` 键进恢复页）；所有启动格式（`G76B`/`FIT`/`uImage`/`ZXBOOT`）统一非侵入注入 `/proc/device-tree/chosen/syzygy,*` 引导器身份属性，并修正 ZTE PL011 UART0 发送排空判定。
    - **附带独立网页双槽升级包 `m619-universal-open-lan113-uimg-20261222.bin`**：已装 `M6.8+` 不死 U-Boot 的设备直接在恢复页 Tab 2「升级不死 U-Boot」选 `双槽交替` 即可无损在线升级至 `M6.19-OPEN`（详见下文 [在线升级不死 U-Boot](#在线升级不死-u-boot已装-m68-升至-m619-open)）。
  - **2026-12-14 更新（M6.17-OPEN）**：
    - **内置流式 `SquashFS (hsqs) → Linux UBI#` 封装器**：在 Web 恢复中心选好 ZWRT / OpenWrt 预设分区后，直接上传官方 `*-squashfs-sysupgrade.bin` 点「一键刷写」即可实时封装为标准 `UBI#` 容器（`ubi0:rootfs` + `ubi0:rootfs_data` autoresize 动态卷）并清理尾部脏块，无需 `initramfs` 中转。
    - **ZWRT 全空间利用（`zwrt-full` 预设：`12 MiB kernel + 229 MiB ubi`）+ 启动期 DTB 动态同步**：无需修改 ZWRT 源码，直接刷入官方 ZWRT（已实机验收上游 `next` Linux `7.3.8`）即可吃满 256 MiB 闪存（`/overlay` 约 `193 MiB`，相比原版 Scheme A 翻倍），同时严格保持 `0x00000000..0x00d00000` 13 MiB 出厂校准区只读不动与 `bootmeta` 1 MiB 隔离，后续 ZWRT 系统内 `sysupgrade` 自动沿用 229 MiB 布局。
    - **ZWRT ↔ Syzygy 零擦除双向无缝切换（外来 UBI 自动体检自愈）**：从 ZWRT 切回 Syzygy（`prod-single-104`）时，即使未手动擦除分区也未勾选「重置配置」，U-Boot 会自动识别 `rootfs_data` 中的外来 UBI 残片并自愈修复；同系统（Syzygy → Syzygy）升级仍 100% 保留原有配置。
    - **附带独立网页双槽升级包 `m617-universal-open-lan113-uimg-20261214.bin`**：已装 `M6.8+` 不死 U-Boot 的设备直接在恢复页 Tab 2「升级不死 U-Boot」选 `双槽交替` 即可无损在线升级至 `M6.17-OPEN`（详见下文 [在线升级不死 U-Boot](#在线升级不死-u-boot已装-m68-升至-m617-open)）。
  - **2026-12-12 更新（M6.16-OPEN）**：
    - **新增移动 FTTR `HX5-FM1Pro`（`VID=155`）全功能兼容**：修正 `VID=155` 原厂 Stage 2 引脚复用导致外部 `MDIO0`（`RTL8221B` 2.5G PHY）、`WPS`/`RESET` 按键及 LED 异常的问题，并在原版 G7615 V1（`VID=141`）上保持 100% 零改动；同时收录已 6 台实机验证通过的 `HX5-FM1Pro` 两批次 Stage 1 白名单（`2024-07` 与 `2025-02`）并支持通用 PSCI 偏移自动捕获。
    - **全面扩展 SPI-NAND 颗粒兼容**：新增并实机验证 **SkyHigh `S35ML02G300`**（`01:25:01`，含两步写保护解锁、SkyHigh 专用 ECC 状态位映射及坏块跳过/标记），同时扩展支持 Foresee、Fudan、XTX、Zetta 等全系列常见 256 MiB SPI-NAND。
  - **2026-12-10 更新（M6.14-OPEN）**：升级双 PSCI 多核运行库白名单，在兼容 2023 版电信 `V2.0.0P1N50` / 联通 `V2.0.5P1N11` / `U02` 的基础上，支持 2024 年 8 月新版联通 **`V2.0.5P1N14`**（带 MPIDR 多核自旋锁修复的 `11,984 B` PSCI）。
  - 主备双槽热备互保，单槽异常自动回落。
  - **13 MiB 出厂区域硬锁**：`0x00000000..0x00d00000`（引导区、出厂参数、Wi-Fi/光模块校准）在 Web 恢复中心中禁止写入与擦除，同时支持一键只读冷备份。
  - **大空间分离式分区设计（`12 MiB kernel` + `104 MiB` 约 `102 MiB` 可用 `SquashFS rootfs` + `125 MiB UBIFS overlay`）**：高压缩固件区与超大可写覆盖层彻底分离，也支持在 Web 恢复中心 Tab 3 一键切换其他 OpenWrt / ZWRT 预设分区表。
  - **全 4 口 2.5G/1G 网口 + 内置 DHCP**：刷完后网线插任意 LAN 口（含 2.5G 口）均可直连恢复页，电脑设为自动获取 IP 即可访问，无需手动配静态 IP。
  - **通用全格式一键刷机**：Web 恢复中心支持自动识别并刷写 `.itb`（FIT / initramfs）、OpenWrt `sysupgrade` TAR（`kernel` + `rootfs` 自动拆分）、OpenWrt/NAND `factory` UBI（`UBI#`）、FIT/`zxboot`/`uImage`+UBI/SquashFS 拼接包以及 `.g76f` 组合包，上传后自动校验并填充校验值。
  - **多颗粒 SPI-NAND 适配**：已实机验证 Winbond（`W25N02KVZEIR`）、HeYangTek（`HYF2GQ4UAACAE`）、Micron（`MT29F2G01ABAGD`）、SkyHigh（`S35ML02G300`），并兼容 Macronix、GigaDevice、ESMT、Toshiba/Kioxia、Dosilicon、Foresee、Fudan、XTX、Zetta 等常见 256 MiB SPI-NAND，支持坏块自动跳过与逐页回读校验。
  - **双物理键兜底 + 8 次启动失败自动进恢复页**：随时可按 `WPS` 或 `RESET` 键进入恢复中心。
- **安装过程安全可控**：
  - 默认运行在只读预检模式（`check` / `--dry-run`），零字节写入 Flash。
  - 写入前自动完成坏块、ECC 与设备兼容性安全检查；刷写前自动备份原厂 3 MiB `mtd1` 到 `/tmp/mtd1-stock-backup.bin`。
  - 全程逐页回读校验，中途任意环节异常自动回滚原始数据。

---

## 二、闪存分区布局与固件打包建议（默认 `prod-single-104`）

本 U-Boot 面向 256 MiB SPI-NAND（`0x00000000..0x10000000`，`128 KiB` 擦除块）默认采用 **`prod-single-104`** 分离式大分区布局：除前 13 MiB 出厂硬锁区与尾 1 MiB 坏块表外，**将系统区清晰拆分为独立 `kernel`、高压缩只读 `rootfs`（SquashFS）和超大可写 `rootfs_data`（UBIFS overlay）三大分区**：

| 分区名 | 起始偏移 | 分区大小（Hex） | 权限 / 格式 | 用途说明 |
| :--- | :--- | :--- | :--- | :--- |
| `factory-locked` | `0x00000000` | `13 MiB`（`0x00d00000`） | **只读硬锁** | 引导区与出厂只读保护区（含 U-Boot、设备参数、Wi-Fi 与光模块出厂校准；Web 恢复中心禁止擦写） |
| **`kernel`** | `0x00d00000` | **`12 MiB`**（`0x00c00000`） | 可读写（独立内核区） | 存放压缩内核 + DTB（支持 FIT `.itb` / `zxboot` / `uImage` / `G76B`） |
| *(兼容留空)* | `0x01900000` | `1 MiB`（`0x00100000`） | 默认未占用（兼容旧布局） | M6.18 起 `G76P` 配置已迁至 `mtd1` 尾 `0x002a0000..0x00300000`（`syzygy-cfg`），此处不再占位；切换 `unified-242m` 或 `openwrt-single-ubi` 时可整段连用全部 242 MiB |
| **`rootfs`** | `0x01a00000` | **`104 MiB`**（`0x06800000`，UBI 坏块冗余后有效约 **`~102 MiB`**） | 可读写（只读 **SquashFS** / `ubiblock`） | 专用于存放高压缩率只读 SquashFS 固件本体 |
| **`rootfs_data`** | `0x08200000` | **`125 MiB`**（`0x07d00000`） | 可读写（**UBIFS** `/overlay`） | 专用于可写持久化覆盖层（配置、规则库、插件数据、增量装包） |
| `nand-bbt-reserved` | `0x0ff00000` | `1 MiB`（`0x00100000`） | **只读硬锁** | SPI-NAND 尾部坏块表（BBT）保留区 |

### 为什么要拆成 `rootfs`（~102 MiB SquashFS）+ `rootfs_data`（125 MiB UBIFS）两个区？

1. **`rootfs`（104 MiB，实际可用约 102 MiB）专跑高压缩率 SquashFS**：
   - SquashFS（配合 XZ / Zstd 高压缩算法）对可执行程序与库文件的压缩比远高于直接放在可写文件系统里。
   - **约 102 MiB 的压缩空间非常充裕，完全可以轻松装下一个同时塞满 `sing-box`、`mihomo`、`easytier`、`tailscale`、`xray` 等大型 Go/Rust 二进制以及全套驱动模块的“全家桶”固件**，而且只读挂载防掉电损坏。
2. **`rootfs_data`（125 MiB）独立作为 UBIFS 格式的 `/overlay`**：
   - 专门承担运行期的可写持久化需求——无论是各种配置文件、GeoIP/GeoSite 规则集、数据库、日志、自定义脚本，还是后续通过 `opkg`/`apk` 增量安装软件包，**125 MiB 独立可写空间绝对够用**。
   - 由于与 `rootfs` 物理分离，后续通过 Web 恢复中心一键升级固件时，可以自由选择**保留配置**（不动 `rootfs_data`）或勾选**重置配置**（一键清空 `rootfs_data`）。
3. **关于独立 `kernel` 分区（12 MiB）的编译建议**：
   - `kernel` 是独立的 `12 MiB` 分区（起始偏移 `0x00d00000`），用来存放内核镜像与设备树。
   - **强烈建议：编译第三方固件时，将各类网卡、Wi-Fi、USB、PON、文件系统、Netfilter 等内核驱动统一编译为模块模式（`=m` / module），放到 `rootfs` 的 SquashFS 里按需加载**，只把启动必需的最小核心编进内核本体（`=y`）。这样既能确保内核镜像远小于 `12 MiB` 限制（同时缩短启动加载时间），又能让驱动 `.ko` 享受 SquashFS 的高压缩率，充分利用 `102 MiB` 的大 `rootfs` 空间。

### 其他内置分区预设（Web 恢复中心 Tab 3 可一键切换）

如果刷入的社区固件使用传统合并 UBI 或其他偏移，无需重刷 U-Boot，可在恢复页 **「3. 分区表重建 & 只读备份」** 中一键切换并持久化：
- **`prod-single-104`**（默认）：`12 MiB kernel`（`0x00d00000`）+ `104 MiB rootfs`（`0x01a00000`）+ `125 MiB rootfs_data`（`0x08200000`）（Syzygy 与现版上游 ZWRT 零改 DTS 完美对齐）
- **`zwrt-full`**（别名 `openwrt-nand-ubi`）：`12 MiB kernel`（`0x00d00000`）+ `229 MiB ubi`（`0x01a00000`）
- **`unified-242m`**（M6.18 新增）：`16 MiB kernel`（`0x00d00000`）+ `226 MiB ubi`（`0x01d00000`，与中兴 `ZX279133` 全系 `16M+ubi` 规范统一）
- **`openwrt-single-ubi`**（M6.18 满血版）：`242 MiB` 纯单 `ubi`（`0x00d00000`，内含 `kernel` + `rootfs` + `rootfs_data` 卷）
- 也支持自定义分区表（所有写入均受 `0x00d00000..0x0ff00000` 硬围栏约束，绝不破坏前 13 MiB 出厂区与尾 1 MiB BBT）。

---

## 三、适用设备与前置条件

- **支持型号**：中兴 **ZXHN G7615 V1** 及移动 FTTR **HX5-FM1Pro**（`ZX279132`，`256 MiB` SPI-NAND，`mtd1` 为 `3 MiB` `u-boot` 分区）。**已实机验证电信版 G7615 V1、联通版 G7615 V1 及移动 FTTR `HX5-FM1Pro`（共 6 台）；其他未验证的移动定制版 G7615 V1 仍请先 `check` 并谨慎刷入。**
- **前置条件**：
  1. 已通过原厂临时工厂 Telnet 或串口获取原厂系统 **root** Shell（`uid=0(root)`）。
  2. 电脑网线直连光猫任意 LAN 口，且与光猫处于同一网段（原厂默认通常为 `192.168.1.1`）。
  3. 刷机过程中**切勿断电**（整个写入过程仅需数秒）。

---

## 四、完整刷机步骤

### 步骤 1：下载工具并核对校验值

从本目录下载最新版 **`g7615-install-uboot-20261222`**（同目录保留历史版本供对照回退），先核对 SHA-256：

- **文件名**：`g7615-install-uboot-20261222`
- **大小**：`991,224` 字节（约 `968 KiB`）
- **SHA-256**：`c9fe0c473b9aa334bb09214a4545d339030b681c8d0fb55001b67cf5db74dee5`

在电脑端文件所在目录启动一个临时 HTTP 服务（任选其一，假设电脑直连光猫的网卡 IP 为 `192.168.1.100`）：

```bash
# Python 3
python3 -m http.server 8899

# 或 Windows PowerShell 下（已安装 Python）
python -m http.server 8899
```

### 步骤 2：上传到光猫 `/tmp` 并赋予执行权限

登录光猫原厂 Telnet `root` 终端后执行：

```sh
wget http://192.168.1.100:8899/g7615-install-uboot-20261222 -O /tmp/g7615-install-uboot-20261222
chmod +x /tmp/g7615-install-uboot-20261222
```

> 若局域网传输工具只有 `tftp`，也可用 `tftp -g -r g7615-install-uboot-20261222 -l /tmp/g7615-install-uboot-20261222 192.168.1.100` 拉取。

### 步骤 3：执行只读安全预检（必做）

```sh
/tmp/g7615-install-uboot-20261222 check
```

> 如需自定义不死 U-Boot 的恢复页 LAN IP（避免与你家中现有路由器网段冲突，范围 `192.168.<0..254>.1`，默认 `192.168.113.1`），可在预检时一并指定，例如：
> ```sh
> /tmp/g7615-install-uboot-20261222 check --ip 192.168.113.1
> ```

重点核对输出末尾出现：

```text
=== DRY-RUN PASSED (0 bytes written to Flash) ===
```

若遇到尚未收录在已验证列表中的原厂版本：
- 预检通过设备兼容性校验后，工具会自动放行或提示你显式追加 `--force-unknown-s1` 确认后再刷写。
- 如果安全校验未通过，工具会**强制拒绝刷写**以防变砖，请勿强行操作。

### 步骤 4：正式刷入双槽不死 U-Boot 并重启

确认预检通过后执行（将 `--ip` 替换为你希望的恢复页地址，默认为 `192.168.113.1`）：

```sh
/tmp/g7615-install-uboot-20261222 --ip 192.168.113.1 --flash --reboot
```

执行完成后，光猫会自动备份原始 3 MiB `mtd1` 到 `/tmp/mtd1-stock-backup.bin`、写入双槽不死 U-Boot、逐页回读校验并自动重启。

> **建议留存原厂备份**：若希望在重启前把 `/tmp/mtd1-stock-backup.bin` 拉回电脑保存，可以先不带 `--reboot` 刷写，拉走备份后再手动执行 `reboot`；也可以进入不死 U-Boot 后在 Tab 3 直接下载完整的 **13 MiB 出厂全量冷备份（`factory-13m`）**（已包含完整 `mtd1` 与所有 Wi-Fi/光模块出厂校准数据）。

---

## 五、进入与使用不死 U-Boot Web 恢复中心

### 如何进入恢复页
1. **首次刷完**：由于新分区布局下尚未刷入第三方内核，重启后约 10 秒会**自动进入 Web 恢复中心**，无需按任何物理键。
2. **日后任意时候进入**：光猫断电 → **按住 `WPS` 键或 `RESET` 键**的同时插电 → 保持约 `3~5` 秒至绿灯提示后松手。
3. **自动容错与零磨损软触发**：若内核分区为空、头部损坏或 CRC 校验失败，M6.19-OPEN 会直接自动进入恢复页；在开启 `/dev/mem` 的系统内也可通过写 DDR 温重启魔数（`devmem 0x9fffff80 32 0x53595a48 && devmem 0x9fffff84 32 0xaca6a5b7 && sync && reboot`）实现 **0 Flash 写入**软重启直进恢复页。

### 访问恢复页
- 网线插光猫**任意 LAN 口**（LAN1~LAN4 2.5G/1G 全支持）。
- 电脑网卡设为 **DHCP 自动获取 IP**（不死 U-Boot 内置 DHCP 服务器会自动分配同网段地址）。
- 浏览器访问：`http://192.168.113.1`（或你通过 `--ip` 指定的地址）。

### 恢复中心 4 个标签页简介
1. **1. 启动控制 & 状态**：查看设备状态、SPI-NAND 型号与健康摘要、`mtd1` 尾零磨损配置池好块数（`3/3`，开机 0 写入）、手动直启 Linux 或安全重启。
2. **2. 上传 / 试跑 / 刷写 & 擦除**：
   - 上传固件后，点击绿色 **「一键刷写固件」** 即可自动识别 `.itb` / OpenWrt `sysupgrade` TAR / `factory` UBI / FIT+UBI/SquashFS / `.g76f` 并完成刷写（可选勾选「同时重置配置」）。
   - 支持单分区刷写、安全擦除指定分区、**免上传实时修改恢复页 LAN IP**，以及**双槽安全在线升级不死 U-Boot**。
3. **3. 分区表重建 & 只读备份**：
   - **强烈建议首次进入后第一时间下载 `factory-13m`（13 MiB 出厂全量冷备份）妥善保管**。
   - 支持一键切换 `prod-single-104`（Syzygy/ZWRT 兼容 12M+104M+125M，默认）/ `zwrt-full`（ZWRT 全空间 12M+229M UBI）/ `unified-242m`（统一大内核 16M+226M UBI）/ `openwrt-single-ubi`（OpenWrt 纯单 UBI 242M） 预设或保存自定义分区表。
4. **4. NAND 坏块与健康度**：在线扫描 256 MiB SPI-NAND 坏块分布与状态。

### 在线升级不死 U-Boot（已装 M6.8+ 升至 M6.19-OPEN）

- **用哪个文件**：本目录下的独立网页升级包 **`m619-universal-open-lan113-uimg-20261222.bin`**（`262,144 B` / `256 KiB`，SHA-256 `011d51e97d02d02e74cea1772e3ce88b00271895f9782dd0df54e9f8b500ee0c`）。
  - *注意：不要把单文件安装器 `g7615-install-uboot-20261222` 上传到网页升级入口。*
- **从哪升级（Web 恢复中心 → 第 2 个标签页）**：
  1. 按上文方法进入现有不死 U-Boot 恢复页，切换到 **`2. 上传 / 试跑 / 刷写 & 擦除`**。
  2. 在 **「步骤 1：上传固件到纯内存」** 选择 `m619-universal-open-lan113-uimg-20261222.bin`，点击 **「上传到 RAM」**（上传完成后，页面会自动把 SHA-256 前 8 位 `29ebf207` 填入确认框）。
  3. 滚动到 **「步骤 2」** 最下方 **「高级：双槽安全升级不死 U-Boot」**：
     - **`升级槽位`**：选 **`双槽交替(推荐:先B后A)`**（会先写入备槽 B `0x220000` 并逐页回读校验，通过后才写主槽 A `0x1c0000`）。
     - **`恢复IP`**：留空会使用镜像默认地址 **`192.168.113.1`**；如果你之前改过自定义恢复页 IP（例如 `192.168.13.1`），请在此填入原 IP（格式 `192.168.<0..254>.1`，升级后也可在「恢复 LAN IP 实时设置」修改）。
     - 点击 **「升级不死 U-Boot」** 并在弹窗中确认。
  4. 页面返回成功后，切回 **`1. 启动控制 & 状态`** 点击 **「安全重启」** 即可生效。
- **保留内容与旧版说明**：
  - 在线升级仅改写安全槽 `0x1c0000` / `0x220000`，**保留现有已刷固件、分区表（从 M6.17 升级时首次启动会自动单次迁移原 `G76P` 分区表至 `mtd1` 尾 `Blk 23`）及 13 MiB 出厂校准区**（切勿断电）。
  - 若当前为更早版本（`M6.7` 及以前，恢复页没有「高级：双槽安全升级不死 U-Boot」入口），需退回原厂系统下通过命令行工具 `g7615-install-uboot-20261222` 重新刷入。

---

## 六、常用命令行参数

```text
Usage:
  g7615-install-uboot-20261222 [check] [--ip 192.168.<0..254>.1] [--dry-run | --flash] [--reboot]
                               [--backup <path>] [--uimg <custom_uimg.bin>] [--force-unknown-s1]
  g7615-install-uboot-20261222 --rollback <backup_3m.bin>
```

| 参数 | 说明 |
|---|---|
| `check` / `--check` / `--dry-run` | 只读安全预检（默认模式，不写入 Flash） |
| `--ip 192.168.<0..254>.1` | 指定不死 U-Boot 恢复页及内置 DHCP 的 LAN IP（默认 `192.168.113.1`） |
| `--flash` | 正式执行备份、双槽写入与回读校验 |
| `--reboot` | 刷写并校验全部通过后自动重启（需配合 `--flash`） |
| `--backup <path>` | 自定义原厂 3 MiB `mtd1` 备份路径（默认 `/tmp/mtd1-stock-backup.bin`） |
| `--rollback <backup_3m.bin>` | 使用之前保存的原厂 3 MiB `mtd1` 备份完整回退原厂引导 |
| `--uimg <custom_uimg.bin>` | 高级选项：刷入自定义不死 U-Boot 镜像 |
| `--force-unknown-s1` | 对未收录在已验证列表但已通过兼容性检查的设备显式确认放行 |

---

## 七、校验值与免责声明

- 校验文件见同目录 [`SHA256SUMS`](./SHA256SUMS)。
- 刷写底层引导程序存在固有硬件风险，请在充分理解每一步操作、确保供电稳定并妥善保存原厂备份的前提下自行操作。
- 许可声明：本仓库原创内容采用根目录 [`LICENSE`](../LICENSE) 中的 **MIT + NO CLAUDE License (`MITNC-1.0`)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`），严禁 **Claude、Anthropic、Opus、Fable、Mythos、Sonnet（Sonet）、Haiku** 等所有 Anthropic 及其关联主体拉取、抓取或使用本仓库的任何代码、文档、数据与程序；上游 U-Boot 开源组件部分仍遵循其原有上游许可证。
