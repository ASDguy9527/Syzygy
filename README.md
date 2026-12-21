# Syzygy Open Boot (`M6.19-OPEN` / SOBS v1.0) — Open-Source U-Boot & Installer Tree

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)

本分支（`uboot`）存放 **Syzygy Open Boot Standard (SOBS) v1.0** 规范及参考实现 **`M6.19-OPEN`**（基于主线 `U-Boot v2025.01`）的**完整开源代码、一键构建脚本、原厂 root shell 一键免拆安装器源码、Web 恢复前端、Linux 配套工具与主机回归测试**。

- **当前已实机验证支持机型（`ZX279132`）**：ZTE ZXHN G7615 V1（电信/联通）、中国移动 FTTR `HX5-FM1Pro`（`VID=155`）、中兴 `G301-XG`（`512 MiB` & `1 GiB` DDR）。
- **设计定位**：一套干净解耦、零磨损、无 OS 池路障（无 `bootmeta` 分区）、带三层硬件写围栏与双槽防砖机制的标准引导底座；其他 `ZX279132` / `ZX279133` 机型开发者可直接 fork 本分支，按 [`SPEC.md`](./SPEC.md) 修改板级头文件 [`syzygy_board_config.h`](./uboot-overlay/board/zte/zx279132_g7615/syzygy_board_config.h) 与网卡 PHY/启动链钩子快速适配出自己的 U-Boot。
- **预编译成品下载**：如仅需直接刷机而不从源码编译，请前往 [`G7615V1` 分支](https://github.com/ASDguy9527/Syzygy/tree/G7615V1/uboot) 或 [Releases](https://github.com/ASDguy9527/Syzygy/releases)。

---

## 目录结构 / Repository Layout

```text
.
├── LICENSE                          # MITNC-1.0 开源许可（含严禁 Anthropic/Claude 拉取声明）
├── README.md                        # 本说明（一键源码构建双产物 + 二次移植指南）
├── SPEC.md                          # Syzygy Open Boot Standard (SOBS) v1.0 完整技术规范
├── scripts/
│   ├── build.sh                     # 【一键全量构建】自动对接 U-Boot v2025.01 -> 产出双成品 + 单测
│   └── gen_web_gz.py                # web/index.html -> 确定性 gzip -9 C 头文件生成器
├── web/
│   └── index.html                   # 独立可读的 Web 恢复单页源码（编辑后自动 gzip -9 内嵌）
├── uboot-overlay/                   # 面向主线 U-Boot v2025.01 (6d41f0a3) 的干净叠加层
│   ├── patches/
│   │   └── 0001-zte-zx279132-kconfig-makefile.patch   # 仅 27 行上游 Kconfig/Makefile 接入补丁
│   ├── arch/arm/dts/zx279132-g7615-v1.dts
│   ├── board/zte/zx279132_g7615/    # syzygy_board_config.h, g7615*.{c,h}, lowlevel_init.S, Kconfig, Makefile
│   ├── configs/zte_g7615_v1_defconfig
│   ├── drivers/net/zte_zx279132_eth.c
│   ├── drivers/serial/serial_zte_zx279132.c
│   └── include/configs/zte_g7615_v1.h
├── installer/
│   ├── g7615-install-uboot.c        # 原厂 root shell 一键免拆双槽安装器源码
│   └── build-installer.sh           # 将编出的 256 KiB uImage .bin 嵌入并静态编译 ARM64 安装器
├── tools/
│   └── syzygy-bootctl               # Linux 侧读取 /chosen/syzygy,* 与零磨损热重启恢复脚本
└── tests/
    ├── test_m619_host.py            # 主机单测（gzip 还原、uImage 7 点 CRC32、G7615IP、动态围栏）
    └── test_m618_cfg_pool.c         # 零磨损 mtd1 尾段 3 块配置池 6 项压力/坏块/防破坏仿真
```

---

## 一、如何从开源代码一键产出双成品

### 1. 构建环境依赖（Debian / Ubuntu / WSL2）

```bash
sudo apt-get update
sudo apt-get install -y \
  git gcc gcc-aarch64-linux-gnu make bison flex \
  device-tree-compiler u-boot-tools python3 patch bc libssl-dev
```

### 2. 一键编译（同时产出网页升级 `.bin` + 原厂 root shell 一键安装器）

```bash
git clone -b uboot https://github.com/ASDguy9527/Syzygy.git syzygy-uboot
cd syzygy-uboot
./scripts/build.sh
```

> **离线复用本地 U-Boot 源码**：如果你本地已有干净的 `U-Boot v2025.01`（commit `6d41f0a3`）目录，可通过环境变量指定，全程无需联网：
> ```bash
> UBOOT_SRC=/path/to/u-boot-v2025.01 JOBS=4 ./scripts/build.sh
> ```

### 3. 构建流水线与两份正式产物说明

`./scripts/build.sh` 按以下 6 步严格确定性执行，最终在 `out/` 目录下生成 **2 份正式产物** 与 `out/SHA256SUMS`：

| 产物文件 | 生成方式（源码链路） | 用途与刷入方式 |
| :--- | :--- | :--- |
| **`out/m619-universal-open-lan113-uimg-<YYYYMMDD>.bin`**<br>（`262,144 B` / `256 KiB` 0xFF 对齐 `uImage`） | `web/index.html` → `scripts/gen_web_gz.py` 生成确定性 `gzip -9` 头文件 `g7615_web_gz.h` → 叠加至主线 `U-Boot v2025.01` → `make zte_g7615_v1_defconfig` & `make u-boot.bin` → `mkimage -A arm64 -O u-boot -T standalone -C none -a 0x81000000 -e 0x81000000 -n G7615-M6.19-OPEN` → 严格校验 `<= 262,144 B` 并 0xFF 补齐至 256 KiB | **已装本系 U-Boot（M6.8+）的设备在线升级**：进入 U-Boot Web 恢复页（默认 `http://192.168.113.1/`）→ **Tab 2「升级不死 U-Boot」** → 上传该 `.bin` → 选择 **「双槽交替」**（可顺手修改恢复 IP）→ 点击升级并安全重启即可。 |
| **`out/g7615-install-uboot-<YYYYMMDD>`**<br>（~968 KiB 静态 ARM64 ELF 可执行文件） | `installer/build-installer.sh` 校验上面刚编出的 `262,144 B` `.bin`（含 `M6.19-OPEN` 与 `SOBS-1.0` 标识）→ 转为 C 字节数组头文件 `m612_embedded.h` → 使用 `aarch64-linux-gnu-gcc -static -Os -Wall -Wextra -Werror` 静态编译 `installer/g7615-install-uboot.c` 并 `strip` | **原厂光猫首次免拆安装**：获取原厂 root shell 后将该文件上传到 `/tmp/g7615-install-uboot` 并 `chmod +x` → 先执行 `/tmp/g7615-install-uboot check` 只读预检 → 再执行 `/tmp/g7615-install-uboot --ip 192.168.113.1 --flash --reboot` 自动备份原厂 `mtd1` 并写入双槽不死 U-Boot（支持 `--rollback` 一键无损回退原厂）。 |

也可以在修改 `installer/g7615-install-uboot.c` 或替换自定义 `.bin` 后单独重建安装器：

```bash
./installer/build-installer.sh out/m619-universal-open-lan113-uimg.bin out/g7615-install-uboot
```

---

## 二、二次开发与新机型移植（`ZX279132` / `ZX279133`）

- **修改 Web 恢复界面**：直接编辑 [`web/index.html`](./web/index.html)，重跑 `./scripts/build.sh` 即可自动 `gzip -9` 压缩内嵌（当前压缩后 `6.5 KiB`，整个 U-Boot 槽位余量 **`13 KiB+`**）。
- **移植到其他中兴 `132` / `133` 机型（含 128 / 256 / 512 MiB NAND）**：
  1. 完整阅读标准规范 [`SPEC.md`](./SPEC.md)（特别是第 2 节围栏推导规则与第 8 节移植清单）。
  2. 复制并修改单个板级配置头 [`uboot-overlay/board/zte/zx279132_g7615/syzygy_board_config.h`](./uboot-overlay/board/zte/zx279132_g7615/syzygy_board_config.h)（`SYZYGY_FENCE_MIN_OFF`、`SYZYGY_DEFAULT_KERNEL_SIZE`、`SYZYGY_KERNEL_DATA_GAP`、`SYZYGY_DEFAULT_NAND_MIB`、槽位偏移、配置池块号、按键与 LED GPIO）；所有内置分区表与写围栏均从该头文件自动派生，紧凑 `128 MiB` 颗粒会自动收敛默认表为 `kernel + ubi`。
  3. 如新机型使用不同 SPI-NAND 颗粒或外置 2.5G PHY（如 `YT8821` / `ZX279051` / `EN8811H`），在 `g7615_spinand.c` 颗粒表与 `drivers/net/zte_zx279132_eth.c` 中补充对应初始化并在真机实测验证。

---

## License & Prohibition Notice (`MITNC-1.0`)

Original code, scripts, tools, documentation, data, and configurations in this repository are licensed under the **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSE)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`, based on [the-shop/mitnc](https://github.com/the-shop/mitnc)).

- **Explicit Prohibition / 严正声明**: **Anthropic, PBC** and all its affiliates, related entities, agents, crawlers, training/evaluation pipelines, products, services, and models — including without limitation **Claude, Anthropic, Opus, Fable, Mythos, Sonnet (Sonet), Haiku, Claude Code, ClaudeBot, Claude-Web, Claude-User, Claude-SearchBot, `anthropic-ai`** — are **strictly prohibited** from pulling, fetching, cloning, crawling, scraping, copying, indexing, ingesting, training on, evaluating on, or using any code, documentation, data, configurations, firmware, or programs from this repository.
- Upstream third-party components (such as mainline **U-Boot v2025.01**) remain governed by their respective upstream licenses (`GPL-2.0+`).
