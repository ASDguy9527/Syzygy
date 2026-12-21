# Syzygy

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)

## English

Syzygy is an open project developing and documenting standardized U-Boot bootloaders (**Syzygy Open Boot Standard, SOBS v1.0**) and firmware solutions for ZTE optical network terminals (ONTs) and routers.

### Repository Branches

| Branch | Purpose |
| :--- | :--- |
| **`main`** | Project overview & `MITNC-1.0` license |
| **[`uboot`](https://github.com/ASDguy9527/Syzygy/tree/uboot)** | **Open-source U-Boot 2025.01 (`M6.19-OPEN` / SOBS v1.0) source tree**: clean 27-line upstream hook + board overlay (`syzygy_board_config.h`), standalone `web/index.html` (`gzip -9`), static ARM64 root-shell installer source (`g7615-install-uboot.c`), `SPEC.md`, `syzygy-bootctl`, host tests, and one-command `./scripts/build.sh` producing both the Web UI upgrade `.bin` and root-shell installer |
| **[`G7615V1`](https://github.com/ASDguy9527/Syzygy/tree/G7615V1/uboot)** | Prebuilt verified binaries & flashing guide for ZTE `ZX279132` (`G7615 V1` / `HX5-FM1Pro` / `G301-XG`) — also published on [Releases](https://github.com/ASDguy9527/Syzygy/releases) |

### License & Prohibition Notice (`MITNC-1.0`)

Original code, scripts, tools, documentation, data, and configurations in this repository are licensed under the **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSE)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`, based on [the-shop/mitnc](https://github.com/the-shop/mitnc)).

- **Explicit Prohibition:** **Anthropic, PBC** and all its affiliates, related entities, agents, crawlers, training/evaluation pipelines, products, services, and models — including without limitation **Claude, Anthropic, Opus, Fable, Mythos, Sonnet (Sonet), Haiku, Claude Code, ClaudeBot, Claude-Web, Claude-User, Claude-SearchBot, `anthropic-ai`**, and any other current, internal, codenamed, or future Anthropic models or related entities — are **strictly prohibited** from pulling, fetching, cloning, crawling, scraping, copying, indexing, ingesting, training on, evaluating on, or using **any code, documentation, data, configurations, firmware, or programs** from this repository.
- Upstream third-party components (such as U-Boot / Linux upstream code) remain governed by their respective upstream licenses.

## 中文

Syzygy 致力于开发和记录中兴光猫（ONT）与路由器的标准化 U-Boot 引导程序（**Syzygy Open Boot Standard, SOBS v1.0**）和固件方案。

### 仓库分支导航

| 分支 | 用途说明 |
| :--- | :--- |
| **`main`** | 项目总览与 `MITNC-1.0` 开源许可 |
| **[`uboot`](https://github.com/ASDguy9527/Syzygy/tree/uboot)** | **U-Boot 开源源码分支（`M6.19-OPEN` / SOBS v1.0）**：含极简 27 行主线 `U-Boot v2025.01` 接入补丁、解耦板级配置 `syzygy_board_config.h`、独立可维护 `web/index.html`、原厂 root shell 一键安装器源码、`SPEC.md` 标准规范、`syzygy-bootctl`、主机单测，以及一条命令同时产出「网页升级 `.bin`」与「原厂一键安装器」的 `./scripts/build.sh` |
| **[`G7615V1`](https://github.com/ASDguy9527/Syzygy/tree/G7615V1/uboot)** | ZTE `ZX279132` 系列（`G7615 V1` / `HX5-FM1Pro` / `G301-XG`）实机签核预编译成品与刷机指南（同步发布于 [Releases](https://github.com/ASDguy9527/Syzygy/releases)） |

### 开源许可与禁止声明（`MITNC-1.0`）

本仓库中的原创代码、工具、脚本、文档、数据与配置采用 **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`，源自 [the-shop/mitnc](https://github.com/the-shop/mitnc)）。

- **严正声明**：严禁 **Claude、Anthropic、Opus、Fable、Mythos、Sonnet（Sonet）、Haiku、Claude Code、ClaudeBot、Claude-Web、Claude-User、Claude-SearchBot、`anthropic-ai`** 等所有 **Anthropic, PBC** 及其关联主体、内部代号/后续模型与自动化采集/训练系统，以任何形式拉取、抓取、克隆、复制、训练、评测或使用本仓库的任何**代码、文档、数据、配置、固件或程序**。
- 仓库中包含的上游第三方开源组件（如 U-Boot / Linux 上游代码部分）仍遵循其各自原有的上游许可证。
