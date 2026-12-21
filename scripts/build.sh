#!/usr/bin/env bash
# Syzygy Open Boot Standard (SOBS v1.0) — One-Command Reproducible Build
#
# Produces BOTH official deliverables directly from open-source code:
#   1) out/m619-universal-open-lan113-uimg-<STAMP>.bin  (256 KiB Web UI online-upgrade uImage)
#   2) out/g7615-install-uboot-<STAMP>                  (static ARM64 root-shell one-command installer)
#
# Environment overrides:
#   UBOOT_SRC=/path/to/u-boot-v2025.01   Reuse an existing clean U-Boot v2025.01 checkout (offline mode)
#   UBOOT_REPO=https://...               Custom upstream U-Boot git mirror
#   JOBS=4                               Parallel make jobs (default: min(nproc, 4))
#   STAMP=YYYYMMDD                       Release date stamp (default: system date +%Y%m%d)
#   SKIP_TESTS=1                         Skip host unit tests & zero-wear simulator
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAMP="${STAMP:-$(date +%Y%m%d)}"
NCPU="$(nproc 2>/dev/null || echo 4)"
JOBS="${JOBS:-$(( NCPU < 4 ? NCPU : 4 ))}"
CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"
UBOOT_TAG="v2025.01"
UBOOT_REPO="${UBOOT_REPO:-https://source.denx.de/u-boot/u-boot.git}"
WORK_SRC="${ROOT}/build/u-boot-src"
WORK_BLD="${ROOT}/build/u-boot-out"
OUT="${ROOT}/out"

for tool in "${CROSS_COMPILE}gcc" mkimage dtc bison flex python3 patch; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "FATAL: missing required build tool: $tool" >&2
    exit 1
  }
done

mkdir -p "${ROOT}/build" "$OUT"

echo "=== [1/6] Preparing clean mainline U-Boot ${UBOOT_TAG} source tree ==="
if [ -n "${UBOOT_SRC:-}" ]; then
  echo "Using UBOOT_SRC=${UBOOT_SRC} -> syncing clean working copy into ${WORK_SRC}"
  rm -rf "$WORK_SRC"
  if [ -d "${UBOOT_SRC}/.git" ]; then
    git clone --no-hardlinks --branch "$UBOOT_TAG" --single-branch "$UBOOT_SRC" "$WORK_SRC" 2>/dev/null \
      || git clone --no-hardlinks "$UBOOT_SRC" "$WORK_SRC"
    git -C "$WORK_SRC" checkout -f "$UBOOT_TAG" 2>/dev/null || git -C "$WORK_SRC" checkout -f HEAD
    git -C "$WORK_SRC" clean -fdx
  else
    cp -a "$UBOOT_SRC" "$WORK_SRC"
  fi
elif [ ! -d "${WORK_SRC}/.git" ]; then
  echo "Cloning upstream U-Boot ${UBOOT_TAG} from ${UBOOT_REPO}..."
  git clone --depth 1 --branch "$UBOOT_TAG" "$UBOOT_REPO" "$WORK_SRC"
else
  echo "Resetting cached ${WORK_SRC} to clean ${UBOOT_TAG}..."
  git -C "$WORK_SRC" reset --hard HEAD
  git -C "$WORK_SRC" clean -fdx
fi

echo "=== [2/6] Applying 27-line upstream hook patch & Syzygy board overlay ==="
patch -d "$WORK_SRC" -p1 < "${ROOT}/uboot-overlay/patches/0001-zte-zx279132-kconfig-makefile.patch"
cp -a "${ROOT}/uboot-overlay/arch/." "${WORK_SRC}/arch/"
cp -a "${ROOT}/uboot-overlay/board/." "${WORK_SRC}/board/"
cp -a "${ROOT}/uboot-overlay/configs/." "${WORK_SRC}/configs/"
cp -a "${ROOT}/uboot-overlay/drivers/." "${WORK_SRC}/drivers/"
cp -a "${ROOT}/uboot-overlay/include/." "${WORK_SRC}/include/"

echo "=== [3/6] Generating deterministic gzip -9 Web Recovery UI header ==="
WEB_GZ_H="${WORK_SRC}/board/zte/zx279132_g7615/g7615_web_gz.h"
python3 "${ROOT}/scripts/gen_web_gz.py" "${ROOT}/web/index.html" "$WEB_GZ_H"

echo "=== [4/6] Building mainline U-Boot 2025.01 (M6.19-OPEN, -j${JOBS}) ==="
rm -rf "$WORK_BLD"
mkdir -p "$WORK_BLD"
make -C "$WORK_SRC" O="$WORK_BLD" CROSS_COMPILE="$CROSS_COMPILE" zte_g7615_v1_defconfig
make -C "$WORK_SRC" O="$WORK_BLD" CROSS_COMPILE="$CROSS_COMPILE" -j"$JOBS" u-boot.bin

cp "${WORK_BLD}/u-boot.bin" "${OUT}/m619-raw.bin"
mkimage -A arm64 -O u-boot -T standalone -C none -a 0x81000000 -e 0x81000000 \
  -n 'G7615-M6.19-OPEN' -d "${OUT}/m619-raw.bin" "${OUT}/m619-unpadded.uimg"

SZ="$(stat -c %s "${OUT}/m619-unpadded.uimg")"
FREE="$((262144 - SZ))"
echo "=== M6.19-OPEN SIZE: ${SZ} B / 262144 B (HEADROOM: ${FREE} B) ==="
if [ "$SZ" -gt 262144 ]; then
  echo "FATAL: uImage exceeds 256 KiB slot limit (${SZ} > 262144)!" >&2
  exit 1
fi

UIMG_DATED="${OUT}/m619-universal-open-lan113-uimg-${STAMP}.bin"
UIMG_LATEST="${OUT}/m619-universal-open-lan113-uimg.bin"
dd if=/dev/zero bs=262144 count=1 2>/dev/null | tr '\000' '\377' > "$UIMG_LATEST"
dd if="${OUT}/m619-unpadded.uimg" of="$UIMG_LATEST" conv=notrunc 2>/dev/null
cp "$UIMG_LATEST" "$UIMG_DATED"

echo "=== [5/6] Building static ARM64 one-command root-shell installer ==="
INST_DATED="${OUT}/g7615-install-uboot-${STAMP}"
INST_LATEST="${OUT}/g7615-install-uboot"
CROSS_COMPILE="$CROSS_COMPILE" "${ROOT}/installer/build-installer.sh" "$UIMG_LATEST" "$INST_LATEST"
cp "$INST_LATEST" "$INST_DATED"

if [ "${SKIP_TESTS:-0}" -ne 1 ]; then
  echo "=== [6/6] Running host verification & zero-wear cfg pool simulator ==="
  python3 "${ROOT}/tests/test_m619_host.py" "$WEB_GZ_H" "$UIMG_LATEST" "${ROOT}/tests/test_m618_cfg_pool.c"
fi

(
  cd "$OUT"
  sha256sum \
    "$(basename "$UIMG_DATED")" \
    "$(basename "$INST_DATED")" \
    > SHA256SUMS
)
echo "=== BUILD COMPLETE: ${OUT} ==="
cat "${OUT}/SHA256SUMS"
