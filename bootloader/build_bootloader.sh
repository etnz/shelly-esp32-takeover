#!/usr/bin/env bash
set -euo pipefail

# Build a standard, rollback-enabled ESP-IDF 2nd-stage bootloader for a given
# MCU and flash size (e.g., `./bootloader/build_bootloader.sh esp32c6 8mb`).
#
# Discovery order for ESP-IDF:
#   1. `idf.py` already in PATH
#   2. Local Espressif Installation Manager activation script (~/.espressif/tools/activate_idf_*.sh)
#   3. Docker fallback (`espressif/idf:v5.4`, override via IDF_IMAGE)
#
# Output: bootloader/out/bootloader-<chip>-<flash_size>.bin

CHIP="${1:-esp32c6}"
FLASH_SIZE="${2:-8mb}"
IDF_IMAGE="${IDF_IMAGE:-espressif/idf:v5.4}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
OUT_BIN="${OUT_DIR}/bootloader-${CHIP}-${FLASH_SIZE}.bin"

case "${CHIP}" in
    esp32|esp32c3|esp32c6) ;;
    *)
        echo "Error: unsupported chip '${CHIP}'. Supported: esp32, esp32c3, esp32c6." >&2
        exit 1
        ;;
esac

case "${FLASH_SIZE}" in
    4mb) FLASH_CFG="CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y" ;;
    8mb) FLASH_CFG="CONFIG_ESPTOOLPY_FLASHSIZE_8MB=y" ;;
    16mb) FLASH_CFG="CONFIG_ESPTOOLPY_FLASHSIZE_16MB=y" ;;
    *)
        echo "Error: unsupported flash size '${FLASH_SIZE}'. Supported: 4mb, 8mb, 16mb." >&2
        exit 1
        ;;
esac

mkdir -p "${OUT_DIR}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

cat > "${TMPDIR}/CMakeLists.txt" <<'EOF'
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(standard_ota_bootloader)
EOF

mkdir -p "${TMPDIR}/main"
cat > "${TMPDIR}/main/CMakeLists.txt" <<'EOF'
idf_component_register(SRCS "stub.c" INCLUDE_DIRS ".")
EOF
cat > "${TMPDIR}/main/stub.c" <<'EOF'
void app_main(void) {}
EOF

cp "${SCRIPT_DIR}/sdkconfig.defaults" "${TMPDIR}/sdkconfig.defaults"
printf '\n%s\n' "${FLASH_CFG}" >> "${TMPDIR}/sdkconfig.defaults"

# Try activating a local Espressif Installation Manager environment if idf.py is not yet in PATH.
if ! command -v idf.py >/dev/null 2>&1; then
    for activate in "${HOME}"/.espressif/tools/activate_idf_*.sh; do
        if [[ -f "${activate}" ]]; then
            echo "Activating local ESP-IDF via ${activate}..."
            ORIG_PATH="${PATH}"
            while IFS='=' read -r key val; do
                [[ -z "${key}" ]] && continue
                if [[ "${key}" == "PATH" ]]; then
                    export PATH="${val}:${ORIG_PATH}"
                elif [[ "${key}" != "SYSTEM_PATH" ]]; then
                    export "${key}=${val}"
                fi
            done < <(bash "${activate}" -e)
            if [[ -n "${IDF_PATH:-}" && -x "${IDF_PATH}/tools/idf.py" ]]; then
                export PATH="${IDF_PATH}/tools:${PATH}"
            fi
            break
        fi
    done
fi

if command -v idf.py >/dev/null 2>&1; then
    echo "Building rollback-enabled bootloader for ${CHIP} (${FLASH_SIZE}) using local idf.py..."
    (cd "${TMPDIR}" && idf.py set-target "${CHIP}" && idf.py bootloader)
elif command -v docker >/dev/null 2>&1; then
    echo "Building rollback-enabled bootloader for ${CHIP} (${FLASH_SIZE}) using Docker (${IDF_IMAGE})..."
    docker run --rm \
        -v "${TMPDIR}:/project" \
        -w /project \
        "${IDF_IMAGE}" \
        bash -c "idf.py set-target ${CHIP} && idf.py bootloader"
else
    echo "Error: neither local idf.py nor docker was found." >&2
    exit 1
fi

cp "${TMPDIR}/build/bootloader/bootloader.bin" "${OUT_BIN}"
echo "Built rollback-enabled bootloader: ${OUT_BIN} ($(wc -c < "${OUT_BIN}") bytes)"
