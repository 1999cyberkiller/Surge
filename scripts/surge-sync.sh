#!/bin/bash
# iCloud -> GitHub 单向脱敏快照。预演和诊断不写 Profiles、Git 或 iCloud。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
command -v python3 >/dev/null 2>&1 || {
  printf '%s\n' '需要 Python 3.8+（请先安装，后台任务也需能找到 python3）' >&2
  exit 1
}
exec python3 -B "$SCRIPT_DIR/surge_sync.py" "$@"
