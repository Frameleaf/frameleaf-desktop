#!/usr/bin/env bash
set -euo pipefail
[[ "$(uname -s)" == Linux ]]
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
shopt -s nullglob
debs=(src-tauri/target/release/bundle/deb/*.deb)
images=(src-tauri/target/release/bundle/appimage/*.AppImage)
if [[ ${#debs[@]} != 1 || ${#images[@]} != 1 ]]; then
  echo 'Missing or ambiguous Linux installers' >&2
  exit 1
fi
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
dpkg-deb --extract "${debs[0]}" "$scratch/deb"
# The runtime extractor forces directories to 0700; unsquashfs restores stored modes.
offset=$("${images[0]}" --appimage-offset)
[[ "$offset" =~ ^[1-9][0-9]*$ ]]
unsquashfs -strict-errors -no-progress -processors 1 -offset "$offset" \
  -dest "$scratch/squashfs-root" "${images[0]}" usr/share/Frameleaf/native-runtime
for prefix in "$scratch/deb" "$scratch/squashfs-root"; do
  echo "Verifying installed runtime in ${prefix##*/}"
  node --input-type=module -e '
    import { packageConfiguration } from "./tools/package_desktop.mjs";
    await packageConfiguration(process.argv[1]);
  ' "$prefix/usr/share/Frameleaf/native-runtime"
  python3 - "$prefix/usr/share/Frameleaf/native-runtime" <<'PYTHON'
import json
import stat
import sys
from pathlib import Path
root = Path(sys.argv[1])
executables = {root / 'payload' / json.loads((root / 'manifest.json').read_text())['python']}
studio = root / 'studio-renderer'
if studio.is_dir():
    points = json.loads((studio / 'manifest.json').read_text())['entryPoints']
    executables |= {studio / 'payload' / name for point, name in points.items() if point != 'worker'}
for path in [root, *root.rglob('*')]:
    mode = path.stat().st_mode
    required = 0o555 if stat.S_ISDIR(mode) or path in executables else 0o444
    if mode & required != required or mode & 0o022:
        relative = path.relative_to(root).as_posix()
        raise SystemExit(f'Installed runtime mode invalid: {relative} has {stat.S_IMODE(mode):04o}, requires {required:04o}, forbids group/world writes')
PYTHON
done
