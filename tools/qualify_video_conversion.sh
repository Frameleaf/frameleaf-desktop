#!/usr/bin/env bash
# FL-1761: qualify desktop video conversion on this computer's hardware.
# Usage: tools/qualify_video_conversion.sh <folder with the pinned ffmpeg and ffprobe> <frameleaf-app checkout>
# See docs/video-conversion-qualification.md. Prints a summary to paste into FL-1761's follow-up.
set -euo pipefail

ffmpeg_dir=${1:?folder holding the pinned ffmpeg and ffprobe}
app=${2:?path to a frameleaf-app checkout with its dependencies installed}
desktop=$(cd "$(dirname "$0")/.." && pwd)
suffix=""
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) suffix=".exe" ;; esac

media=$(mktemp -d)
trap 'rm -rf "$media"' EXIT
cp "$ffmpeg_dir/ffmpeg$suffix" "$ffmpeg_dir/ffprobe$suffix" "$media/"

# The exact commands the server sends a desktop.
(cd "$app/server" && FRAMELEAF_PINNED_MEDIA="$media" pnpm exec vitest run --config test/vitest.config.mjs \
  src/utils/desktop-transcode-commands.spec.ts)
test -s "$media/commands.json"
test -s "$media/hardware-commands.json"

FRAMELEAF_PINNED_MEDIA="$media" cargo test --manifest-path "$desktop/src-tauri/Cargo.toml" --lib \
  the_pinned_ffmpeg_runs_the_servers_commands_and_keeps_to_its_whitelists -- --ignored

# The hardware encoders named in FRAMELEAF_HARDWARE_ENCODERS, or VideoToolbox on a Mac.
FRAMELEAF_PINNED_MEDIA="$media" cargo test --manifest-path "$desktop/src-tauri/Cargo.toml" --lib \
  the_hardware_encoders_here_run_the_servers_commands_and_follow_the_quality -- --ignored --nocapture

case "$(uname -s)" in
  Darwin) cpu=$(sysctl -n machdep.cpu.brand_string) ;;
  Linux) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- || echo unknown) ;;
  *) cpu=$(powershell -NoProfile -Command '(Get-CimInstance Win32_Processor).Name' 2>/dev/null || echo unknown) ;;
esac
echo
echo "PASSED: desktop video conversion on $(uname -sm), CPU:${cpu}"
echo "FFmpeg: $("$media/ffmpeg$suffix" -hide_banner -version | head -1)"
