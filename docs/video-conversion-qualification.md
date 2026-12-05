# Video conversion: hardware qualification (FL-1761)

Desktop video conversion makes ordinary playback copies with the pinned jellyfin-ffmpeg, in software
only (`libx264`). Hardware encoders (`*_nvenc`, `*_qsv`, `*_videotoolbox`, ...) are refused by
`transcode_args::validate`, so every computer uses its processor. A computer whose run below fails
must not be advertised for conversion until it is fixed.

## Status

| Hardware | Result |
| --- | --- |
| Apple Silicon (macOS) | Passed, 2026-11-23 |
| Windows x64 | Passed, 2026-11-23 |
| NVIDIA RTX 3060 (`h264_nvenc`, `hevc_nvenc`) | Encoded, evidence only: not used by v1 |
| Intel Mac (x86_64) | Not run |
| Windows or Linux on an Intel processor | Not run |
| Linux x64 | Not run |

## 1. The encoder test, on each computer

Needs: stable Rust, the Tauri build prerequisites for that platform, a `frameleaf-app` checkout with `pnpm install`
done, and the pinned FFmpeg.

The pinned FFmpeg is the `media-tools` folder an installed Frameleaf Desktop downloaded with its AI
runtime. Find it with `find ~ -type d -name media-tools 2>/dev/null` (Mac, Linux) or
`Get-ChildItem $env:LOCALAPPDATA -Recurse -Directory -Filter media-tools` (Windows). Or use the
jellyfin-ffmpeg `8.1.3-1` portable release for that platform.

```bash
tools/qualify_video_conversion.sh <media-tools folder> <frameleaf-app checkout>
```

On Windows run it from Git Bash. The script writes the commands the server sends a desktop
(`server/src/utils/desktop-transcode-commands.spec.ts`), runs the ignored Rust test
`the_pinned_ffmpeg_runs_the_servers_commands_and_keeps_to_its_whitelists` against them (one pass,
capped, two pass and HDR tone map, from an ordinary and a non-ASCII job path), then prints a
`PASSED` line with the OS and processor, and a line with the FFmpeg version. Paste both lines into the Jira issue and
update the table above.

## 2. End to end, once per platform

1. Install Frameleaf Desktop 1.3.3 or newer and pair it with a test server on 1.3.0 or newer.
2. In **Settings → Computers & background work → Computers**, under **Whose photos each computer
   works on**, find the computer by name and turn on **Playback copies of videos**.
3. Upload a 1080p phone video. In **Computers**, check the computer shows the file and its progress.
4. When it finishes, play the video on the web and on a phone. The job log on the server shows the
   copy was made on that computer, not by the server.
5. Turn the switch off during a second conversion. The computer stops at its next check-in and the
   server makes that copy itself.
6. Move a video to Locked. It is never offered to the computer.
