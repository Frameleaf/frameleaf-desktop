# Video conversion: hardware qualification (FL-1761)

Desktop video conversion makes ordinary playback copies with the pinned jellyfin-ffmpeg. A computer
that reported a hardware encoder for the planned codec is sent a command written for that encoder
(`server/src/utils/desktop-hardware-encode.ts`), with the software command beside it. Any other
computer is sent the software command (`libx264`, `libx265`, ...). A picture that is copied as it is
is never encoded again.

- `transcode_args::validate_split` here and `desktopTranscodeCommandAllowed` on the server accept the
  same list of options. A hardware encoder must have its own presets and quality: a software command
  with a hardware encoder's name in it, as servers up to 1.3.21 sent, is handed back before anything
  is downloaded, and the server answers with software.
- When the hardware encoder fails, the software command runs on the file already downloaded, and this
  computer uses software for the next five minutes. An older server sends no software command, so the
  video is handed back to it.
- The person's quality setting (CRF) becomes the encoder's own: `-cq` for NVENC, `-global_quality` for
  QSV, `-qp` for VAAPI and AMF, `-q:v` (111 minus twice the CRF) for VideoToolbox on Apple Silicon. An
  encoder that takes only a bitrate here (VideoToolbox on an Intel Mac, AV1 on VAAPI and AMF, and
  VideoToolbox, VAAPI and AMF with a bitrate limit) gets one worked out from the CRF and the size of the picture.

A computer whose run below fails must not be advertised for conversion until it is fixed.

## Status

| Hardware | Software commands | Hardware commands |
| --- | --- | --- |
| Apple Silicon (macOS) | Passed, 2026-11-23 | The server's H.264 and HEVC commands encoded on an M2 Max, 2026-12-19; see below. Script not yet passed as a whole |
| Windows x64 | Passed, 2026-11-23 | Not run |
| NVIDIA (`*_nvenc`) | - | Not run. An RTX 3060 encoded H.264 and HEVC in an earlier test, not with these commands |
| Intel Quick Sync (`*_qsv`) | - | Not run |
| AMD AMF (`*_amf`) | - | Not run |
| VAAPI on Linux (`*_vaapi`) | - | Not run |
| Intel Mac (x86_64) | Not run | Not run |
| Windows or Linux on an Intel processor | Not run | Not run |
| Linux x64 | Not run | Not run |

VideoToolbox on the M2 Max, 6 seconds of a 1080p clip made 720p, in bytes at CRF 20 and CRF 34: H.264
1,819,964 and 77,107; HEVC 541,993 and 60,439; with a 20M limit, H.264 5,804,867 and 1,133,176. The
Intel Mac commands (bitrate only) also encoded there, but no Intel Mac has run them.

VAAPI uses `/dev/dri/renderD128`. A computer whose encoder is on another card falls back to software.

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
capped, two pass and HDR tone map, from an ordinary and a non-ASCII job path), then runs
`the_hardware_encoders_here_run_the_servers_commands_and_follow_the_quality`: each hardware encoder at
CRF 20 and 34, with and without a bitrate limit, where the better quality must give a clearly larger
file. A Mac tests VideoToolbox. Elsewhere name the encoders this computer has, for example
`FRAMELEAF_HARDWARE_ENCODERS=h264_nvenc,hevc_nvenc`; without it none are tested. The script then prints a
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
