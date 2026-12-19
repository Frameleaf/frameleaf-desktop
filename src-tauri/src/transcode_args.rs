//! FL-1760: the FFmpeg options a server may ask a desktop to run. They are untrusted, so each flag
//! and the shape of its value is listed here, from what the server's `utils/media.ts` emits for a
//! software encode and `utils/desktop-hardware-encode.ts` for this computer's own encoder. Anything
//! else refuses the whole command. The server checks the same list (`utils/desktop-transcode.ts`)
//! before sending: change both together. Paths are only ever chosen here.
use std::{collections::BTreeSet, ffi::OsString, path::Path};

const MAX_OPTIONS: usize = 96;
/// Containers the library accepts as video. Leaving out `hls`, `concat`, `image2` and the like
/// matters: those read other files named inside the input, whatever the protocol list says.
const INPUT_FORMATS: &str = "mov,matroska,webm,avi,asf,flv,mpegts,mpeg,mpegvideo,m4v,h264,hevc,vc1,ivf,mjpeg,dv,gxf,mxf,nut,ogg,rm,wtv,yuv4mpegpipe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pass {
    Only,
    First,
    Second,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Mp4,
    Mov,
    Webm,
    Jpg,
}

impl OutputFormat {
    pub(crate) fn from_studio(value: Option<&str>, kind: &str) -> Result<Self, String> {
        if kind == "studio_preview" {
            return Ok(Self::Jpg);
        }
        match value.unwrap_or("mp4") {
            "mp4" => Ok(Self::Mp4),
            "mov" | "quicktime" => Ok(Self::Mov),
            "webm" => Ok(Self::Webm),
            _ => Err("render_settings_invalid".into()),
        }
    }

    pub(crate) fn extension(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Mov => "mov",
            Self::Webm => "webm",
            Self::Jpg => "jpg",
        }
    }

    pub(crate) fn ffmpeg_muxer(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Mov => "mov",
            Self::Webm => "webm",
            Self::Jpg => "mjpeg",
        }
    }

    pub(crate) fn content_type(self) -> &'static str {
        match self {
            Self::Mp4 => "video/mp4",
            Self::Mov => "video/quicktime",
            Self::Webm => "video/webm",
            Self::Jpg => "image/jpeg",
        }
    }
}

fn number(value: &str, low: u32, high: u32) -> bool {
    !value.is_empty()
        && value.len() <= 7
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
        && value
            .parse::<u32>()
            .is_ok_and(|n| (low..=high).contains(&n))
}
/// `2000k`, or the `690.5k` that half of an odd target comes to.
fn bitrate(value: &str) -> bool {
    let digits = value.strip_suffix(['k', 'K', 'm', 'M']).unwrap_or(value);
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, "0"));
    number(whole, 0, 9_999_999)
        && !fraction.is_empty()
        && fraction.len() <= 3
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
}
fn stream(value: &str) -> bool {
    value
        .strip_prefix("0:")
        .is_some_and(|index| number(index, 0, 1024))
}
fn scale(value: &str) -> bool {
    let Some((width, height)) = value.split_once(':') else {
        return false;
    };
    let side = |text: &str| number(text, 2, 16384);
    (width == "-2" && side(height)) || (height == "-2" && side(width))
}
fn tone_map(value: &str) -> bool {
    ["hable", "mobius", "reinhard"].iter().any(|curve| {
        value
            == format!(
                "tonemap={curve}:desat=0:p=bt709:t=bt709:m=bt709:r=pc:peak=100:format=yuv420p"
            )
    })
}
fn valid_vaapi_device(value: &str) -> bool {
    value.strip_prefix("/dev/dri/renderD").is_some_and(|rest| {
        rest.len() == 3
            && rest.bytes().all(|b| b.is_ascii_digit())
            && rest.parse::<u16>().is_ok_and(|n| (120..=199).contains(&n))
    })
}

fn safe_vaapi_scale(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'=' | b'-'))
}

/// Only `scale`, `format`, `hwupload`, `scale_vaapi`, and `tonemapx`, each once. None can name a file.
fn filters(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut seen = BTreeSet::new();
    value.split(',').all(|filter| {
        if filter == "hwupload" {
            return seen.insert("hwupload");
        }
        let Some((name, options)) = filter.split_once('=') else {
            return false;
        };
        seen.insert(name)
            && match name {
                "scale" => scale(options),
                "format" => matches!(options, "yuv420p" | "nv12" | "p010"),
                "scale_vaapi" => safe_vaapi_scale(options),
                "tonemapx" => tone_map(options),
                _ => false,
            }
    })
}
fn params(value: &str, allowed: impl Fn(&str, &str) -> bool) -> bool {
    let mut seen = BTreeSet::new();
    value.split(':').all(|pair| {
        pair.split_once('=')
            .is_some_and(|(key, item)| seen.insert(key) && allowed(key, item))
    })
}
fn option<'a>(options: &'a [String], flag: &str) -> Option<&'a str> {
    let mut pairs = options.as_chunks::<2>().0.iter();
    pairs
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}
fn hardware_family(output_options: &[String]) -> Option<&str> {
    let (_, family) = option(output_options, "-c:v")?.split_once('_')?;
    ["videotoolbox", "nvenc", "qsv", "vaapi", "amf"]
        .contains(&family)
        .then_some(family)
}
pub(crate) fn is_hardware_encoder_args(output_options: &[String]) -> bool {
    hardware_family(output_options).is_some()
}

/// FD-106: a hardware encoder must be given its own preset names and a quality or bitrate of its
/// own. Servers before 1.3.22 put its name in a software command, which makes it fail, or ignore
/// the quality the person chose: that is refused before the original is downloaded.
fn hardware_options_fit(input: &[String], output: &[String]) -> bool {
    let Some(family) = hardware_family(output) else {
        return true;
    };
    let has = |flags: &[&str]| flags.iter().any(|flag| option(output, flag).is_some());
    if has(&["-crf", "-x264-params", "-x265-params", "-svtav1-params"]) {
        return false;
    }
    let preset = option(output, "-preset");
    match family {
        "nvenc" => preset.is_none_or(|name| name.starts_with('p')) && has(&["-cq", "-qp", "-b:v"]),
        "qsv" => {
            preset.is_none_or(|name| {
                name.bytes().all(|byte| byte.is_ascii_alphabetic())
                    && !["superfast", "ultrafast"].contains(&name)
            }) && has(&["-global_quality", "-q:v", "-b:v"])
        }
        "videotoolbox" => preset.is_none() && has(&["-q:v", "-b:v"]),
        "vaapi" => {
            preset.is_none()
                && has(&["-qp", "-b:v"])
                && option(input, "-vaapi_device").is_some()
                && option(output, "-vf")
                    .is_some_and(|chain| chain.split(',').any(|filter| filter == "hwupload"))
        }
        _ => preset.is_none() && has(&["-qp_i", "-b:v"]),
    }
}

fn input_value_allowed(flag: &str, value: &str) -> Option<bool> {
    Some(match flag {
        "-hwaccel" => matches!(
            value,
            "cuda" | "qsv" | "videotoolbox" | "vaapi" | "d3d11va" | "dxva2" | "auto"
        ),
        "-hwaccel_output_format" => {
            matches!(
                value,
                "cuda" | "qsv" | "vaapi" | "videotoolbox_vld" | "nv12" | "p010"
            )
        }
        "-vaapi_device" => valid_vaapi_device(value),
        _ => return None,
    })
}

fn value_allowed(flag: &str, value: &str) -> Option<bool> {
    Some(match flag {
        "-c:v" => [
            "libx264",
            "libx265",
            "vp9",
            "libsvtav1",
            "copy",
            "h264_videotoolbox",
            "hevc_videotoolbox",
            "h264_nvenc",
            "hevc_nvenc",
            "av1_nvenc",
            "h264_qsv",
            "hevc_qsv",
            "av1_qsv",
            "h264_vaapi",
            "hevc_vaapi",
            "av1_vaapi",
            "h264_amf",
            "hevc_amf",
            "av1_amf",
        ]
        .contains(&value),
        "-c:a" => ["aac", "libopus", "mp3", "pcm_s16le", "copy"].contains(&value),
        "-map" => stream(value),
        "-map_metadata" => value == "-1",
        "-ac" => number(value, 1, 8),
        "-bf" => number(value, 0, 16),
        "-refs" => number(value, 1, 16),
        "-g" | "-keyint_min" => number(value, 1, 100_000),
        "-tag:v" => value == "hvc1",
        "-preset" => {
            [
                "veryslow",
                "slower",
                "slow",
                "medium",
                "fast",
                "faster",
                "veryfast",
                "superfast",
                "ultrafast",
                "p1",
                "p2",
                "p3",
                "p4",
                "p5",
                "p6",
                "p7",
            ]
            .contains(&value)
                || number(value, 4, 12)
        }
        "-tune" => ["hq", "ll", "ull"].contains(&value),
        "-rc" => ["vbr", "cbr", "constqp", "cqp", "vbr_peak"].contains(&value),
        "-rc_mode" => ["CQP", "CBR", "VBR"].contains(&value),
        "-quality" => ["speed", "balanced", "quality"].contains(&value),
        "-profile:v" => ["main", "high", "main10"].contains(&value),
        "-pix_fmt" => ["yuv420p", "nv12", "p010le"].contains(&value),
        "-allow_sw" | "-realtime" | "-look_ahead" | "-spatial-aq" | "-temporal-aq" => {
            matches!(value, "0" | "1")
        }
        "-cq" => number(value, 0, 51),
        "-qp" | "-qp_i" | "-qp_p" => number(value, 0, 52),
        "-global_quality" => number(value, 1, 51),
        "-cpu-used" => number(value, 0, 5),
        "-crf" | "-q:v" => number(value, 0, 100),
        "-b:v" | "-minrate" | "-maxrate" | "-bufsize" => bitrate(value),
        "-threads" => number(value, 1, 1024),
        "-row-mt" => value == "1",
        "-sc_threshold:v" => value == "0",
        "-movflags" => value == "faststart",
        "-fps_mode" => value == "passthrough",
        "-v" => value == "verbose",
        "-vf" => filters(value),
        "-x264-params" => value == "frame-threads=1:pools=none",
        "-x265-params" => params(value, |key, item| {
            matches!(
                (key, item),
                ("no-scenecut", "1")
                    | ("no-open-gop", "1")
                    | ("frame-threads", "1")
                    | ("pools", "none")
            )
        }),
        "-svtav1-params" => params(value, |key, item| match key {
            "hierarchical-levels" => item == "3",
            "lookahead" | "enable-tf" => item == "0",
            "lp" => number(item, 1, 1024),
            "mbr" => bitrate(item),
            _ => false,
        }),
        _ => return None,
    })
}

/// Validate input options (strictly whitelisted hwaccel flags) and output options (`SPEC.md` §2.4.B).
pub(crate) fn validate_split(
    input: &[String],
    output: &[String],
) -> Result<(Vec<String>, Vec<String>), String> {
    let refused = || "transcode_options_refused".to_string();
    if input.len() > 12
        || !input.len().is_multiple_of(2)
        || output.len() > MAX_OPTIONS
        || !output.len().is_multiple_of(2)
    {
        return Err(refused());
    }
    let mut seen_input = BTreeSet::new();
    for pair in input.as_chunks::<2>().0 {
        let (flag, value) = (pair[0].as_str(), pair[1].as_str());
        if input_value_allowed(flag, value) != Some(true) || !seen_input.insert(flag) {
            return Err(refused());
        }
    }
    let mut seen = BTreeSet::new();
    let mut maps = 0;
    for pair in output.as_chunks::<2>().0 {
        let (flag, value) = (pair[0].as_str(), pair[1].as_str());
        if value_allowed(flag, value) != Some(true) {
            return Err(refused());
        }
        if flag == "-map" {
            maps += 1;
        } else if !seen.insert(flag) {
            return Err(refused());
        }
    }
    if !(1..=2).contains(&maps)
        || !seen.contains("-c:v")
        || !seen.contains("-c:a")
        || !hardware_options_fit(input, output)
    {
        return Err(refused());
    }
    Ok((input.to_vec(), output.to_vec()))
}

pub(crate) fn validate_split_for_format(
    input: &[String],
    output: &[String],
    format: OutputFormat,
) -> Result<(Vec<String>, Vec<String>), String> {
    let refused = || "transcode_options_refused".to_string();
    if format == OutputFormat::Jpg {
        if input.len() > 12
            || !input.len().is_multiple_of(2)
            || output.len() > MAX_OPTIONS
            || !output.len().is_multiple_of(2)
        {
            return Err(refused());
        }
        let mut seen_input = BTreeSet::new();
        for pair in input.as_chunks::<2>().0 {
            let (flag, value) = (pair[0].as_str(), pair[1].as_str());
            if input_value_allowed(flag, value) != Some(true) || !seen_input.insert(flag) {
                return Err(refused());
            }
        }
        let mut seen = BTreeSet::new();
        let mut maps = 0;
        for pair in output.as_chunks::<2>().0 {
            let (flag, value) = (pair[0].as_str(), pair[1].as_str());
            let allowed = match flag {
                "-c:v" => value == "mjpeg",
                "-frames:v" => value == "1",
                "-q:v" => number(value, 1, 31),
                "-pix_fmt" => matches!(value, "yuvj420p" | "yuvj422p" | "yuvj444p" | "yuv420p"),
                "-vf" => filters(value),
                "-map" => stream(value),
                "-map_metadata" => value == "-1",
                "-fps_mode" => value == "passthrough",
                "-v" => value == "verbose",
                "-threads" => number(value, 1, 1024),
                _ => false,
            };
            if !allowed {
                return Err(refused());
            }
            if flag == "-map" {
                maps += 1;
            } else if !seen.insert(flag) {
                return Err(refused());
            }
        }
        if maps > 1 {
            return Err(refused());
        }
        return Ok((input.to_vec(), output.to_vec()));
    }
    let (validated_in, validated_out) = validate_split(input, output)?;
    for pair in validated_out.as_chunks::<2>().0 {
        let flag = pair[0].as_str();
        if flag == "-movflags" && !matches!(format, OutputFormat::Mp4 | OutputFormat::Mov) {
            return Err(refused());
        }
        if flag == "-tag:v" && !matches!(format, OutputFormat::Mp4 | OutputFormat::Mov) {
            return Err(refused());
        }
    }
    Ok((validated_in, validated_out))
}

/// The server's options, checked.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn validate(input: &[String], output: &[String]) -> Result<Vec<String>, String> {
    validate_split(input, output).map(|(_, out)| out)
}

/// The whole command line. No shell is involved, and only this function names a path.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn ffmpeg_args(
    input: &Path,
    output: &Path,
    pass_log: &Path,
    options: &[String],
    pass: Pass,
) -> Vec<OsString> {
    ffmpeg_args_with_input(input, output, pass_log, &[], options, pass)
}

pub(crate) fn ffmpeg_args_with_input(
    input: &Path,
    output: &Path,
    pass_log: &Path,
    input_options: &[String],
    options: &[String],
    pass: Pass,
) -> Vec<OsString> {
    ffmpeg_args_with_format(
        input,
        output,
        pass_log,
        input_options,
        options,
        pass,
        OutputFormat::Mp4,
    )
}

pub(crate) fn ffmpeg_args_with_format(
    input: &Path,
    output: &Path,
    pass_log: &Path,
    input_options: &[String],
    options: &[String],
    pass: Pass,
    format: OutputFormat,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "-nostdin",
        "-hide_banner",
        "-nostats",
        "-progress",
        "pipe:1",
        "-protocol_whitelist",
        "file,pipe",
        "-format_whitelist",
        INPUT_FORMATS,
    ]
    .map(OsString::from)
    .into();
    args.extend(input_options.iter().map(OsString::from));
    args.push(OsString::from("-i"));
    args.push(input.into());
    for pair in options.as_chunks::<2>().0 {
        if pair[0] == "-movflags" && !matches!(format, OutputFormat::Mp4 | OutputFormat::Mov) {
            continue;
        }
        if pair[0] == "-tag:v" && !matches!(format, OutputFormat::Mp4 | OutputFormat::Mov) {
            continue;
        }
        args.push(OsString::from(&pair[0]));
        args.push(OsString::from(&pair[1]));
    }
    if format == OutputFormat::Jpg {
        if !options
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == "-c:v")
        {
            args.extend(["-c:v", "mjpeg"].map(OsString::from));
        }
        if !options
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == "-frames:v")
        {
            args.extend(["-frames:v", "1"].map(OsString::from));
        }
    }
    let number = match pass {
        Pass::Only => None,
        Pass::First => Some("1"),
        Pass::Second => Some("2"),
    };
    if let Some(number) = number {
        args.extend(["-pass", number, "-passlogfile"].map(OsString::from));
        args.push(pass_log.into());
    }
    if pass == Pass::First {
        args.extend(["-f", "null", "-"].map(OsString::from));
    } else {
        args.extend(["-f", format.ffmpeg_muxer()].map(OsString::from));
        args.push(output.as_os_str().to_owned());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }
    fn base() -> Vec<&'static str> {
        vec![
            "-c:v",
            "libx264",
            "-c:a",
            "aac",
            "-map",
            "0:0",
            "-map_metadata",
            "-1",
            "-map",
            "0:1",
            "-ac",
            "2",
            "-preset",
            "ultrafast",
            "-crf",
            "23",
            "-movflags",
            "faststart",
            "-fps_mode",
            "passthrough",
            "-v",
            "verbose",
        ]
    }
    fn accepted(extra: &[&str]) -> bool {
        let mut options = base();
        options.extend(extra);
        validate(&[], &list(&options)).is_ok()
    }
    fn swap(flag: &str, value: &'static str) -> Vec<String> {
        let mut options = base();
        let at = options.iter().position(|item| *item == flag).unwrap();
        options[at + 1] = value;
        list(&options)
    }

    #[test]
    fn accepts_what_the_server_emits_for_each_software_encoder() {
        assert!(accepted(&[]));
        assert!(accepted(&["-vf", "scale=-2:720,format=yuv420p"]));
        assert!(accepted(&["-vf", "scale=720:-2"]));
        assert!(accepted(&[
            "-vf",
            "scale=-2:1080,tonemapx=tonemap=hable:desat=0:p=bt709:t=bt709:m=bt709:r=pc:peak=100:format=yuv420p"
        ]));
        assert!(accepted(&[
            "-bf",
            "3",
            "-refs",
            "3",
            "-g",
            "250",
            "-keyint_min",
            "250"
        ]));
        assert!(accepted(&[
            "-threads",
            "1",
            "-x264-params",
            "frame-threads=1:pools=none"
        ]));
        assert!(accepted(&["-sc_threshold:v", "0"]));
        assert!(accepted(&["-maxrate", "2000k", "-bufsize", "4000k"]));
        assert!(accepted(&[
            "-b:v", "1380k", "-minrate", "690.5k", "-maxrate", "2000k"
        ]));
        assert!(accepted(&[
            "-tag:v",
            "hvc1",
            "-x265-params",
            "no-scenecut=1:no-open-gop=1:frame-threads=1:pools=none"
        ]));
        assert!(validate(&[], &swap("-c:v", "libx265")).is_ok());
        assert!(validate(&[], &swap("-c:v", "copy")).is_ok());
        assert!(validate(&[], &swap("-c:a", "copy")).is_ok());
        assert!(validate(&[], &swap("-preset", "12")).is_ok());
        let vp9 = list(&[
            "-c:v",
            "vp9",
            "-c:a",
            "libopus",
            "-map",
            "0:0",
            "-map_metadata",
            "-1",
            "-cpu-used",
            "5",
            "-crf",
            "23",
            "-b:v",
            "0k",
            "-row-mt",
            "1",
            "-threads",
            "4",
            "-movflags",
            "faststart",
            "-fps_mode",
            "passthrough",
            "-v",
            "verbose",
        ]);
        assert!(validate(&[], &vp9).is_ok());
        let av1 = list(&[
            "-c:v",
            "libsvtav1",
            "-c:a",
            "aac",
            "-map",
            "0:0",
            "-map_metadata",
            "-1",
            "-preset",
            "12",
            "-crf",
            "30",
            "-svtav1-params",
            "hierarchical-levels=3:lookahead=0:enable-tf=0:lp=2:mbr=2000k",
            "-movflags",
            "faststart",
            "-fps_mode",
            "passthrough",
            "-v",
            "verbose",
        ]);
        assert!(validate(&[], &av1).is_ok());
    }

    #[test]
    fn refuses_flags_that_reach_outside_the_job() {
        for flag in [
            "-i",
            "-filter_complex",
            "-lavfi",
            "-f",
            "-filter:v",
            "-af",
            "-attach",
            "-dump_attachment",
            "-passlogfile",
            "-pass",
            "-vstats_file",
            "-progress",
            "-report",
            "-protocol_whitelist",
            "-safe",
            "-y",
            "-init_hw_device",
            "-hwaccel",
            "-bsf:v",
            "/tmp/out.mp4",
        ] {
            assert!(!accepted(&[flag, "1"]), "{flag}");
        }
        assert!(validate(&list(&["-i", "/etc/passwd"]), &list(&base())).is_err());
        assert!(validate(&list(&["-threads", "1"]), &list(&base())).is_err());
    }

    #[test]
    fn refuses_paths_urls_and_protocols_as_values() {
        for value in [
            "/etc/passwd",
            "../secret",
            "C:\\Windows\\win.ini",
            "file:/etc/passwd",
            "http://example.test/a",
            "https://example.test/a",
            "concat:a|b",
            "pipe:1",
            "data:text/plain,x",
            "subfile,,start,0,end,0,,:/etc/passwd",
        ] {
            for flag in [
                "-c:v",
                "-c:a",
                "-map",
                "-preset",
                "-b:v",
                "-vf",
                "-movflags",
                "-x264-params",
            ] {
                let mut options = base();
                options.extend([flag]);
                options.push(value);
                assert!(validate(&[], &list(&options)).is_err(), "{flag} {value}");
            }
        }
    }

    #[test]
    fn refuses_filters_that_read_files_and_anything_unlisted() {
        for chain in [
            "movie=/etc/passwd",
            "amovie=/etc/passwd",
            "lut3d=file=/tmp/a.cube",
            "lut3d=/tmp/a.cube:interp=tetrahedral",
            "subtitles=/etc/passwd",
            "ass=/etc/passwd",
            "drawtext=textfile=/etc/passwd",
            "curves=psfile=/etc/passwd",
            "sendcmd=f=/etc/passwd",
            "libplacebo=custom_shader_path=/tmp/a",
            "v360=input=e",
            "scale=-2:720,movie=/etc/passwd",
            "scale=-2:720;movie=/etc/passwd",
            "scale=-2:720[a];[a]movie=/etc/passwd",
            "scale=-2:720:flags=lanczos",
            "scale=1920:1080",
            "scale=-2:720,scale=-2:480",
            "format=yuv420p:x",
            "tonemapx=tonemap=hable:file=/etc/passwd",
            "",
        ] {
            assert!(!accepted(&["-vf", chain]), "{chain}");
        }
    }

    #[test]
    fn refuses_encoder_params_that_write_or_read_files() {
        assert!(!accepted(&["-x264-params", "stats=/tmp/a"]));
        assert!(!accepted(&["-x264-params", "dump-yuv=/tmp/a"]));
        assert!(!accepted(&["-x265-params", "csv=/tmp/a"]));
        assert!(!accepted(&["-x265-params", "pools=none:pools=none"]));
        assert!(!accepted(&["-svtav1-params", "stat-file=/tmp/a"]));
    }

    #[test]
    fn refuses_malformed_commands() {
        assert!(validate(&[], &list(&["-c:v"])).is_err());
        assert!(validate(&[], &[]).is_err());
        assert!(!accepted(&["-crf", "20"]), "repeated flag");
        assert!(!accepted(&["-map", "0:2"]), "third map");
        assert!(validate(&[], &swap("-map", "1:0")).is_err());
        assert!(validate(&[], &swap("-c:v", "rawvideo")).is_err());
        assert!(validate(&[], &swap("-crf", "-1")).is_err());
        assert!(validate(&[], &swap("-crf", "+1")).is_err());
        assert!(validate(&[], &swap("-preset", "placebo")).is_err());
        let long = vec!["-v".to_string(); MAX_OPTIONS + 2];
        assert!(validate(&[], &long).is_err());
    }

    #[test]
    fn the_command_line_is_chosen_here_and_two_passes_write_only_the_second() {
        let options = list(&base());
        let (input, output, log) = (
            Path::new("/job/input"),
            Path::new("/job/output.mp4"),
            Path::new("/job/pass"),
        );
        let text = |pass| -> Vec<String> {
            ffmpeg_args(input, output, log, &options, pass)
                .into_iter()
                .map(|arg| arg.into_string().unwrap())
                .collect()
        };
        let only = text(Pass::Only);
        assert_eq!(only[0], "-nostdin");
        assert!(only.windows(2).any(|pair| pair == ["-progress", "pipe:1"]));
        let protocols = only
            .iter()
            .position(|a| a == "-protocol_whitelist")
            .unwrap();
        let formats = only.iter().position(|a| a == "-format_whitelist").unwrap();
        let source = only.iter().position(|a| a == "-i").unwrap();
        assert_eq!(only[protocols + 1], "file,pipe");
        assert!(protocols < source && formats < source);
        for format in ["hls", "concat", "image2", "tty", "lavfi"] {
            assert!(!only[formats + 1].split(',').any(|name| name == format));
        }
        assert_eq!(only[source + 1], "/job/input");
        assert_eq!(only.last().unwrap(), "/job/output.mp4");
        assert!(!only.iter().any(|a| a == "-pass"));
        let first = text(Pass::First);
        assert!(first.ends_with(&list(&["-f", "null", "-"])));
        assert!(!first.iter().any(|a| a == "/job/output.mp4"));
        let second = text(Pass::Second);
        assert!(second.windows(2).any(|pair| pair == ["-pass", "2"]));
        assert!(second
            .windows(2)
            .any(|pair| pair == ["-passlogfile", "/job/pass"]));
        assert_eq!(second.last().unwrap(), "/job/output.mp4");
    }

    #[test]
    fn accepts_validated_hardware_encoders_and_input_options_while_rejecting_unsafe_vaapi_and_filters(
    ) {
        assert!(validate_split(
            &list(&["-hwaccel", "cuda", "-hwaccel_output_format", "cuda"]),
            &list(&[
                "-c:v",
                "h264_nvenc",
                "-c:a",
                "aac",
                "-map",
                "0:0",
                "-preset",
                "p4",
                "-tune",
                "hq",
                "-rc",
                "vbr",
                "-cq",
                "22",
                "-spatial-aq",
                "1",
                "-temporal-aq",
                "1",
            ]),
        )
        .is_ok());
        assert!(validate_split(
            &list(&["-vaapi_device", "/dev/dri/renderD128", "-hwaccel", "vaapi"]),
            &list(&[
                "-c:v",
                "h264_vaapi",
                "-c:a",
                "aac",
                "-map",
                "0:0",
                "-qp",
                "24",
                "-rc_mode",
                "CQP",
                "-vf",
                "format=nv12,hwupload,scale_vaapi=w=1280:h=-2",
            ]),
        )
        .is_ok());
        assert!(validate_split(&list(&["-vaapi_device", "/etc/passwd"]), &list(&base()),).is_err());
        assert!(validate_split(&list(&["-hwaccel", "http://evil"]), &list(&base()),).is_err());
    }

    /// What the server sends for each encoder (`desktop-transcode-commands.spec.ts` there).
    #[test]
    fn each_hardware_encoder_runs_with_its_own_options_and_never_with_the_software_ones() {
        let vaapi = ["-vaapi_device", "/dev/dri/renderD128"];
        for (family, input, own) in [
            ("videotoolbox", &[][..], &["-q:v", "65"][..]),
            ("videotoolbox", &[], &["-b:v", "2765k"]),
            (
                "nvenc",
                &[],
                &[
                    "-preset", "p1", "-rc", "vbr", "-cq", "23", "-b:v", "0", "-tune", "hq",
                ],
            ),
            (
                "qsv",
                &[],
                &[
                    "-bf",
                    "7",
                    "-refs",
                    "5",
                    "-preset",
                    "veryfast",
                    "-global_quality",
                    "23",
                    "-pix_fmt",
                    "nv12",
                ],
            ),
            (
                "vaapi",
                &vaapi,
                &[
                    "-rc_mode",
                    "CQP",
                    "-qp",
                    "23",
                    "-vf",
                    "scale=-2:720,format=nv12,hwupload",
                ],
            ),
            (
                "amf",
                &[],
                &[
                    "-quality", "speed", "-rc", "cqp", "-qp_i", "23", "-qp_p", "23", "-pix_fmt",
                    "nv12",
                ],
            ),
        ] {
            for codec in ["h264", "hevc", "av1"] {
                if (codec, family) == ("av1", "videotoolbox") {
                    continue;
                }
                let encoder = format!("{codec}_{family}");
                let base = ["-c:v", &encoder, "-c:a", "aac", "-map", "0:0", "-g", "256"];
                let fits = |extra: &[&str], input: &[&str]| {
                    validate_split(&list(input), &list(&[&base[..], extra].concat())).is_ok()
                };
                assert!(fits(own, input), "{encoder}");
                assert!(!fits(&[], input), "{encoder}: no quality");
                assert!(
                    !fits(&[own, &["-crf", "23"]].concat(), input),
                    "{encoder}: a quality it ignores"
                );
                let swapped = swap("-c:v", "h264_nvenc")
                    .into_iter()
                    .map(|item| {
                        if item == "h264_nvenc" {
                            encoder.clone()
                        } else {
                            item
                        }
                    })
                    .collect::<Vec<_>>();
                assert!(validate_split(&list(input), &swapped).is_err(), "{encoder}");
            }
        }
        // VAAPI takes only frames already on the card.
        let not_uploaded = list(&[
            "-c:v",
            "h264_vaapi",
            "-c:a",
            "aac",
            "-map",
            "0:0",
            "-qp",
            "23",
            "-vf",
            "scale=-2:720",
        ]);
        assert!(validate_split(&list(&vaapi), &not_uploaded).is_err());
    }

    #[test]
    fn studio_formats_select_matching_muxer_and_reject_container_specific_flags() {
        let webm_opts = list(&[
            "-c:v", "vp9", "-c:a", "libopus", "-map", "0:0", "-map", "0:1",
        ]);
        assert!(validate_split_for_format(&[], &webm_opts, OutputFormat::Webm).is_ok());
        let args = ffmpeg_args_with_format(
            Path::new("/in.mov"),
            Path::new("/out.webm"),
            Path::new("/pass"),
            &[],
            &webm_opts,
            Pass::Only,
            OutputFormat::Webm,
        );
        let text: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(text.windows(2).any(|w| w == ["-f", "webm"]));

        let movflags_opts = list(&[
            "-c:v",
            "vp9",
            "-c:a",
            "libopus",
            "-map",
            "0:0",
            "-movflags",
            "faststart",
        ]);
        assert!(validate_split_for_format(&[], &movflags_opts, OutputFormat::Webm).is_err());
        assert!(validate_split_for_format(&[], &movflags_opts, OutputFormat::Mov).is_ok());

        // JPG validation uses a single-frame MJPEG allowlist and keeps export rules untouched.
        assert!(validate_split_for_format(
            &[],
            &list(&["-c:v", "libx264", "-c:a", "aac", "-map", "0:0"]),
            OutputFormat::Jpg,
        )
        .is_err());
        assert!(validate(&[], &list(&["-c:v", "mjpeg", "-c:a", "aac", "-map", "0:0"])).is_err());

        let jpg_opts = list(&["-c:v", "mjpeg", "-map", "0:0", "-q:v", "3"]);
        assert!(validate_split_for_format(&[], &jpg_opts, OutputFormat::Jpg).is_ok());
        let jpg_args = ffmpeg_args_with_format(
            Path::new("/in.mov"),
            Path::new("/out.jpg"),
            Path::new("/pass"),
            &[],
            &jpg_opts,
            Pass::Only,
            OutputFormat::Jpg,
        );
        let jpg_text: Vec<String> = jpg_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(jpg_text.windows(2).any(|w| w == ["-c:v", "mjpeg"]));
        assert!(jpg_text.windows(2).any(|w| w == ["-frames:v", "1"]));
        assert!(jpg_text.windows(2).any(|w| w == ["-f", "mjpeg"]));
    }
}
