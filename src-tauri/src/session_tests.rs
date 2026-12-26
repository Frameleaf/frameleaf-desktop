//! Saving, restoring and ending a sign-in. The credential store here is the calling test's own.
use crate::{connection::SavedConnection, credentials, saved_sign_in};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

fn saved(server: String, server_id: &str) -> SavedConnection {
    SavedConnection {
        server,
        server_id: server_id.into(),
        account_id: "account".into(),
        name: "Ada".into(),
        token: "session".into(),
        device_name: "Desk".into(),
        mode: "client-worker".into(),
        device_id: None,
        network_id: None,
        signed_in_at: None,
    }
}

/// A server that answers `capabilities` with `status` and `body`, and anything else with 204.
/// Returns its address and the request lines it saw, with whether each carried the session.
fn server(status: u16, body: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                let mut byte = [0];
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                request.push(byte[0]);
            }
            let request = String::from_utf8_lossy(&request).to_string();
            let line = request.lines().next().unwrap_or_default().to_string();
            let authorized = request
                .to_ascii_lowercase()
                .contains("authorization: bearer session");
            let (status, body) = if line.starts_with("GET /api/desktop/capabilities ") {
                (status, body)
            } else {
                (204, "")
            };
            log.lock().unwrap().push(format!("{line} {authorized}"));
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    (url, seen)
}

const IDENTIFIED: &str = r#"{"protocolVersion":1,"serverId":"known-server","features":{"enrollment":false,"worker":false,"sources":false,"nativeHost":false}}"#;

#[tokio::test]
async fn a_sign_in_whose_server_is_not_identified_is_not_saved_and_its_session_is_ended() {
    let store = credentials::use_test_store();
    for (status, body) in [(404, "{}"), (500, "{}"), (200, "<html>")] {
        let (url, seen) = server(status, body);
        let mut connection = saved(url, "");
        let result = crate::finish_new_connection(&reqwest::Client::new(), &mut connection, |_| {
            panic!("nothing was saved to confirm")
        })
        .await;
        assert_eq!(
            result.err().as_deref(),
            Some("server_sign_in_retry_required"),
            "{status}"
        );
        assert!(store.values.borrow().is_empty(), "{status}: nothing saved");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                "GET /api/desktop/capabilities HTTP/1.1 true",
                "POST /api/auth/logout HTTP/1.1 true"
            ],
            "{status}"
        );
    }
}

#[tokio::test]
async fn an_identified_sign_in_is_saved_with_the_identity() {
    let store = credentials::use_test_store();
    let (url, seen) = server(200, IDENTIFIED);
    let mut connection = saved(url, "");
    let view = crate::finish_new_connection(&reqwest::Client::new(), &mut connection, |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(view.state, "unsupported-server");
    let kept: SavedConnection = credentials::load("connection").unwrap().unwrap();
    assert_eq!(kept.server_id, "known-server");
    assert_eq!(store.values.borrow().len(), 1);
    assert!(!seen
        .lock()
        .unwrap()
        .iter()
        .any(|line| line.contains("logout")));
}

/// The path and body of each request a fake server was sent.
type Requests = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

/// A server that refuses, as the real one does, any field its version does not know. Answers the
/// bodies it was sent to enroll and to issue a worker session.
fn strict_server(v3: bool) -> (String, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |value| value.trim().parse().unwrap());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let path = head.split(' ').nth(1).unwrap_or_default().to_string();
            let newer = ["hardwareProfile", "capabilities"]
                .iter()
                .any(|field| body.get(field).is_some())
                || path.ends_with("/session") && body.get("protocolVersion").is_some();
            let (status, reply) = match path.as_str() {
                "/api/desktop/capabilities" => {
                    let mut features = serde_json::json!({
                        "enrollment":true,"worker":false,"workerSession":true,
                        "sources":false,"nativeHost":false
                    });
                    if v3 {
                        features["workerProtocolV3"] = true.into();
                    }
                    (
                        200,
                        serde_json::json!({"protocolVersion":1,"serverId":"known-server","features":features}),
                    )
                }
                _ if newer && !v3 => (400, serde_json::json!({"message":"Validation failed"})),
                "/api/desktop/devices/enroll" => (
                    201,
                    serde_json::json!({"id":"device-1","state":"preparing"}),
                ),
                _ => (503, serde_json::json!({})),
            };
            if path.starts_with("/api/desktop/devices/") {
                log.lock().unwrap().push((path, body));
            }
            let reply = reply.to_string();
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .as_bytes(),
            );
        }
    });
    (url, seen)
}

/// frameleaf-app#2051: an older server refused the fields it does not know, so the computer was
/// never registered and no folder or catalog could be backed up.
#[tokio::test]
async fn a_computer_registers_with_a_server_older_than_the_hardware_profile() {
    for v3 in [false, true] {
        credentials::use_test_store();
        let (url, seen) = strict_server(v3);
        let mut connection = saved(url, "");
        let view = crate::prepare_with_client(&reqwest::Client::new(), &mut connection).await;
        assert_eq!(view.state, "preparing", "v3: {v3}");
        assert_eq!(connection.device_id.as_deref(), Some("device-1"));
        let seen = seen.lock().unwrap();
        let paths: Vec<&str> = seen.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/api/desktop/devices/enroll",
                "/api/desktop/devices/session"
            ]
        );
        // A server that knows them is still told.
        assert_eq!(seen[0].1.get("capabilities").is_some(), v3);
        assert_eq!(seen[1].1.get("protocolVersion").is_some(), v3);
        if !v3 {
            assert!(seen
                .iter()
                .all(|(_, body)| body.get("hardwareProfile").is_none()));
        }
    }
}

#[tokio::test]
async fn a_sign_in_saved_without_an_identity_recovers_once_the_server_says_who_it_is() {
    credentials::use_test_store();
    // What an earlier version saved when `capabilities` failed right after the login.
    let (url, _) = server(404, "{}");
    let mut stuck = saved(url, "");
    credentials::save("connection", &stuck).unwrap();
    crate::prepare_with_client(&reqwest::Client::new(), &mut stuck).await;
    assert_eq!(
        saved_sign_in::identified(&stuck).unwrap_err(),
        "server_identity_not_confirmed",
        "still unidentified: not used"
    );

    let (url, _) = server(200, IDENTIFIED);
    let mut recovering = saved(url, "");
    credentials::save("connection", &recovering).unwrap();
    crate::prepare_with_client(&reqwest::Client::new(), &mut recovering).await;
    assert_eq!(saved_sign_in::identified(&recovering), Ok(()));
    let mut kept: SavedConnection = credentials::load("connection").unwrap().unwrap();
    assert_eq!(kept.server_id, "known-server", "and it stays recovered");

    // A different server answering later is still refused.
    let (url, _) = server(
        200,
        r#"{"protocolVersion":1,"serverId":"another","features":{"enrollment":false,"worker":false,"sources":false,"nativeHost":false}}"#,
    );
    kept.server = url;
    let view = crate::prepare_with_client(&reqwest::Client::new(), &mut kept).await;
    assert_eq!(view.state, "identity-changed");
    assert_eq!(kept.server_id, "known-server");
}

/// The text of one function in `lib.rs`, without whitespace, so rustfmt wrapping does not matter.
fn function(signature: &str) -> String {
    let source = include_str!("lib.rs");
    let start = source.find(signature).expect(signature);
    let end = source[start..].find("\n}\n").unwrap() + start;
    source[start..end].split_whitespace().collect()
}

fn position(text: &str, needle: &str) -> usize {
    let needle: String = needle.split_whitespace().collect();
    text.find(&needle)
        .unwrap_or_else(|| panic!("missing: {needle}"))
}

#[test]
fn sign_out_removes_the_saved_sign_in_before_it_releases_the_connection() {
    let body = function("async fn sign_out(");
    let released = position(&body, "drop(current);");
    for removed in [
        r#"credentials::delete("worker-session")"#,
        r#"credentials::delete("connection")"#,
    ] {
        assert!(
            position(&body, removed) < released,
            "{removed} must run while the connection is locked: a restore waiting on the lock \
             would otherwise sign in again from the saved sign-in"
        );
    }
    assert!(position(&body, "tray::refresh(&app).await") > released);
    // Every path that saves a sign-in does so holding the same lock.
    // (`connect_with` saves through `keep_or_add`, which is handed the locked connection.)
    for (signature, saves) in [
        ("async fn connect_with(", "keep_or_add("),
        (
            "pub(crate) async fn restore_saved(",
            "*current = Some(saved)",
        ),
    ] {
        let body = function(signature);
        assert!(position(&body, "state.0.lock().await") < position(&body, saves));
    }
}

#[test]
fn sign_out_wipes_the_photos_data_whether_or_not_its_window_is_open() {
    let body = function("async fn sign_out(");
    // Written down before the sign-in goes, and wiped through the window that asked.
    assert!(
        position(&body, "photo_session::mark(&app)")
            < position(&body, r#"credentials::delete("connection")"#)
    );
    position(&body, "photo_session::clear(&app, &window)");
    assert!(
        !body.contains("else{true}"),
        "a closed Photos window is not a cleared one"
    );
    // A wipe still owed is made good at launch and before the next Photos session.
    position(
        include_str!("lib.rs"),
        "photo_session::clear_if_owed(app.handle())",
    );
    let open = function("pub(crate) fn open_photos_window(");
    assert!(position(&open, "photo_session::clear_if_owed(app)") < position(&open, "set_cookie("));
    // Photos is only ever opened after a fresh look at where a plain-HTTP home name leads
    // (`open_photos_checked`): a computer idle for longer than the last look counts is not
    // refused, from the window, the tray, an offline album or a library switch undone.
    let checked = function("pub(crate) async fn open_photos_checked(");
    assert!(
        position(&checked, "connection::refresh_home(") < position(&checked, "open_photos_window(")
    );
    for source in [
        include_str!("tray.rs"),
        include_str!("library_switch.rs"),
        include_str!("offline_albums/mod.rs"),
    ] {
        assert!(!source.contains("open_photos_window("));
    }
    assert_eq!(
        include_str!("lib.rs")
            .matches("open_photos_window(")
            .count(),
        2
    );
}

#[test]
fn restoring_checks_the_identity_only_after_the_server_could_supply_it() {
    let body = function("pub(crate) async fn restore_saved(");
    assert!(
        position(&body, "prepare(&mut saved,")
            < position(&body, "saved_sign_in::identified(&saved)?")
    );
    assert!(
        position(&body, "saved_sign_in::identified(&saved)?")
            < position(&body, "*current = Some(saved)")
    );
    assert_eq!(body.matches("server_id.is_empty()").count(), 0);
}

#[test]
fn a_sign_in_longer_than_one_windows_credential_is_saved_read_and_removed() {
    let store = credentials::use_test_store();
    // An RS256 `at+jwt` from a 4096-bit key is about 1,150 characters by itself.
    let mut connection = saved("https://photos.example/".into(), "server");
    connection.token = "t".repeat(1150);
    let record = serde_json::to_string(&connection).unwrap();
    assert!(record.encode_utf16().count() > crate::credential_parts::Memory::WINDOWS);

    credentials::save("connection", &connection).unwrap();
    let kept: SavedConnection = credentials::load("connection").unwrap().unwrap();
    assert_eq!(kept.token, connection.token);
    assert!(store.values.borrow().len() > 1, "stored in parts");

    // Signing in to Frameleaf keeps a refresh token and a signed access token together.
    let cloud = crate::cloud_account::CloudCredential {
        cloud_url: "https://frameleaf.cloud/".into(),
        issuer: "https://id.frameleaf.cloud/".into(),
        api: "https://api.frameleaf.cloud/".into(),
        refresh_token: "r".repeat(43),
        access_token: "a".repeat(1100),
        expires_at: 1_800_000_000,
    };
    credentials::save("cloud-account", &cloud).unwrap();
    let kept: crate::cloud_account::CloudCredential =
        credentials::load("cloud-account").unwrap().unwrap();
    assert_eq!(kept.access_token, cloud.access_token);

    credentials::delete("connection").unwrap();
    credentials::delete("cloud-account").unwrap();
    assert!(
        store.values.borrow().is_empty(),
        "no part of a token is left"
    );
}

#[test]
fn photo_session_cookies_omit_secure_attribute_for_plain_http() {
    let http = url::Url::parse("http://frameleaf-home.local:2283/").unwrap();
    let cookies = crate::photo_session_cookies(&http, "session-tok").unwrap();
    assert_eq!(cookies.len(), 3);
    for cookie in &cookies {
        assert_eq!(cookie.domain(), Some("frameleaf-home.local"));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(
            cookie.secure(),
            None,
            "plain HTTP cookies must leave secure unset so wry omits NSHTTPCookieSecure on macOS"
        );
    }
    assert_eq!(cookies[0].name(), "frameleaf_access_token");
    assert_eq!(cookies[0].value(), "session-tok");
    assert_eq!(cookies[0].http_only(), Some(true));
    assert_eq!(cookies[1].name(), "frameleaf_is_authenticated");
    assert_eq!(cookies[1].http_only(), None);
    assert_eq!(cookies[2].name(), "frameleaf_auth_type");
    assert_eq!(cookies[2].http_only(), None);

    let https = url::Url::parse("https://photos.example/").unwrap();
    let secure_cookies = crate::photo_session_cookies(&https, "session-tok").unwrap();
    for cookie in &secure_cookies {
        assert_eq!(cookie.domain(), Some("photos.example"));
        assert_eq!(cookie.secure(), Some(true));
    }
}

#[test]
fn capabilities_features_remain_backward_compatible_and_detect_v3_flags() {
    let legacy: crate::connection::Capabilities = serde_json::from_str(
        r#"{
            "protocolVersion":1,
            "serverId":"srv-legacy",
            "features":{"enrollment":true,"worker":true,"sources":false,"nativeHost":false}
        }"#,
    )
    .unwrap();
    assert!(!legacy.worker_protocol_v3);
    assert!(!legacy.render_admission);
    assert!(!legacy.hardware_transcode);
    assert!(legacy.supported_workloads.is_empty());

    let v3: crate::connection::Capabilities = serde_json::from_str(
        r#"{
            "protocolVersion":1,
            "serverId":"srv-v3",
            "features":{
                "enrollment":true,
                "worker":true,
                "workerProtocolV3":true,
                "renderAdmission":true,
                "hardwareTranscode":true,
                "supportedWorkloads":["clip","ocr","face","description","inpaint","restoration-faithful"],
                "sources":false,
                "nativeHost":false
            }
        }"#,
    )
    .unwrap();
    assert!(v3.worker_protocol_v3);
    assert!(v3.render_admission);
    assert!(v3.hardware_transcode);
    assert_eq!(v3.supported_workloads.len(), 6);
    assert!(v3.supported_workloads.iter().any(|w| w == "inpaint"));
}

#[test]
fn hardware_profile_probe_reports_macos_windows_and_linux_telemetry() {
    use crate::hardware_profile::{
        probe_with, DesktopGpuBackend, DesktopGpuVendor, DesktopHardwareEncoder, HardwareContext,
        HardwareProbe, MacMetalDevice, ProGpuPackBackend, ProbedNvidiaGpu, WindowsDisplayAdapter,
    };
    use std::collections::BTreeMap;

    struct MockProbe {
        os: &'static str,
        arch: &'static str,
        cores: u32,
        cpu_model: Option<&'static str>,
        ram: u64,
        metal: Option<MacMetalDevice>,
        nvidia: Vec<ProbedNvidiaGpu>,
        windows_adapters: Vec<WindowsDisplayAdapter>,
        files: BTreeMap<&'static str, &'static str>,
        dirs: BTreeMap<&'static str, Vec<&'static str>>,
        envs: BTreeMap<&'static str, &'static str>,
    }

    impl HardwareProbe for MockProbe {
        fn os(&self) -> &str {
            self.os
        }
        fn arch(&self) -> &str {
            self.arch
        }
        fn cpu_cores(&self) -> u32 {
            self.cores
        }
        fn cpu_model(&self) -> Option<String> {
            self.cpu_model.map(str::to_owned)
        }
        fn system_memory_bytes(&self) -> u64 {
            self.ram
        }
        fn macos_metal_device(&self) -> Option<MacMetalDevice> {
            self.metal.clone()
        }
        fn exists(&self, path: &str) -> bool {
            self.files.contains_key(path)
        }
        fn read(&self, path: &str) -> Option<String> {
            self.files.get(path).map(|s| (*s).to_owned())
        }
        fn list(&self, dir: &str) -> Vec<String> {
            self.dirs
                .get(dir)
                .map(|items| items.iter().map(|s| (*s).to_owned()).collect())
                .unwrap_or_default()
        }
        fn env(&self, name: &str) -> Option<String> {
            self.envs.get(name).map(|s| (*s).to_owned())
        }
        fn nvidia_gpus(&self) -> Vec<ProbedNvidiaGpu> {
            self.nvidia.clone()
        }
        fn windows_adapters(&self) -> Vec<WindowsDisplayAdapter> {
            self.windows_adapters.clone()
        }
        fn now_rfc3339(&self) -> String {
            "2026-12-16T19:00:00Z".to_owned()
        }
    }

    let mac = probe_with(
        &MockProbe {
            os: "macos",
            arch: "aarch64",
            cores: 16,
            cpu_model: Some("Apple M4 Max"),
            ram: 64 * 1024 * 1024 * 1024,
            metal: Some(MacMetalDevice {
                name: "Apple M4 Max".into(),
                recommended_max_working_set_bytes: Some(48 * 1024 * 1024 * 1024),
                has_unified_memory: true,
                videotoolbox_available: true,
            }),
            nvidia: vec![],
            windows_adapters: vec![],
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
            envs: BTreeMap::new(),
        },
        HardwareContext::default(),
    );
    assert_eq!(mac.platform, "macos");
    assert_eq!(mac.architecture, "aarch64");
    assert_eq!(mac.unified_memory_bytes, Some(48 * 1024 * 1024 * 1024));
    assert_eq!(mac.gpus[0].vendor, DesktopGpuVendor::Apple);
    assert_eq!(mac.gpus[0].backend, DesktopGpuBackend::Metal);
    assert!(mac
        .hardware_encoders
        .contains(&DesktopHardwareEncoder::HevcVideotoolbox));
    assert_eq!(mac.pro_gpu_pack.backend, Some(ProGpuPackBackend::Mps));
    assert!(mac.pro_gpu_pack.available);

    let win = probe_with(
        &MockProbe {
            os: "windows",
            arch: "x86_64",
            cores: 16,
            cpu_model: Some("AMD Ryzen 9"),
            ram: 32 * 1024 * 1024 * 1024,
            metal: None,
            nvidia: vec![ProbedNvidiaGpu {
                name: "NVIDIA GeForce RTX 4090".into(),
                vram_bytes: Some(24 * 1024 * 1024 * 1024),
                compute_capability: Some("8.9".into()),
                driver_version: Some("560.94".into()),
                uuid: None,
            }],
            windows_adapters: vec![WindowsDisplayAdapter {
                hardware_id: "PCI\\VEN_8086&DEV_56A0".into(),
                driver_version: "31.0.101.5522".into(),
                description: "Intel(R) Arc(TM) A770 Graphics".into(),
                vram_bytes: Some(16 * 1024 * 1024 * 1024),
            }],
            files: BTreeMap::from([("C:\\Windows\\System32\\nvEncodeAPI64.dll", "")]),
            dirs: BTreeMap::new(),
            envs: BTreeMap::from([("SystemRoot", "C:\\Windows")]),
        },
        HardwareContext::default(),
    );
    assert_eq!(win.platform, "windows");
    assert_eq!(win.gpus.len(), 2);
    assert_eq!(win.gpus[0].backend, DesktopGpuBackend::Cuda);
    assert_eq!(win.gpus[1].backend, DesktopGpuBackend::Openvino);
    assert!(win
        .hardware_encoders
        .contains(&DesktopHardwareEncoder::H264Nvenc));
    assert!(win
        .hardware_encoders
        .contains(&DesktopHardwareEncoder::Av1Qsv));
    assert_eq!(win.pro_gpu_pack.backend, Some(ProGpuPackBackend::Cuda));

    let linux = probe_with(
        &MockProbe {
            os: "linux",
            arch: "x86_64",
            cores: 32,
            cpu_model: None,
            ram: 64 * 1024 * 1024 * 1024,
            metal: None,
            nvidia: vec![ProbedNvidiaGpu {
                name: "NVIDIA GeForce RTX 4080".into(),
                vram_bytes: Some(16 * 1024 * 1024 * 1024),
                compute_capability: Some("8.9".into()),
                driver_version: None,
                uuid: None,
            }],
            windows_adapters: vec![],
            files: BTreeMap::from([
                ("/dev/kfd", ""),
                ("/sys/class/drm/card0/device/vendor", "0x1002\n"),
                (
                    "/sys/class/drm/card0/device/product_name",
                    "Radeon RX 7900\n",
                ),
                (
                    "/sys/class/drm/card0/device/mem_info_vram_total",
                    "25753026560\n",
                ),
            ]),
            dirs: BTreeMap::from([
                ("/dev/dri", vec!["renderD128"]),
                ("/sys/class/drm", vec!["card0"]),
            ]),
            envs: BTreeMap::new(),
        },
        HardwareContext::default(),
    );
    assert_eq!(linux.platform, "linux");
    assert!(linux
        .hardware_encoders
        .contains(&DesktopHardwareEncoder::Av1Nvenc));
    assert!(linux
        .hardware_encoders
        .contains(&DesktopHardwareEncoder::H264Vaapi));
    assert!(linux
        .gpus
        .iter()
        .any(|g| g.vendor == DesktopGpuVendor::Amd && g.backend == DesktopGpuBackend::Rocm));
}

#[test]
fn transcode_args_validate_all_14_hardware_encoders_and_reject_unsafe_flags() {
    let hw_encoders = [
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
    ];
    for encoder in hw_encoders {
        let mut output: Vec<String> = vec![
            "-map".into(),
            "0:0".into(),
            "-c:v".into(),
            encoder.into(),
            "-c:a".into(),
            "aac".into(),
            "-b:v".into(),
            "4M".into(),
        ];
        // VAAPI encodes only frames uploaded to its card.
        let mut input: Vec<String> = vec![];
        if encoder.ends_with("_vaapi") {
            input.extend(["-vaapi_device", "/dev/dri/renderD128"].map(String::from));
            output.extend(["-vf", "format=nv12,hwupload"].map(String::from));
        }
        assert!(crate::transcode_args::is_hardware_encoder_args(&output));
        assert!(crate::transcode_args::validate_split(&input, &output).is_ok());
    }

    let vaapi_input: Vec<String> = vec![
        "-hwaccel".into(),
        "vaapi".into(),
        "-hwaccel_output_format".into(),
        "vaapi".into(),
        "-vaapi_device".into(),
        "/dev/dri/renderD128".into(),
    ];
    let vaapi_output: Vec<String> = vec![
        "-map".into(),
        "0:0".into(),
        "-vf".into(),
        "format=nv12,hwupload,scale_vaapi=w=-2:h=1080".into(),
        "-c:v".into(),
        "hevc_vaapi".into(),
        "-c:a".into(),
        "copy".into(),
        "-qp".into(),
        "24".into(),
    ];
    assert!(crate::transcode_args::validate_split(&vaapi_input, &vaapi_output).is_ok());

    assert!(crate::transcode_args::validate_split(
        &["-vaapi_device".into(), "/etc/passwd".into()],
        &[
            "-map".into(),
            "0:0".into(),
            "-c:v".into(),
            "h264_vaapi".into(),
            "-c:a".into(),
            "copy".into()
        ]
    )
    .is_err());
    assert!(crate::transcode_args::validate_split(
        &[],
        &[
            "-map".into(),
            "0:0".into(),
            "-vf".into(),
            "movie=/etc/passwd".into(),
            "-c:v".into(),
            "h264_nvenc".into(),
            "-c:a".into(),
            "copy".into()
        ]
    )
    .is_err());
    assert!(crate::transcode_args::validate_split(
        &[],
        &[
            "-map".into(),
            "0:0".into(),
            "-c:v".into(),
            "rawvideo".into(),
            "-c:a".into(),
            "copy".into()
        ]
    )
    .is_err());
}

#[test]
fn pro_gpu_pack_directory_and_render_worker_payloads_match_v3_contract() {
    assert_eq!(crate::accelerated_pack::PRO_GPU_DIRECTORY, "pro-gpu");
    let claim: crate::render_worker::RenderClaim = serde_json::from_str(
        r#"{
            "operationId":"op-1",
            "kind":"restoration-faithful",
            "claimToken":"tok-1",
            "leaseMs":60000,
            "attempt":1
        }"#,
    )
    .unwrap();
    assert_eq!(claim.operation_id, "op-1");
    assert_eq!(claim.kind, "restoration-faithful");
    assert_eq!(claim.attempt, 1);
}

#[test]
fn pro_gpu_pack_enforces_ed25519_signature_and_isolates_pro_gpu_root() {
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let data = base.join(format!("frameleaf-pro-gpu-sig-{}", uuid::Uuid::new_v4()));
    let bundle = data.join("bundle");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    crate::runtime_store::private_directory(&data).unwrap();
    crate::runtime_store::private_directory(&bundle).unwrap();
    let _guard = Guard(data.clone());

    let pro_root = crate::accelerated_pack::pro_gpu_root(&data);
    assert!(pro_root.ends_with("pro-gpu"));
    let ready = crate::accelerated_pack::pro_gpu_ready(&data);
    assert!(ready.starts_with(&pro_root));
    crate::runtime_store::private_directory(&pro_root).unwrap();
    crate::runtime_store::private_directory(&ready).unwrap();

    // Write a manifest with a bogus 64-byte Ed25519 signature; verification must reject it cleanly.
    std::fs::write(
        ready.join(crate::provider_selection::ACCELERATED_MANIFEST),
        br#"{"platform":"macos","architecture":"aarch64","provider":"ProGpuMps","epoch":999,"files":{"pro/lib.dylib":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bytes":4}}}"#,
    )
    .unwrap();
    std::fs::write(
        ready.join(crate::provider_selection::ACCELERATED_SIGNATURE),
        [0x55u8; 64],
    )
    .unwrap();

    let err = crate::accelerated_pack::with_verified_pro_gpu_lock(
        &data,
        std::env::consts::OS,
        std::env::consts::ARCH,
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert!(
        err == "runtime_signature_invalid" || err.starts_with("release_"),
        "unexpected error: {err}"
    );

    struct NoProbe;
    impl crate::provider_selection::Probe for NoProbe {
        fn exists(&self, _path: &str) -> bool {
            false
        }
        fn read(&self, _path: &str) -> Option<String> {
            None
        }
        fn list(&self, _directory: &str) -> Vec<String> {
            Vec::new()
        }
        fn variable(&self, _name: &str) -> Option<String> {
            None
        }
    }
    let status = crate::accelerated_pack::pro_gpu_status(
        &bundle,
        &data,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &NoProbe,
    );
    assert!(!status.installed);
    assert!(status.error.is_some());
}

#[tokio::test]
async fn render_worker_client_admits_claims_and_completes_against_admission_endpoint() {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let tmp = std::env::temp_dir().join(format!("rw-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let artifact_path = tmp.join("restored.mp4");
    let artifact_bytes = b"restored-video-payload-bytes";
    std::fs::write(&artifact_path, artifact_bytes).unwrap();
    let expected_sha = format!("{:x}", Sha256::digest(artifact_bytes));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..8 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let header_end = loop {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break req.len();
                }
                req.extend_from_slice(&buf[..n]);
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            };
            let head = String::from_utf8_lossy(&req[..header_end]).to_string();
            let content_len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body_bytes = req[header_end + 4..].to_vec();
            while body_bytes.len() < content_len {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                body_bytes.extend_from_slice(&buf[..n]);
            }
            let line = head.lines().next().unwrap_or_default().to_owned();
            let body_text = String::from_utf8_lossy(&body_bytes).to_string();
            seen.push((line.clone(), body_text));
            let (status, body) = if line.starts_with("POST /api/render-workers/admission ") {
                (
                    "200 OK",
                    r#"{"workerId":"01950000-0000-7000-8000-000000000001","sessionToken":"sess-tok","expiresAt":"2026-12-17T00:00:00Z","scopes":["restoration"],"leaseMs":120000,"heartbeatIntervalMs":30000}"#,
                )
            } else if line.starts_with("POST /api/render-workers/claims ") {
                (
                    "200 OK",
                    r#"{"operationId":"01950000-0000-7000-8000-000000000009","kind":"restoration","claimToken":"00000000-0000-4000-8000-000000000004","leaseMs":60000,"attempt":1,"snapshot":{"mode":"enhance"},"settings":{"scale":2}}"#,
                )
            } else if line.contains("/heartbeat ") {
                (
                    "200 OK",
                    r#"{"leaseExtended":true,"leaseMs":60000,"cancelRequested":false,"pauseRequested":false,"refusal":null}"#,
                )
            } else if line.starts_with("PUT /api/render-workers/operations/")
                || line.starts_with("POST /api/render-workers/operations/")
            {
                ("200 OK", r#"{"accepted":true}"#)
            } else {
                ("404 Not Found", "{}")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        seen
    });

    let base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let profile =
        crate::hardware_profile::probe_live(crate::hardware_profile::HardwareContext::default());
    let admission = crate::ml_transport::RenderAdmissionResponse {
        render_worker_id: "01950000-0000-7000-8000-000000000001".into(),
        enrollment_secret: "secret-at-least-16-chars".into(),
        destination: "lan".into(),
        kinds: vec!["restoration".into()],
    };
    let client = crate::render_worker::RenderWorkerClient::admit_with_secret(
        crate::transport::client().unwrap(),
        base,
        &admission,
        &profile,
        "engine-digest-1",
    )
    .await
    .unwrap();
    let claim = client.claim(Some(&["restoration"])).await.unwrap().unwrap();
    let hb = client
        .heartbeat(&claim.operation_id, &claim.claim_token, Some(0))
        .await
        .unwrap();
    assert!(hb.lease_extended);
    assert!(!hb.pause_requested);

    let canonical_sha = |v: &serde_json::Value| -> String {
        let canonical = serde_json_canonicalizer::to_string(v).unwrap();
        format!("{:x}", Sha256::digest(canonical.as_bytes()))
    };
    let history_digest = canonical_sha(&claim.snapshot);
    let config_digest = canonical_sha(&claim.settings);
    assert_eq!(history_digest.len(), 64);
    assert_eq!(config_digest.len(), 64);
    assert_ne!(history_digest, "0");
    assert_ne!(config_digest, "0");

    client
        .plan_checkpoint(
            &claim.operation_id,
            &serde_json::json!({
                "claimToken": claim.claim_token,
                "sequence": 0,
                "chunkKey": "chunk-0",
                "inputDigest": history_digest,
                "historyDigest": history_digest,
                "configDigest": config_digest,
                "timebase": "30/1",
                "startTicks": "0",
                "endTicks": "600",
            }),
        )
        .await
        .unwrap();
    let (uploaded_bytes, uploaded_sha) = client
        .upload_artifact_file(
            &claim.operation_id,
            &claim.claim_token,
            "chunk-0",
            Some("media"),
            &artifact_path,
        )
        .await
        .unwrap();
    assert_eq!(uploaded_bytes, artifact_bytes.len() as u64);
    assert_eq!(uploaded_sha, expected_sha);

    client
        .complete_checkpoint(
            &claim.operation_id,
            0,
            &serde_json::json!({
                "claimToken": claim.claim_token,
                "chunkKey": "chunk-0",
                "outputPath": "artifacts/0/chunk-0",
                "outputChecksum": uploaded_sha,
                "sizeInBytes": uploaded_bytes.to_string(),
            }),
        )
        .await
        .unwrap();

    let complete_payload = serde_json::json!({
        "claimToken": claim.claim_token,
        "resultAssetId": serde_json::Value::Null,
        "artifactSequence": 0,
    });
    assert!(
        client
            .validate(&claim.operation_id, &complete_payload)
            .await
            .unwrap()
            .accepted
    );
    let completed = client
        .complete(&claim.operation_id, &complete_payload)
        .await
        .unwrap();
    assert!(completed.accepted);

    let seen = server.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(seen[0].0.starts_with("POST /api/render-workers/admission "));
    assert!(seen[1].0.starts_with("POST /api/render-workers/claims "));
    assert!(seen[2].0.starts_with(
        "POST /api/render-workers/operations/01950000-0000-7000-8000-000000000009/heartbeat "
    ));
    assert!(seen[3].0.starts_with(
        "POST /api/render-workers/operations/01950000-0000-7000-8000-000000000009/checkpoints "
    ));
    assert!(seen[3].1.contains(&history_digest));
    assert!(seen[3].1.contains(&config_digest));
    assert!(seen[4].0.starts_with(
        "PUT /api/render-workers/operations/01950000-0000-7000-8000-000000000009/artifacts/0?"
    ));
    assert!(seen[4].0.contains("chunkKey=chunk-0"));
    assert!(seen[4].0.contains(&format!("checksum={expected_sha}")));
    assert!(seen[4]
        .0
        .contains(&format!("sizeInBytes={}", artifact_bytes.len())));
    assert!(seen[5].0.starts_with(
        "POST /api/render-workers/operations/01950000-0000-7000-8000-000000000009/checkpoints/0/complete "
    ));
    assert!(seen[6].0.starts_with(
        "POST /api/render-workers/operations/01950000-0000-7000-8000-000000000009/validate "
    ));
    assert!(seen[7].0.starts_with(
        "POST /api/render-workers/operations/01950000-0000-7000-8000-000000000009/complete "
    ));
    assert!(seen[7].1.contains("\"artifactSequence\":0"));
}

#[tokio::test]
async fn multi_repo_ocr_staging_uses_distinct_artifact_repos_and_offline_receipt() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;

    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = base.join(format!("frameleaf-ocr-stage-{}", uuid::Uuid::new_v4()));
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    crate::runtime_store::private_directory(&root).unwrap();
    let _guard = Guard(root.clone());
    let revision = "644109087ddbc4ce09614dffb5a46952eb912423".to_owned();
    let stage = root.join(format!(".staging-{revision}"));
    let model = stage.join("ocr/PP-OCRv5_mobile");
    for dir in [
        &stage,
        &stage.join("ocr"),
        &model,
        &model.join("detection"),
        &model.join("recognition"),
    ] {
        crate::runtime_store::private_directory(dir).unwrap();
    }
    let det_bytes = b"det-onnx-weights";
    let rec_bytes = b"rec-onnx-weights";
    std::fs::write(model.join("detection/model.onnx"), det_bytes).unwrap();
    std::fs::write(model.join("recognition/model.onnx"), rec_bytes).unwrap();

    let sha = |b: &[u8]| format!("{:x}", Sha256::digest(b));
    let hashes = serde_json::json!({
        "detection/model.onnx": sha(det_bytes),
        "recognition/model.onnx": sha(rec_bytes),
        "models--frameleaf--PP-OCRv5_mobile/refs/main": sha(revision.as_bytes()),
        "models--frameleaf--LATIN__PP-OCRv5_mobile/refs/main": sha(revision.as_bytes()),
    });
    let sizes = BTreeMap::from([
        ("detection/model.onnx".to_owned(), det_bytes.len() as u64),
        ("recognition/model.onnx".to_owned(), rec_bytes.len() as u64),
        (
            "models--frameleaf--PP-OCRv5_mobile/refs/main".to_owned(),
            40,
        ),
        (
            "models--frameleaf--LATIN__PP-OCRv5_mobile/refs/main".to_owned(),
            40,
        ),
    ]);
    let artifact_repos = BTreeMap::from([
        (
            "detection/model.onnx".to_owned(),
            "PP-OCRv5_mobile".to_owned(),
        ),
        (
            "recognition/model.onnx".to_owned(),
            "LATIN__PP-OCRv5_mobile".to_owned(),
        ),
    ]);
    let plan = crate::model_cache::CachePlan {
        task: "ocr",
        name: "PP-OCRv5_mobile",
        revision: &revision,
        hashes: hashes.as_object().unwrap(),
        sizes: &sizes,
    };
    let client = crate::transport::client().unwrap();
    let cancel = AtomicBool::new(false);

    let staged = crate::model_cache::prepare_multi(
        plan,
        Some(&artifact_repos),
        &root,
        &client,
        &cancel,
        false,
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(staged, root.join(&revision));
    assert!(!stage.exists());
    assert_eq!(
        std::fs::read(
            staged.join("ocr/PP-OCRv5_mobile/models--frameleaf--PP-OCRv5_mobile/refs/main")
        )
        .unwrap(),
        revision.as_bytes()
    );
    assert_eq!(
        std::fs::read(
            staged.join("ocr/PP-OCRv5_mobile/models--frameleaf--LATIN__PP-OCRv5_mobile/refs/main")
        )
        .unwrap(),
        revision.as_bytes()
    );
    let fast = crate::model_cache::prepare_fast_multi(
        plan,
        Some(&artifact_repos),
        &root,
        &client,
        &cancel,
        false,
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(fast, staged);
}
