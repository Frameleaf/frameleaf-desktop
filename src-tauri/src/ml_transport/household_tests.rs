//! A stand-in for the household server (FL-1484) speaking the worker's HTTP protocol, and the
//! worker transport's reactions to its refusals. It fences a computer the way the server does: a
//! household change gives that device a new authorization epoch, deletes its worker session and
//! gives the household list a new revision, which every lease granted under the old one loses.
use super::*;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

const INPUT: &[u8] = b"fixture input";
const MODEL: &str = "fixture-model";

fn stamp(seconds: i64) -> String {
    stamp_at(OffsetDateTime::now_utc() + time::Duration::seconds(seconds))
}
fn stamp_at(d: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        d.year(),
        u8::from(d.month()),
        d.day(),
        d.hour(),
        d.minute(),
        d.second()
    )
}

struct Session {
    id: String,
    token: String,
    sequence: u32,
    qualification: String,
    qualification_expires: String,
}
#[derive(Default)]
struct State {
    epochs: HashMap<String, u32>,
    revoked: HashSet<String>,
    sessions: HashMap<String, Session>,
    issued: HashMap<String, u32>,
    revision: u32,
    queued: HashMap<String, u32>,
    /// attempt id → (device, household revision the lease was granted under)
    leases: HashMap<String, (String, u32)>,
    /// device → (path fragment, status, body) answered once instead of the normal reply
    forced: HashMap<String, VecDeque<(String, u16, String)>>,
    /// device → every result or failure report that passed authentication
    reports: HashMap<String, Vec<&'static str>>,
    completed: HashMap<String, u32>,
    /// Seconds the server's clock is ahead of this computer's.
    clock_offset: i64,
    /// Every `fail` code reported, in order.
    failures: Vec<String>,
    /// Devices the server has withdrawn the model from.
    withdrawn: HashSet<String>,
    /// Answer without a `Date` header (a proxy's page, a broken server).
    dateless: bool,
    /// The server understands `reportWithdrawn` on a claim and advertises it.
    withdrawal_notice: bool,
    /// The server lets a desktop hold several leases: how many, when it does.
    concurrency: Option<u32>,
    /// The `slots` of every claim that carried it, in order.
    slots: Vec<u64>,
    /// The `waitMs` of every claim, in order.
    waits: Vec<u64>,
    /// Claims that have arrived, counted before they are answered, and how long each is
    /// kept waiting for its answer (a slow link).
    claims_received: u32,
    claim_times: Vec<std::time::Instant>,
    claim_delay: std::time::Duration,
    /// Every authenticated request's path, in the order the server handled it.
    handled: Vec<String>,
    /// Whether capabilities advertise `workerProtocolV3: true`.
    protocol_v3: bool,
    /// Recorded JSON payloads for v3 endpoints (`ready`, `models`, `result`).
    recorded_v3: Vec<(String, Value)>,
    /// task_id -> (next expected chunk sequence, assigned artifact_id)
    artifacts: HashMap<String, (u32, String)>,
}

fn refuse(status: u16, message: &str) -> (u16, Vec<u8>) {
    let body = json!({"message":message,"statusCode":status});
    (status, body.to_string().into_bytes())
}
fn reply(value: Value) -> (u16, Vec<u8>) {
    (200, value.to_string().into_bytes())
}

impl State {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::seconds(self.clock_offset)
    }
    /// A time on the server's own clock, as it stamps every deadline.
    fn stamp(&self, seconds: i64) -> String {
        stamp_at(self.now() + time::Duration::seconds(seconds))
    }
    /// As the server: a request timed more than two minutes from its clock is refused.
    fn timely(&self, timestamp: Option<u64>) -> bool {
        let now = (self.now().unix_timestamp_nanos() / 1_000_000) as i64;
        timestamp.is_some_and(|at| (now - at as i64).abs() <= 120_000)
    }
    fn respond(
        &mut self,
        method: &str,
        path: &str,
        authorization: Option<String>,
        proof: Option<String>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let raw_len = body.len();
        let raw_sha = hash(body);
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        if (method, path) == ("GET", "/api/desktop/capabilities") {
            return reply(
                json!({"protocolVersion":1,"serverId":"fixture-server","features":{
                "enrollment":true,"worker":true,"workerSession":true,"workerAutoSetup":true,
                "workerWithdrawalNotice":self.withdrawal_notice,
                "workerConcurrentLeases":self.concurrency.is_some(),
                "workerProtocolV3":self.protocol_v3,
                "sources":false,"nativeHost":false}}),
            );
        }
        if (method, path) == ("POST", "/api/desktop/devices/session") {
            let device = body["deviceId"].as_str().unwrap_or_default().to_owned();
            if let Some((_, status, body)) = self.forced.get_mut(&device).and_then(|queue| {
                let index = queue.iter().position(|(part, _, _)| path.contains(part))?;
                queue.remove(index)
            }) {
                return (status, body.into_bytes());
            }
            let Some(epoch) = self
                .epochs
                .get(&device)
                .copied()
                .filter(|_| !self.revoked.contains(&device))
            else {
                return refuse(401, "desktop_worker_credential_invalid");
            };
            // As the server: the device is checked first, then the request's timestamp.
            if !self.timely(body["timestamp"].as_u64()) {
                return refuse(401, "desktop_proof_expired");
            }
            let session = Session {
                id: Uuid::new_v4().to_string(),
                token: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
                sequence: 0,
                qualification: Uuid::new_v4().to_string(),
                qualification_expires: self.stamp(600),
            };
            let response = json!({"sessionId":session.id,"workerToken":session.token,
                "authorizationEpoch":epoch,"expiresAt":self.stamp(3600),
                "scopes":["library-inference"],"modelKeys":[]});
            // As on the server: a new session ends everything the device held under the old one.
            self.leases.retain(|_, (owner, _)| owner != &device);
            self.sessions.insert(device.clone(), session);
            *self.issued.entry(device).or_default() += 1;
            return reply(response);
        }
        let token = authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or_default();
        let proof: Option<crate::worker::WorkerProof> = proof
            .and_then(|header| STANDARD.decode(header).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let timely = self.timely(proof.as_ref().map(|proof| proof.timestamp));
        let Some((device, session)) = proof.and_then(|proof| {
            self.sessions.iter_mut().find_map(|(device, session)| {
                (session.id == proof.session_id
                    && session.token == token
                    && proof.sequence > session.sequence)
                    .then(|| {
                        session.sequence = proof.sequence;
                        (device.clone(), session.id.clone())
                    })
            })
        }) else {
            return refuse(401, "desktop_worker_credential_invalid");
        };
        // A good credential with a timestamp too far from the server's clock.
        if !timely {
            return refuse(401, "desktop_proof_expired");
        }
        self.handled.push(path.to_owned());
        if let Some(queue) = self.forced.get_mut(&device) {
            if let Some(index) = queue.iter().position(|(part, _, _)| path.contains(part)) {
                let (_, status, body) = queue.remove(index).unwrap();
                return (status, body.into_bytes());
            }
        }
        let payload: Value = body["payload"]
            .as_str()
            .and_then(|payload| serde_json::from_str(payload).ok())
            .unwrap_or(Value::Null);
        let path_only = path.split_once('?').map_or(path, |(base, _)| base);
        let task = path_only
            .strip_prefix("/api/desktop/tasks/")
            .and_then(|rest| rest.split_once('/'));
        let held = |leases: &HashMap<String, (String, u32)>, id: &str| {
            leases
                .get(id)
                .filter(|(owner, _)| owner == &device)
                .map(|(_, revision)| *revision)
        };
        match (method, path, task) {
            ("POST", "/api/desktop/worker/claim", _) => {
                // As the server: a field it does not know is refused, whatever its value. A
                // server from before the notice does not know `reportWithdrawn`.
                let mut known = vec!["modelKeys", "waitMs"];
                if self.withdrawal_notice {
                    known.push("reportWithdrawn");
                }
                // And one from before several leases does not know `slots`.
                if self.concurrency.is_some() {
                    known.push("slots");
                }
                if self.protocol_v3 {
                    known.extend(["protocolVersion", "maxTasks", "inlineInputMaxBytes"]);
                }
                if payload
                    .as_object()
                    .is_some_and(|fields| fields.keys().any(|key| !known.contains(&key.as_str())))
                {
                    return refuse(400, "desktop_worker_payload_invalid");
                }
                self.waits
                    .push(payload["waitMs"].as_u64().unwrap_or(20_000));
                if let Some(slots) = payload["slots"].as_u64() {
                    self.slots.push(slots);
                    // A new lease only while this desktop holds fewer than the task allows.
                    let held = self
                        .leases
                        .values()
                        .filter(|(owner, _)| owner == &device)
                        .count();
                    if held as u32 >= self.concurrency.unwrap_or(1) {
                        return reply(json!({"task":null}));
                    }
                }
                if self.withdrawn.contains(&device) && payload["reportWithdrawn"] == true {
                    return refuse(409, "desktop_qualification_hold");
                }
                let use_batch = self.protocol_v3
                    || payload["maxTasks"].as_u64().is_some_and(|m| m > 1)
                    || payload["inlineInputMaxBytes"]
                        .as_u64()
                        .is_some_and(|b| b > 0);
                let waiting = self.queued.entry(device.clone()).or_default();
                if *waiting == 0 {
                    return reply(if use_batch {
                        json!({"task":null,"tasks":[]})
                    } else {
                        json!({"task":null})
                    });
                }
                *waiting -= 1;
                let id = Uuid::new_v4().to_string();
                self.leases
                    .insert(id.clone(), (device.clone(), self.revision));
                let live = &self.sessions[&device];
                let mut task = json!({"id":id,"taskId":Uuid::new_v4().to_string(),
                    "deviceId":device,"sessionId":session,
                    "authorizationEpoch":self.epochs[&device],"generation":1,
                    "qualificationId":live.qualification,
                    "qualificationExpiresAt":live.qualification_expires,
                    "modelKey":MODEL,"configJson":"{}","configSha256":hash(b"{}"),
                    "inputSha256":hash(INPUT),"inputKind":"image","maxInputBytes":1024,
                    "expiresAt":self.stamp(60),"executionDeadline":self.stamp(120)});
                if self.protocol_v3 {
                    task["protocolVersion"] = 3.into();
                    task["priority"] = 10.into();
                    task["runtimeOptions"] = json!({ "maxResolution": 1280 });
                }
                reply(if use_batch {
                    json!({"task":task.clone(),"tasks":[task]})
                } else {
                    json!({"task":task})
                })
            }
            ("POST", "/api/desktop/worker/heartbeat", _) => {
                let id = payload["id"].as_str().unwrap_or_default();
                if held(&self.leases, id) == Some(self.revision) {
                    reply(json!({"accepted":true,"expiresAt":self.stamp(60)}))
                } else {
                    reply(json!({"accepted":false,"expiresAt":null}))
                }
            }
            ("POST", "/api/desktop/worker/session", _) => {
                // Enforce `DesktopRenewRequestSchema`: strictly `{ protocolVersion?, hardwareProfile?, sleepState? }`.
                const ALLOWED: [&str; 3] = ["protocolVersion", "hardwareProfile", "sleepState"];
                let Some(obj) = payload.as_object() else {
                    return refuse(400, "desktop_worker_payload_invalid");
                };
                if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
                    return refuse(400, "desktop_worker_payload_invalid");
                }
                if !self.protocol_v3 && !obj.is_empty() {
                    return refuse(400, "desktop_worker_payload_invalid");
                }
                let live = &self.sessions[&device];
                reply(json!({
                    "sessionId": live.id,
                    "workerToken": live.token,
                    "authorizationEpoch": self.epochs[&device],
                    "expiresAt": self.stamp(3600),
                    "scopes": ["library-inference"],
                    "modelKeys": [],
                    "protocolVersion": if self.protocol_v3 { 3 } else { 1 },
                }))
            }
            ("GET", _, Some((id, "input"))) => match held(&self.leases, id) {
                None => refuse(401, "desktop_lease_invalid"),
                Some(revision) if revision != self.revision => {
                    refuse(409, "desktop_pool_policy_changed")
                }
                Some(_) => (200, INPUT.to_vec()),
            },
            ("POST", "/api/desktop/worker/ready", _) => {
                // Enforce `DesktopReadyModelsSchema`: strictly `{ modelKeys, protocolVersion?, hardwareProfile?, sleepState? }`.
                const ALLOWED: [&str; 4] = [
                    "modelKeys",
                    "protocolVersion",
                    "hardwareProfile",
                    "sleepState",
                ];
                let Some(obj) = payload.as_object() else {
                    return refuse(400, "desktop_worker_payload_invalid");
                };
                if !obj.contains_key("modelKeys")
                    || obj.keys().any(|k| !ALLOWED.contains(&k.as_str()))
                {
                    return refuse(400, "desktop_worker_payload_invalid");
                }
                if let Some(sleep) = obj.get("sleepState") {
                    if !matches!(
                        sleep.as_str(),
                        Some("awake" | "paused" | "sleeping" | "offline")
                    ) {
                        return refuse(400, "desktop_worker_payload_invalid");
                    }
                }
                self.recorded_v3.push(("ready".into(), payload.clone()));
                reply(json!({"accepted":true,"modelKeys":obj["modelKeys"]}))
            }
            ("POST", "/api/desktop/worker/models", _) => {
                self.recorded_v3.push(("models".into(), payload.clone()));
                reply(
                    json!({"runtimeSourceRevision":"fixture","provider":payload["provider"],"models":[]}),
                )
            }
            ("PUT", _, Some((task_id, rest))) if rest.starts_with("artifacts/") => {
                let Some(seq) = rest
                    .strip_prefix("artifacts/")
                    .and_then(|s| s.parse::<u32>().ok())
                else {
                    return refuse(400, "desktop_worker_payload_invalid");
                };
                let query = path.split_once('?').map_or("", |(_, q)| q);
                let mut q_sha = None;
                let mut q_bytes = None;
                let mut q_artifact_id = None;
                for pair in query.split('&').filter(|p| !p.is_empty()) {
                    if let Some((k, v)) = pair.split_once('=') {
                        match k {
                            "sha256" => q_sha = Some(v),
                            "bytes" => q_bytes = Some(v),
                            "artifactId" => q_artifact_id = Some(v),
                            _ => {}
                        }
                    }
                }
                if q_sha != Some(raw_sha.as_str())
                    || q_bytes.and_then(|b| b.parse::<usize>().ok()) != Some(raw_len)
                {
                    return refuse(400, "desktop_worker_payload_invalid");
                }
                let artifact_id = if seq == 0 {
                    let id = q_artifact_id
                        .filter(|s| !s.is_empty())
                        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
                    self.artifacts.insert(task_id.to_owned(), (1, id.clone()));
                    id
                } else {
                    let Some((expected_seq, expected_id)) = self.artifacts.get_mut(task_id) else {
                        return refuse(400, "desktop_worker_payload_invalid");
                    };
                    if *expected_seq != seq || q_artifact_id != Some(expected_id.as_str()) {
                        return refuse(400, "desktop_worker_payload_invalid");
                    }
                    *expected_seq += 1;
                    expected_id.clone()
                };
                reply(json!({
                    "accepted": true,
                    "artifactId": artifact_id,
                    "sequence": seq,
                    "sha256": raw_sha,
                    "bytes": raw_len as u64,
                }))
            }
            ("POST", _, Some((id, kind @ ("result" | "fail")))) => {
                let kind = if kind == "result" { "result" } else { "fail" };
                if kind == "result" {
                    // Enforce `DesktopResultSchema`: strictly `{ result, resultKind?, resultSha256?, resultBytes?, artifactId? }`.
                    const ALLOWED: [&str; 5] = [
                        "result",
                        "resultKind",
                        "resultSha256",
                        "resultBytes",
                        "artifactId",
                    ];
                    let Some(obj) = payload.as_object() else {
                        return refuse(400, "desktop_worker_payload_invalid");
                    };
                    if !obj.get("result").is_some_and(|r| r.is_object())
                        || obj.keys().any(|k| !ALLOWED.contains(&k.as_str()))
                    {
                        return refuse(400, "desktop_worker_payload_invalid");
                    }
                    if let Some(rk) = obj.get("resultKind") {
                        if !matches!(
                            rk.as_str(),
                            Some("json" | "binary-base64" | "artifact-upload")
                        ) {
                            return refuse(400, "desktop_worker_payload_invalid");
                        }
                    }
                    if let Some(sha) = obj.get("resultSha256") {
                        let valid_sha = sha.as_str().is_some_and(|s| {
                            s.len() == 64
                                && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        });
                        if !valid_sha {
                            return refuse(400, "desktop_worker_payload_invalid");
                        }
                    }
                    self.recorded_v3.push(("result".into(), payload.clone()));
                }
                self.reports.entry(device.clone()).or_default().push(kind);
                if kind == "fail" {
                    let code = payload["code"].as_str().unwrap_or_default();
                    self.failures.push(code.to_owned());
                }
                match held(&self.leases, id) {
                    None => reply(json!({"accepted":false})),
                    Some(revision) if revision != self.revision => {
                        refuse(409, "desktop_pool_policy_changed")
                    }
                    Some(_) => {
                        self.leases.remove(id);
                        if kind == "result" {
                            *self.completed.entry(device).or_default() += 1;
                        }
                        reply(json!({"accepted":true}))
                    }
                }
            }
            _ => refuse(404, "Not Found"),
        }
    }
}

fn serve(mut stream: TcpStream, state: &StdMutex<State>) -> Option<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut bytes = Vec::new();
    let end = loop {
        let mut part = [0; 4096];
        let count = stream.read(&mut part).ok().filter(|count| *count > 0)?;
        bytes.extend_from_slice(&part[..count]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |value| value.trim().parse().unwrap());
            if bytes.len() >= end + 4 + length {
                break end;
            }
        }
    };
    let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let mut request = head.lines().next()?.split(' ');
    let (method, path) = (request.next()?, request.next()?);
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    if path.ends_with("/worker/claim") {
        let delay = {
            let mut state = state.lock().unwrap();
            state.claims_received += 1;
            state.claim_times.push(std::time::Instant::now());
            state.claim_delay
        };
        std::thread::sleep(delay);
    }
    let (status, body, date) = {
        let mut state = state.lock().unwrap();
        let (status, body) = state.respond(
            method,
            path,
            header("authorization"),
            header("x-frameleaf-desktop-proof"),
            &bytes[end + 4..],
        );
        let date = state
            .now()
            .format(&time::format_description::well_known::Rfc2822)
            .unwrap();
        let date = match state.dateless {
            true => String::new(),
            false => format!("Date: {date}\r\n"),
        };
        (status, body, date)
    };
    // As every real server: the response says what time the server thinks it is.
    let head = format!(
        "HTTP/1.1 {status} Fixture\r\n{date}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).ok()?;
    stream.write_all(&body).ok()
}

pub(crate) struct FakeServer {
    url: String,
    state: Arc<StdMutex<State>>,
}
pub(crate) struct Device {
    id: String,
    identity: DeviceIdentity,
    saved: SavedConnection,
}
impl FakeServer {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let state = Arc::new(StdMutex::new(State::default()));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = shared.clone();
                std::thread::spawn(move || serve(stream, &state));
            }
        });
        Self { url, state }
    }
    /// A computer enrolled and approved for AI work, with its own installation key.
    pub(crate) fn enrol(&self) -> Device {
        let id = Uuid::new_v4().to_string();
        self.state.lock().unwrap().epochs.insert(id.clone(), 1);
        Device {
            saved: SavedConnection {
                server: self.url.clone(),
                server_id: "fixture-server".into(),
                account_id: "fixture-account".into(),
                name: "Fixture".into(),
                token: "fixture".into(),
                device_name: "Fixture".into(),
                mode: "client-worker".into(),
                device_id: Some(id.clone()),
                network_id: None,
                signed_in_at: None,
            },
            identity: DeviceIdentity::generate(),
            id,
        }
    }
    /// Issue a worker session the way `transport::issue_worker_session` does, with this device's key.
    pub(crate) async fn session(&self, device: &Device) -> Result<WorkerTransport, String> {
        let saved = &device.saved;
        let client = transport::client()?;
        // As `worker_setup::refresh_session`: the capabilities reply shows the server's clock.
        let capabilities = transport::capabilities(&client, saved)
            .await?
            .ok_or("desktop_protocol_unsupported")?;
        let skew = capabilities.clock_skew_ms;
        let notice = capabilities.features.worker_withdrawal_notice;
        let several = capabilities.features.worker_concurrent_leases;
        let worker =
            transport::issue_worker_session_as(&client, saved, &device.identity, &capabilities)
                .await?;
        Ok(WorkerTransport::over(Connection {
            client,
            streaming_client: None,
            base: normalize_server(&saved.server)?,
            reserved: worker.next_sequence,
            worker,
            identity: serde_json::from_value(serde_json::to_value(&device.identity).unwrap())
                .unwrap(),
            checkpoint: |_, _| Ok(()),
            clock: Arc::default(),
            report_withdrawn: false,
            concurrent_leases: false,
        })
        .with_clock_skew(skew)
        // As `worker_setup::prepare_on`: several leases only where the server offers them.
        .with_concurrent_leases(several)
        // As `worker_setup::prepare_on`: only a server that advertises the notice is asked.
        .with_withdrawal_notice(notice)
        .with_protocol_v3(capabilities.worker_protocol_v3))
    }
    /// The qualification the server holds for this worker's session, as `prepare` would obtain it.
    pub(crate) async fn qualification(&self, worker: &WorkerTransport) -> AcceptedQualification {
        let connection = worker.0.lock().await;
        let state = self.state.lock().unwrap();
        // A session the server has since deleted has no qualification; its claims are refused anyway.
        let (id, expires) = state
            .sessions
            .get(&connection.worker.device_id)
            .filter(|session| session.id == connection.worker.session_id)
            .map_or((Uuid::new_v4().to_string(), state.stamp(600)), |session| {
                (
                    session.qualification.clone(),
                    session.qualification_expires.clone(),
                )
            });
        AcceptedQualification {
            authority: ChallengeAuthority::from_worker(&connection.worker),
            id,
            model_key: MODEL.into(),
            config_sha256: hash(b"{}"),
            input_kind: InputKind::Image,
            binding_sha256: "a".repeat(64),
            manifest_sha256: "b".repeat(64),
            runtime_fingerprint: "c".repeat(64),
            report_sha256: "d".repeat(64),
            qualified_at: millis(&expires).unwrap() - 600_000,
            expires_at: millis(&expires).unwrap(),
        }
    }
    /// `setHousehold` on the server: a new epoch for this device, its session deleted, and a new
    /// household revision for everyone.
    pub(crate) fn toggle_household(&self, device: &Device) {
        let mut state = self.state.lock().unwrap();
        *state.epochs.get_mut(&device.id).unwrap() += 1;
        state.sessions.remove(&device.id);
        state.revision += 1;
    }
    pub(crate) fn revoke(&self, device: &Device) {
        let mut state = self.state.lock().unwrap();
        state.revoked.insert(device.id.clone());
        state.sessions.remove(&device.id);
    }
    pub(crate) fn queue(&self, device: &Device, tasks: u32) {
        *self
            .state
            .lock()
            .unwrap()
            .queued
            .entry(device.id.clone())
            .or_default() += tasks;
    }
    /// Answer this device's next request whose path contains `path` with exactly this reply.
    pub(crate) fn respond_next(&self, device: &Device, path: &str, status: u16, body: Value) {
        self.state
            .lock()
            .unwrap()
            .forced
            .entry(device.id.clone())
            .or_default()
            .push_back((path.into(), status, body.to_string()));
    }
    /// Put the server's clock this many seconds ahead of this computer's (negative: behind).
    pub(crate) fn set_clock_offset(&self, seconds: i64) {
        self.state.lock().unwrap().clock_offset = seconds;
    }
    /// Let a desktop hold up to this many leases at once, and advertise it, from now on.
    pub(crate) fn offer_concurrent_leases(&self, concurrency: u32) {
        self.state.lock().unwrap().concurrency = Some(concurrency);
    }
    /// Keep every claim waiting this long for its answer.
    pub(crate) fn slow_claims(&self, delay: std::time::Duration) {
        self.state.lock().unwrap().claim_delay = delay;
    }
    /// When each claim arrived.
    pub(crate) fn claim_times(&self) -> Vec<std::time::Instant> {
        self.state.lock().unwrap().claim_times.clone()
    }
    /// How many claims have arrived, answered or not.
    pub(crate) fn claims_received(&self) -> u32 {
        self.state.lock().unwrap().claims_received
    }
    /// The `slots` and the `waitMs` of the claims so far.
    pub(crate) fn claims(&self) -> (Vec<u64>, Vec<u64>) {
        let state = self.state.lock().unwrap();
        (state.slots.clone(), state.waits.clone())
    }
    /// Advertise `workerProtocolV3: true` on `/api/desktop/capabilities`.
    pub(crate) fn offer_protocol_v3(&self) {
        self.state.lock().unwrap().protocol_v3 = true;
    }
    /// Recorded v3 payloads seen by the fake server.
    pub(crate) fn recorded_v3(&self) -> Vec<(String, Value)> {
        self.state.lock().unwrap().recorded_v3.clone()
    }
    /// Understand and advertise the withdrawal notice from now on.
    pub(crate) fn offer_withdrawal_notice(&self) {
        self.state.lock().unwrap().withdrawal_notice = true;
    }
    /// Answer without a `Date` header from now on.
    pub(crate) fn without_date(&self, dateless: bool) {
        self.state.lock().unwrap().dateless = dateless;
    }
    /// As the server after three failed tasks in a row: withdraw the model from this device.
    pub(crate) fn withdraw_model(&self, device: &Device) {
        self.state
            .lock()
            .unwrap()
            .withdrawn
            .insert(device.id.clone());
    }
    /// Every `fail` code the server was sent, in order.
    pub(crate) fn failures(&self) -> Vec<String> {
        self.state.lock().unwrap().failures.clone()
    }
    /// The last path component of every authenticated request, in the order handled.
    pub(crate) fn handled(&self) -> Vec<String> {
        let state = self.state.lock().unwrap();
        let last = |path: &String| path.rsplit('/').next().unwrap_or_default().to_owned();
        state.handled.iter().map(last).collect()
    }
    pub(crate) fn completed(&self, device: &Device) -> u32 {
        let state = self.state.lock().unwrap();
        state.completed.get(&device.id).copied().unwrap_or(0)
    }
    pub(crate) fn sessions_issued(&self, device: &Device) -> u32 {
        let state = self.state.lock().unwrap();
        state.issued.get(&device.id).copied().unwrap_or(0)
    }
    /// Every result or failure report from this device that the server authenticated, in order.
    pub(crate) fn reports(&self, device: &Device) -> Vec<&'static str> {
        let state = self.state.lock().unwrap();
        state.reports.get(&device.id).cloned().unwrap_or_default()
    }
}

#[test]
fn only_named_refusals_are_translated_for_the_worker_loop() {
    for (status, message, expected) in [
        (
            401,
            "desktop_worker_credential_invalid",
            "worker_session_rejected",
        ),
        (401, "desktop_lease_invalid", "worker_lease_refused"),
        (
            403,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
        (403, "desktop_worker_lan_required", "worker_lan_required"),
        (409, "desktop_pool_policy_changed", "worker_policy_changed"),
        // Anything unnamed stays opaque.
        (401, "", "server_http_401"),
        (409, "desktop_pool_route_changed", "server_http_409"),
        (500, "Internal server error", "server_http_500"),
    ] {
        assert_eq!(worker_refusal(status, message), expected);
    }
}

#[tokio::test]
async fn a_household_toggle_rejects_the_old_session_and_a_new_one_works() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.queue(&device, 1);
    server.toggle_household(&device);
    assert_eq!(
        worker.claim_many(&[&qualification]).await.err().as_deref(),
        Some("worker_session_rejected")
    );
    // The device itself is still approved: issuing a session under the new epoch succeeds.
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    let (_, task) = worker.claim_many(&[&qualification]).await.unwrap().unwrap();
    assert_eq!(task.authorization_epoch, 2);
    assert_eq!(worker.input(&task, &qualification).await.unwrap(), INPUT);
}

#[tokio::test]
async fn a_revoked_device_cannot_obtain_a_new_session() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.revoke(&device);
    assert_eq!(
        worker.claim_many(&[&qualification]).await.err().as_deref(),
        Some("worker_session_rejected")
    );
    // Named, and not the session refusal the worker answers by asking for another session.
    assert_eq!(
        server.session(&device).await.err().as_deref(),
        Some("worker_device_refused")
    );
}

#[tokio::test]
async fn task_refusals_keep_their_reason_and_unnamed_errors_stay_opaque() {
    let server = FakeServer::start();
    let device = server.enrol();
    let other = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.queue(&device, 2);
    let claim = || async {
        let claimed = worker.claim_many(&[&qualification]).await;
        claimed.unwrap().unwrap().1
    };

    // Another computer's household change: this session stays, the lease's policy revision does not.
    let task = claim().await;
    server.toggle_household(&other);
    assert_eq!(
        worker.input(&task, &qualification).await.err().as_deref(),
        Some("worker_policy_changed")
    );
    let result = worker.complete(&task, &json!({}), &qualification).await;
    assert_eq!(result.err().as_deref(), Some("worker_policy_changed"));

    // A lease the server no longer knows.
    let mut unknown = claim().await;
    unknown.id = Uuid::new_v4().to_string();
    assert_eq!(
        worker
            .input(&unknown, &qualification)
            .await
            .err()
            .as_deref(),
        Some("worker_lease_refused")
    );

    for (status, body, expected) in [
        (
            403,
            json!({"message":"desktop_pool_policy_required"}),
            "worker_policy_required",
        ),
        (
            403,
            json!({"message":"desktop_worker_lan_required"}),
            "worker_lan_required",
        ),
        (
            409,
            json!({"message":"desktop_pool_policy_changed"}),
            "worker_policy_changed",
        ),
        (
            500,
            json!({"message":"Internal server error"}),
            "server_http_500",
        ),
        (502, json!("<html>Bad Gateway</html>"), "server_http_502"),
    ] {
        server.respond_next(&device, "/claim", status, body);
        assert_eq!(
            worker.claim_many(&[&qualification]).await.err().as_deref(),
            Some(expected)
        );
    }
}

#[tokio::test]
async fn a_result_is_not_sent_once_the_last_granted_lease_has_run_out() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.queue(&device, 1);
    let claimed = worker.claim_many(&[&qualification]).await;
    let mut task = claimed.unwrap().unwrap().1;
    task.expires_at = stamp(-1);
    let result = worker.complete(&task, &json!({}), &qualification).await;
    assert_eq!(result.err().as_deref(), Some("worker_lease_expired"));
    assert!(server.reports(&device).is_empty());
    // A heartbeat extends the same lease, and the result is then accepted under it.
    assert!(worker.heartbeat(&mut task, &qualification).await.unwrap());
    let result = worker.complete(&task, &json!({}), &qualification).await;
    assert_eq!(result, Ok(true));
    assert_eq!(server.reports(&device), ["result"]);
}

#[tokio::test]
async fn a_wrong_clock_on_this_computer_does_not_stop_the_worker() {
    // The server's clock is an hour ahead of this computer's, then a day behind it.
    for offset in [3600, -86_400] {
        let server = FakeServer::start();
        server.set_clock_offset(offset);
        let device = server.enrol();
        // The server refuses requests timed two minutes from its own clock, and every deadline
        // it sends is on its own clock.
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 1);
        let claimed = worker.claim_many(&[&qualification]).await;
        let (_, mut task) = claimed.unwrap().expect("the queued task");
        assert_eq!(worker.input(&task, &qualification).await.unwrap(), INPUT);
        assert!(worker.heartbeat(&mut task, &qualification).await.unwrap());
        let result = worker.complete(&task, &json!({}), &qualification).await;
        assert_eq!(result, Ok(true), "{offset}");
        assert_eq!(server.completed(&device), 1);
    }
}

#[test]
fn the_clock_difference_is_read_from_the_date_header_and_small_ones_are_ignored() {
    let local = 1_795_118_400_000; // 2026-11-19T20:00:00Z
    let skew = |date| transport::clock_skew_from(Some(date), local);
    // As servers write it, and as RFC 2822 does.
    assert_eq!(skew("Thu, 19 Nov 2026 20:00:00 GMT"), Some(0));
    assert_eq!(skew("Thu, 19 Nov 2026 20:00:20 GMT"), Some(0));
    assert_eq!(skew("Thu, 19 Nov 2026 19:59:40 +0000"), Some(0));
    // A real difference, plus the two seconds `Date` can be behind.
    assert_eq!(skew("Thu, 19 Nov 2026 21:00:00 GMT"), Some(3_602_000));
    assert_eq!(skew("Wed, 18 Nov 2026 20:00:00 GMT"), Some(-86_398_000));
    // Nothing usable: the last known difference stays.
    assert_eq!(skew("yesterday"), None);
    assert_eq!(transport::clock_skew_from(None, local), None);
}

#[tokio::test]
async fn signed_requests_reach_the_server_one_at_a_time_in_sequence_order() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.queue(&device, 1);
    let claimed = worker.claim_many(&[&qualification]).await;
    let (_, task) = claimed.unwrap().unwrap();
    // Heartbeats and the result asked for at the same moment, many times over.
    let mut beats = Vec::new();
    for _ in 0..8 {
        let mut lease = task.clone();
        let (worker, qualification) = (&worker, &qualification);
        beats.push(async move { worker.heartbeat(&mut lease, qualification).await });
    }
    let later = beats.split_off(4);
    let (done, all) = (json!({}), [&qualification]);
    let (first, second, result, third) = tokio::join!(
        futures_util::future::join_all(beats),
        futures_util::future::join_all(later),
        worker.complete(&task, &done, &qualification),
        worker.claim_many(&all),
    );
    // None was refused for arriving after a higher sequence number.
    assert!(
        first.iter().chain(&second).all(|beat| beat.is_ok()),
        "{first:?} {second:?}"
    );
    assert_eq!(result, Ok(true));
    assert!(third.is_ok());
    // All eleven passed the server's sequence check: the claim, eight heartbeats, the result
    // and the second claim.
    let handled = server.handled();
    assert_eq!(handled.len(), 11, "{handled:?}");
    assert_eq!(
        handled.iter().filter(|path| *path == "heartbeat").count(),
        8
    );
}

#[tokio::test]
async fn a_new_field_in_a_reply_is_ignored() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    // A heartbeat acknowledgement and a claim from a newer server.
    server.queue(&device, 1);
    let claimed = worker.claim_many(&[&qualification]).await;
    let (_, mut task) = claimed.unwrap().unwrap();
    server.respond_next(
        &device,
        "/heartbeat",
        200,
        json!({"accepted":true,"expiresAt":stamp(60),"somethingNew":1}),
    );
    assert!(worker.heartbeat(&mut task, &qualification).await.unwrap());
}

#[tokio::test]
async fn a_refused_timestamp_is_a_clock_problem_and_the_next_request_is_timed_right() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    // The server's clock is now ten minutes from this computer's, which the worker has not
    // seen yet: its next request is timed wrong, and refused for that, not for its credential.
    server.set_clock_offset(600);
    assert_eq!(
        worker.maintain_session().await.err().as_deref(),
        None,
        "nothing is sent while the session is current"
    );
    let source = "0".repeat(40);
    assert_eq!(
        worker
            .model_inventory_v3(&source, "CPUExecutionProvider", None)
            .await
            .err()
            .as_deref(),
        Some("clock_invalid")
    );
    // That refusal carried the server's time: the same session's next request is accepted.
    let again = worker
        .model_inventory_v3(&source, "CPUExecutionProvider", None)
        .await;
    assert_ne!(again.err().as_deref(), Some("clock_invalid"));
    // It passed the server's credential and timestamp checks: only then is a request recorded.
    assert_eq!(server.handled(), ["models"]);
    let _ = qualification;
    // At session issue a refused timestamp is the clock too, never "this device is refused".
    let client = transport::client().unwrap();
    let mut capabilities = transport::capabilities(&client, &device.saved)
        .await
        .unwrap()
        .unwrap();
    capabilities.clock_skew_ms = 0;
    let stale =
        transport::issue_worker_session_as(&client, &device.saved, &device.identity, &capabilities)
            .await;
    assert_eq!(stale.err().as_deref(), Some("clock_invalid"));
}

#[tokio::test]
async fn a_claim_learns_of_a_withdrawn_model_only_from_a_server_that_offers_the_notice() {
    let server = FakeServer::start();
    let device = server.enrol();
    server.queue(&device, 1);
    server.withdraw_model(&device);
    // A server that does not advertise the notice is not sent the field (it would refuse the
    // whole claim): the claim behaves as it always did.
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    assert!(worker
        .claim_many(&[&qualification])
        .await
        .unwrap()
        .is_some());
    // One that advertises it is asked, and says at once that a model was withdrawn.
    server.queue(&device, 1);
    server.offer_withdrawal_notice();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    assert_eq!(
        worker.claim_many(&[&qualification]).await.err().as_deref(),
        Some("worker_model_withdrawn")
    );
}

#[tokio::test]
async fn after_this_computers_clock_moves_the_server_time_is_read_again_before_any_deadline() {
    let server = FakeServer::start();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.queue(&device, 1);
    let claimed = worker.claim_many(&[&qualification]).await;
    let (_, task) = claimed.unwrap().unwrap();
    // In the middle of the task the OS corrects this computer's clock. The difference the
    // worker held is now wrong by an hour: judged by it, the lease would look long expired.
    worker.1.set(3_600_000);
    worker.1.set_back_an_hour_ago();
    assert!(worker.1.suspect());
    // The result is not judged by the stale difference: the server is asked the time first.
    let result = worker.complete(&task, &json!({}), &qualification).await;
    assert_eq!(result, Ok(true));
    assert!(!worker.1.suspect());
    assert_eq!(worker.1.skew_ms(), 0);

    // An answer with no `Date` can't confirm a correction that was in use: nothing is judged
    // by it, and the next call asks again.
    server.queue(&device, 1);
    worker.1.set(3_600_000);
    worker.1.set_back_an_hour_ago();
    server.without_date(true);
    assert_eq!(
        worker.claim_many(&[&qualification]).await.err().as_deref(),
        Some("worker_request_interrupted")
    );
    assert!(worker.1.suspect());
    server.without_date(false);
    assert!(worker
        .claim_many(&[&qualification])
        .await
        .unwrap()
        .is_some());
    assert_eq!(worker.1.skew_ms(), 0);
    // With no correction in use, a server that never sends `Date` is worked with as before.
    worker.1.set_back_an_hour_ago();
    server.without_date(true);
    assert!(worker
        .claim_many(&[&qualification])
        .await
        .unwrap()
        .is_none());
    server.without_date(false);

    // When the server can't be asked, nothing is judged by a difference that may not hold: the
    // call fails like any request that did not get through, not as an expired qualification.
    let unreachable = WorkerTransport::over(Connection {
        base: Url::parse("http://127.0.0.1:1/").unwrap(),
        ..worker.0.into_inner()
    });
    unreachable.1.set(3_600_000);
    unreachable.1.set_back_an_hour_ago();
    assert_eq!(
        unreachable
            .claim_many(&[&qualification])
            .await
            .err()
            .as_deref(),
        Some("worker_request_interrupted")
    );
}

#[tokio::test]
async fn slots_are_sent_only_to_a_server_that_lets_a_desktop_hold_several_leases() {
    let server = FakeServer::start();
    let device = server.enrol();
    server.queue(&device, 2);
    // A server from before several leases refuses a claim that carries `slots`: it is never
    // sent the field, whatever room this computer has, and gives one task as it always did.
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    let claimed = worker.claim_with(&[&qualification], Some(4), 20_000).await;
    assert!(claimed.unwrap().is_some());
    assert_eq!(server.claims(), (vec![], vec![20_000]));
    // One that offers them is told how many more tasks there is room for, and hands over a
    // new lease each time until this desktop holds as many as the task allows.
    server.offer_concurrent_leases(2);
    let worker = server.session(&device).await.unwrap();
    let qualification = server.qualification(&worker).await;
    server.queue(&device, 3);
    let first = worker.claim_with(&[&qualification], Some(4), 20_000).await;
    let second = worker.claim_with(&[&qualification], Some(3), 0).await;
    let third = worker.claim_with(&[&qualification], Some(2), 0).await;
    let (first, second) = (first.unwrap().unwrap().1, second.unwrap().unwrap().1);
    assert_ne!(first.id, second.id);
    assert!(third.unwrap().is_none());
    assert_eq!(server.claims(), (vec![4, 3, 2], vec![20_000, 20_000, 0, 0]));
}

#[test]
fn canonical_json_matches_server_golden_sha256_vectors() {
    use sha2::{Digest, Sha256};

    let sha_hex = |text: &str| format!("{:x}", Sha256::digest(text.as_bytes()));
    let a64 = "a".repeat(64);
    let b64 = "b".repeat(64);
    let c64 = "c".repeat(64);
    let d64 = "d".repeat(64);
    let e64 = "e".repeat(64);

    let vectors: Vec<(&str, serde_json::Value, String, &str)> = vec![
        (
            "sorted nested keys, primitives, arrays, and -0 normalization",
            serde_json::json!({
                "z": true,
                "a": 1,
                "m": [null, false, 0, -0.0, 0.5, { "d": "text", "b": "line\n\"quoted\"" }],
                "nested": { "b": "café 日本語", "a": 1280 },
            }),
            r#"{"a":1,"m":[null,false,0,0,0.5,{"b":"line\n\"quoted\"","d":"text"}],"nested":{"a":1280,"b":"café 日本語"},"z":true}"#.to_string(),
            "2c8ed27dec85443ca020c0cc7c09716559489eb164f7d0696e360d3f54535a98",
        ),
        (
            "v1 model identity payload",
            serde_json::json!({
                "protocolVersion": 1,
                "entries": {
                    "ocr": {
                        "detection": { "modelName": "PP-OCRv6_small", "options": { "maxResolution": 1280, "minScore": 0.5 } },
                        "recognition": { "modelName": "PP-OCRv6_small", "options": { "minScore": 0.8 } },
                    },
                },
                "models": [
                    {
                        "name": "PP-OCRv6_small",
                        "task": "ocr",
                        "type": "detection",
                        "artifacts": { "detection/model.onnx": a64 },
                    },
                ],
                "preprocessingSha256": b64,
            }),
            format!(
                r#"{{"entries":{{"ocr":{{"detection":{{"modelName":"PP-OCRv6_small","options":{{"maxResolution":1280,"minScore":0.5}}}},"recognition":{{"modelName":"PP-OCRv6_small","options":{{"minScore":0.8}}}}}}}},"models":[{{"artifacts":{{"detection/model.onnx":"{a64}"}},"name":"PP-OCRv6_small","task":"ocr","type":"detection"}}],"preprocessingSha256":"{b64}","protocolVersion":1}}"#
            ),
            "630940e01f7e4104c20dadf74f0fa1e3b64d17508f0641d82e6a3bed49f05111",
        ),
        (
            "v3 decoupled model identity payload",
            serde_json::json!({
                "protocolVersion": 3,
                "workload": "description",
                "models": [
                    {
                        "name": "Qwen3.5-4B",
                        "task": "image-enrichment",
                        "type": "visual",
                        "artifacts": {
                            "visual/mmproj.gguf": c64,
                            "visual/model.gguf": d64,
                        },
                    },
                ],
                "preprocessingSha256": e64,
            }),
            format!(
                r#"{{"models":[{{"artifacts":{{"visual/mmproj.gguf":"{c64}","visual/model.gguf":"{d64}"}},"name":"Qwen3.5-4B","task":"image-enrichment","type":"visual"}}],"preprocessingSha256":"{e64}","protocolVersion":3,"workload":"description"}}"#
            ),
            "979bd9c7961fc775f8e0ff029ab97e87e8a9b751c99a7a66d8682758b50fa22e",
        ),
    ];

    for (name, value, expected_json, expected_sha) in vectors {
        let actual = serde_json_canonicalizer::to_string(&value).expect(name);
        assert_eq!(actual, expected_json, "{name}");
        assert_eq!(sha_hex(&actual), expected_sha, "{name}");
    }
}

#[tokio::test]
async fn protocol_v3_negotiation_and_result_envelopes_work_end_to_end() {
    let server = FakeServer::start();
    server.offer_protocol_v3();
    let device = server.enrol();
    let worker = server.session(&device).await.unwrap();
    assert!(worker.is_protocol_v3().await);

    let caps = transport::capabilities(&transport::client().unwrap(), &device.saved)
        .await
        .unwrap()
        .unwrap();
    assert!(caps.worker_protocol_v3);

    let profile =
        crate::hardware_profile::probe_live(crate::hardware_profile::HardwareContext::default());

    let inventory = worker
        .model_inventory_v3("rev-1", "CoreMLExecutionProvider", Some(&profile))
        .await
        .unwrap();
    assert_eq!(inventory["provider"], "CoreMLExecutionProvider");

    let providers = vec![
        "CoreMLExecutionProvider".to_owned(),
        "CPUExecutionProvider".to_owned(),
    ];
    assert!(worker
        .register_ready_v3(
            &["key-1".to_owned()],
            Some(&providers),
            Some(&profile),
            Some(true),
        )
        .await
        .unwrap()
        .is_some());

    // Strict `DirectTask` claim via `claim_batch_tracked` with stripped configJson & top-level v3 fields.
    server.queue(&device, 1);
    let claimed = worker
        .claim_batch_tracked(&[MODEL.to_owned()], 1, None, 0, 0, None, None)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].config_json, "{}");
    assert!(claimed[0].config_sha256.is_some());
    assert!(claimed[0].input_sha256.is_some());
    assert_eq!(claimed[0].protocol_version, Some(3));
    assert_eq!(claimed[0].priority, Some(10));
    assert_eq!(
        claimed[0].runtime_options,
        Some(json!({ "maxResolution": 1280 }))
    );

    let lease_id = claimed[0].id.clone();
    let task = DirectTask {
        id: lease_id.clone(),
        task_id: Uuid::new_v4().to_string(),
        model_key: MODEL.into(),
        config_json: "{}".into(),
        config_sha256: None,
        input_sha256: None,
        input_kind: InputKind::Image,
        max_input_bytes: 1024,
        input_base64: None,
        qualification_id: None,
        qualification_expires_at: None,
        protocol_version: Some(3),
        priority: Some(10),
        runtime_options: Some(json!({ "maxResolution": 1280 })),
        input_grant: None,
        expires_at: stamp(60),
        execution_deadline: stamp(120),
    };

    // BinaryBase64 exceeding MAX_V3_BINARY_RESULT (8 MiB) must fail locally before transport.
    let too_big = vec![0xABu8; MAX_V3_BINARY_RESULT + 1];
    assert_eq!(
        worker
            .complete_direct_envelope(
                &task,
                &DirectResultEnvelope::BinaryBase64 {
                    bytes: &too_big,
                    mime_type: Some("image/png"),
                    metadata: None,
                },
            )
            .await
            .unwrap_err(),
        "worker_result_too_large"
    );

    // Valid BinaryBase64 envelope (< 8 MiB) delivers strict DesktopResultSchema payload.
    let small_png = b"\x89PNG\r\n\x1a\nfixture-bytes";
    assert!(worker
        .complete_direct_envelope(
            &task,
            &DirectResultEnvelope::BinaryBase64 {
                bytes: small_png,
                mime_type: Some("image/png"),
                metadata: Some(&json!({ "width": 64, "height": 64 })),
            },
        )
        .await
        .unwrap());

    // Re-insert lease for PUT artifact upload + ArtifactUpload result envelope.
    {
        let mut state = server.state.lock().unwrap();
        let rev = state.revision;
        state
            .leases
            .insert(lease_id.clone(), (device.id.clone(), rev));
    }
    let artifact_bytes = vec![0x5Au8; MAX_V3_BINARY_RESULT + 1024];
    let upload = worker
        .upload_task_artifact(&task.id, 0, None, &artifact_bytes)
        .await
        .unwrap();
    assert!(upload.accepted);
    assert!(Uuid::parse_str(&upload.artifact_id).is_ok());
    assert_eq!(upload.sequence, 1);
    assert_eq!(upload.bytes, artifact_bytes.len() as u64);

    assert!(worker
        .complete_direct_envelope(
            &task,
            &DirectResultEnvelope::ArtifactUpload {
                artifact_id: &upload.artifact_id,
                sha256: &upload.sha256,
                bytes: upload.bytes,
                mime_type: Some("audio/wav"),
                metadata: Some(&json!({ "durationMs": 500 })),
            },
        )
        .await
        .unwrap());

    let recorded = server.recorded_v3();
    assert_eq!(recorded[0].0, "models");
    assert_eq!(recorded[0].1["protocolVersion"], 3);
    assert_eq!(
        recorded[0].1["hardwareProfile"]["platform"],
        profile.platform
    );
    assert_eq!(recorded[1].0, "ready");
    assert_eq!(recorded[1].1["protocolVersion"], 3);
    assert_eq!(recorded[1].1["sleepState"], "sleeping");
    assert!(recorded[1].1.get("sleeping").is_none());
    assert!(recorded[1].1.get("providers").is_none());
    assert_eq!(recorded[2].0, "result");
    assert_eq!(recorded[2].1["resultKind"], "binary-base64");
    assert_eq!(recorded[2].1["result"]["mimeType"], "image/png");
    assert_eq!(
        recorded[2].1["result"]["base64"],
        STANDARD.encode(small_png)
    );
    assert_eq!(recorded[2].1["resultBytes"], small_png.len());
    assert_eq!(recorded[3].0, "result");
    assert_eq!(recorded[3].1["resultKind"], "artifact-upload");
    assert_eq!(recorded[3].1["artifactId"], upload.artifact_id);
    assert_eq!(recorded[3].1["result"]["artifactId"], upload.artifact_id);
    assert_eq!(recorded[3].1["result"]["mimeType"], "audio/wav");
}
