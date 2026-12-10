//! A repository in an S3 bucket (Wasabi through Frameleaf Cloud, or a bucket the owner brings), signed
//! with AWS Signature Version 4. Restores read blobs by Range GET.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::store::{ByteRange, Store, StoredObject};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

pub struct S3Options {
    /// The provider's address, used path-style: `<endpoint>/<bucket>/<key>`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Put in front of every object name, for example `r/v1/<vault>/`.
    pub prefix: String,
    /// Asked before every request, so credentials that last minutes serve runs that last days. The flag is
    /// true when the provider has just said the last ones expired.
    pub credentials: Box<dyn Fn(bool) -> Result<S3Credentials> + Send + Sync>,
    /// Bytes per second to send at most, or None for no limit. Read as the upload goes.
    pub upload_limit: Option<UploadLimit>,
    /// Waits between tries after a network error, 429 or 5xx.
    pub retry_delays: Vec<Duration>,
    /// Objects larger than this are sent as multipart uploads in parts of this size.
    pub part_size: usize,
    /// Base deadline for a PUT request, extended for payload size and any upload rate limit.
    pub part_timeout: Duration,
    /// Optional cancellation flag checked before requests, retries, and throttled upload slices.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl S3Options {
    pub fn new(
        endpoint: &str,
        region: &str,
        bucket: &str,
        credentials: Box<dyn Fn(bool) -> Result<S3Credentials> + Send + Sync>,
    ) -> Self {
        S3Options {
            endpoint: endpoint.into(),
            region: region.into(),
            bucket: bucket.into(),
            prefix: String::new(),
            credentials,
            upload_limit: None,
            retry_delays: vec![Duration::from_secs(1), Duration::from_secs(4)],
            part_size: 8 * 1024 * 1024,
            part_timeout: CONTROL_TIMEOUT,
            cancel: None,
        }
    }
}

pub type UploadLimit = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

const SLICE: usize = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(120);
/// Upper bound on full-object / range GET transfers (30 minutes), allowing 64 MiB packs at slow links
/// while still preventing an indefinitely wedged socket.
const OBJECT_GET_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Assumed floor transfer speed (64 KiB/s) when sizing PUT deadlines without a lower upload limit.
const MIN_PUT_RATE: u64 = 64 * 1024;
/// Upper bound on computed PUT deadlines so extreme rate limits cannot overflow `Duration`.
const MAX_PUT_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const EXPIRED: [&str; 4] = [
    "ExpiredToken",
    "InvalidToken",
    "RequestExpired",
    "InvalidAccessKeyId",
];

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// `encodeURIComponent`, then `!'()*` as well: everything but `A-Z a-z 0-9 - _ . ~` is percent-encoded.
pub fn uri_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        if let Some(semi) = rest.find(';') {
            let entity = &rest[1..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &rest[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find('<')? + start;
    xml[end..]
        .starts_with(&format!("</{name}>"))
        .then(|| unescape_xml(&xml[start..end]))
}

fn parse_retry_after(header: Option<&str>) -> Option<Duration> {
    let secs = header?.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(secs.min(60)))
}

fn jitter_delay(base: Duration) -> Duration {
    if base.is_zero() {
        return base;
    }
    // Jitter within [0.75, 1.25] of the base delay to avoid synchronized retry storms.
    let factor = 0.75 + (rand::thread_rng().next_u32() as f64 / u32::MAX as f64) * 0.5;
    Duration::from_secs_f64(base.as_secs_f64() * factor)
}

/// `YYYYMMDDTHHMMSSZ`.
fn amz_date(now: SystemTime) -> String {
    let time = time::OffsetDateTime::from(now);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

pub struct SignRequest<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub canonical_uri: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<&'a [u8]>,
    pub region: &'a str,
    pub credentials: &'a S3Credentials,
    pub now: SystemTime,
}

/// AWS Signature Version 4 for S3: the headers to send, without `host` (which the sender sets from the
/// address it signed for). Every header given is signed.
pub fn sign_s3_request(request: &SignRequest) -> BTreeMap<String, String> {
    let amz_date = amz_date(request.now);
    let date_stamp = &amz_date[..8];
    let payload_hash = sha256_hex(request.body.unwrap_or_default());
    // Sorted by name in byte order, which for these lower-case ASCII names is the code-unit order.
    let mut headers: BTreeMap<String, String> = request
        .headers
        .iter()
        .map(|(name, value)| (name.to_lowercase(), value.to_string()))
        .collect();
    headers.insert("host".into(), request.host.into());
    headers.insert("x-amz-content-sha256".into(), payload_hash.clone());
    headers.insert("x-amz-date".into(), amz_date.clone());
    if let Some(token) = &request.credentials.session_token {
        headers.insert("x-amz-security-token".into(), token.clone());
    }
    let signed_names = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let canonical_request = [
        request.method,
        request.canonical_uri,
        request.query,
        &canonical_headers,
        &signed_names,
        &payload_hash,
    ]
    .join("\n");
    let scope = format!("{date_stamp}/{}/s3/aws4_request", request.region);
    let string_to_sign = [
        "AWS4-HMAC-SHA256",
        &amz_date,
        &scope,
        &sha256_hex(canonical_request.as_bytes()),
    ]
    .join("\n");
    let key = hmac(
        &hmac(
            &hmac(
                &hmac(
                    format!("AWS4{}", request.credentials.secret_access_key).as_bytes(),
                    date_stamp,
                ),
                request.region,
            ),
            "s3",
        ),
        "aws4_request",
    );
    let signature = hex::encode(hmac(&key, &string_to_sign));
    headers.remove("host");
    headers.insert(
        "authorization".into(),
        format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_names}, Signature={signature}", request.credentials.access_key_id),
    );
    headers
}

struct Answer {
    status: u16,
    version_id: Option<String>,
    etag: Option<String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct BodySlice {
    data: Arc<Vec<u8>>,
    start: usize,
    end: usize,
    divisor: u64,
}

impl BodySlice {
    fn from_bytes(bytes: &[u8]) -> Self {
        let len = bytes.len();
        BodySlice {
            data: Arc::new(bytes.to_vec()),
            start: 0,
            end: len,
            divisor: 1,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }
}

struct SendFailure {
    error: Error,
    retry_after: Option<Duration>,
}

pub struct S3Store {
    options: S3Options,
    origin: String,
    host: String,
    base_path: String,
    client: reqwest::blocking::Client,
}

impl S3Store {
    pub fn new(options: S3Options) -> Result<Self> {
        let endpoint = url::Url::parse(&options.endpoint)
            .map_err(|_| crate::invalid("Not a storage address"))?;
        let host = match endpoint.port() {
            Some(port) => format!("{}:{port}", endpoint.host_str().unwrap_or_default()),
            None => endpoint.host_str().unwrap_or_default().to_string(),
        };
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .timeout(None)
            .build()
            .map_err(|error| crate::invalid(error.to_string()))?;
        Ok(S3Store {
            origin: endpoint.origin().ascii_serialization(),
            base_path: endpoint.path().trim_end_matches('/').to_string(),
            host,
            client,
            options,
        })
    }

    fn put_timeout(&self, body: Option<&BodySlice>) -> Duration {
        let base = self.options.part_timeout;
        let Some(body) = body else {
            return base;
        };
        let len = (body.end - body.start) as u64;
        if len == 0 {
            return base;
        }
        let divisor = body.divisor.max(1);
        let rate = match self
            .options
            .upload_limit
            .as_ref()
            .and_then(|limit| limit())
            .filter(|limit| *limit > 0)
        {
            Some(limit) => (limit / divisor).clamp(1, MIN_PUT_RATE),
            None => (MIN_PUT_RATE / divisor).max(1),
        };
        // Allow 2x headroom on top of the nominal transfer duration for TCP/scheduler jitter.
        let transfer_ms = (u128::from(len) * 2000).div_ceil(u128::from(rate));
        let transfer = Duration::from_millis(transfer_ms.min(MAX_PUT_TIMEOUT.as_millis()) as u64);
        base.saturating_add(transfer).min(MAX_PUT_TIMEOUT)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_once(
        &self,
        renew: bool,
        method: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: Option<&BodySlice>,
        cancel: Option<&Arc<AtomicBool>>,
        external_cancel: Option<&Arc<AtomicBool>>,
    ) -> std::result::Result<Answer, SendFailure> {
        let object_path = key.map_or(String::new(), |key| {
            format!(
                "/{}",
                format!("{}{key}", self.options.prefix)
                    .split('/')
                    .map(uri_encode)
                    .collect::<Vec<_>>()
                    .join("/")
            )
        });
        let canonical_uri = format!(
            "{}/{}{}",
            self.base_path,
            uri_encode(&self.options.bucket),
            if object_path.is_empty() {
                "/"
            } else {
                &object_path
            }
        );
        let mut pairs: Vec<(String, String)> = query
            .iter()
            .map(|(name, value)| (uri_encode(name), uri_encode(value)))
            .collect();
        pairs.sort();
        let query_string = pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let credentials = (self.options.credentials)(renew).map_err(|error| SendFailure {
            error,
            retry_after: None,
        })?;
        let signed = sign_s3_request(&SignRequest {
            method,
            host: &self.host,
            canonical_uri: &canonical_uri,
            query: &query_string,
            headers,
            body: body.map(BodySlice::as_slice),
            region: &self.options.region,
            credentials: &credentials,
            now: SystemTime::now(),
        });
        let what = format!("{method} {}", key.unwrap_or("the bucket"));
        let url = format!(
            "{}{canonical_uri}{}",
            self.origin,
            if query_string.is_empty() {
                String::new()
            } else {
                format!("?{query_string}")
            }
        );
        let mut request = self.client.request(method.parse().expect("a method"), url);
        if method == "PUT" {
            request = request.timeout(self.put_timeout(body));
        } else if method == "GET" && key.is_some() {
            request = request.timeout(self.options.part_timeout.max(OBJECT_GET_TIMEOUT));
        } else {
            request = request.timeout(CONTROL_TIMEOUT);
        }
        for (name, value) in &signed {
            request = request.header(name, value);
        }
        if let Some(body) = body {
            let len = (body.end - body.start) as u64;
            let divisor = body.divisor.max(1);
            let reader = Throttled {
                body: body.data.clone(),
                at: body.start,
                end: body.end,
                started: Instant::now(),
                allowance: Duration::ZERO,
                limit: self.options.upload_limit.clone(),
                divisor,
                cancel: cancel.cloned(),
                external_cancel: external_cancel.cloned(),
            };
            request = request.body(reqwest::blocking::Body::sized(reader, len));
        }
        let unreachable = || SendFailure {
            error: Error::S3 {
                message: format!("The storage provider could not be reached ({what})"),
                status: None,
                code: None,
            },
            retry_after: None,
        };
        let mut response = request.send().map_err(|_| unreachable())?;
        let status = response.status().as_u16();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        };
        let version_id = header("x-amz-version-id").filter(|value| value != "null");
        let etag = header("etag");
        let retry_after = parse_retry_after(header("retry-after").as_deref());
        let mut body = Vec::new();
        let mut buf = [0u8; SLICE];
        loop {
            if is_cancelled(cancel.map(Arc::as_ref), external_cancel.map(Arc::as_ref)) {
                return Err(unreachable());
            }
            match response.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(unreachable()),
            }
        }
        if !(200..300).contains(&status) {
            let code = tag(&String::from_utf8_lossy(&body), "Code");
            // Never a header and never a key: only the status and the provider's short code.
            let shown = code.as_deref().map(|code| {
                format!(
                    " {}",
                    code.chars()
                        .filter(|c| c.is_alphanumeric() || "_.-".contains(*c))
                        .collect::<String>()
                )
            });
            return Err(SendFailure {
                error: Error::S3 {
                    message: format!(
                        "The storage provider refused {what}: {status}{}",
                        shown.unwrap_or_default()
                    ),
                    status: Some(status),
                    code,
                },
                retry_after,
            });
        }
        Ok(Answer {
            status,
            version_id,
            etag,
            body,
        })
    }

    fn send(
        &self,
        method: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: Option<BodySlice>,
    ) -> Result<Answer> {
        self.send_cancelable(method, key, query, headers, body, None, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_cancelable(
        &self,
        method: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: Option<BodySlice>,
        cancel: Option<&Arc<AtomicBool>>,
        respect_external: bool,
    ) -> Result<Answer> {
        let external = respect_external
            .then_some(self.options.cancel.as_ref())
            .flatten();
        let external_cancelled = || external.is_some_and(|flag| flag.load(Ordering::Acquire));
        let cancelled =
            || external_cancelled() || cancel.is_some_and(|flag| flag.load(Ordering::Acquire));
        let mut renewed = false;
        let mut attempt = 0;
        loop {
            if cancelled() {
                if external_cancelled() {
                    return Err(Error::Stopped);
                }
                return Err(Error::S3 {
                    message: format!(
                        "Upload cancelled ({method} {})",
                        key.unwrap_or("the bucket")
                    ),
                    status: None,
                    code: None,
                });
            }
            match self.send_once(
                renewed,
                method,
                key,
                query,
                headers,
                body.as_ref(),
                cancel,
                external,
            ) {
                Ok(answer) => return Ok(answer),
                Err(SendFailure { error, .. }) if cancelled() => {
                    return Err(if external_cancelled() {
                        Error::Stopped
                    } else {
                        error
                    });
                }
                // Expired credentials are asked for again once; that doesn't count as a retry.
                Err(SendFailure {
                    error:
                        Error::S3 {
                            code: Some(code), ..
                        },
                    ..
                }) if EXPIRED.contains(&code.as_str()) && !renewed => renewed = true,
                Err(SendFailure {
                    error:
                        Error::S3 {
                            status,
                            message,
                            code,
                        },
                    retry_after,
                }) => {
                    let transient = status.is_none_or(|status| status == 429 || status >= 500);
                    if !transient || attempt >= self.options.retry_delays.len() {
                        return Err(Error::S3 {
                            status,
                            message,
                            code,
                        });
                    }
                    let delay = jitter_delay(self.options.retry_delays[attempt]);
                    let wait = retry_after.map_or(delay, |ra| ra.max(delay));
                    if sleep_or_cancel(wait, cancel.map(Arc::as_ref), external.map(Arc::as_ref)) {
                        return Err(if external_cancelled() {
                            Error::Stopped
                        } else {
                            Error::S3 {
                                status,
                                message,
                                code,
                            }
                        });
                    }
                    attempt += 1;
                }
                Err(SendFailure { error, .. }) => return Err(error),
            }
        }
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>, external: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
        || external.is_some_and(|flag| flag.load(Ordering::Acquire))
}

fn sleep_or_cancel(
    duration: Duration,
    cancel: Option<&AtomicBool>,
    external: Option<&AtomicBool>,
) -> bool {
    if cancel.is_none() && external.is_none() {
        sleep(duration);
        return false;
    }
    let deadline = Instant::now() + duration;
    loop {
        if is_cancelled(cancel, external) {
            return true;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        sleep(remaining.min(Duration::from_millis(50)));
    }
}

/// A body sent in slices, held back to the speed limit. Backed by a shared `Arc<Vec<u8>>` slice so
/// multipart uploads and retries avoid cloning the payload.
struct Throttled {
    body: Arc<Vec<u8>>,
    at: usize,
    end: usize,
    started: Instant,
    allowance: Duration,
    limit: Option<UploadLimit>,
    divisor: u64,
    cancel: Option<Arc<AtomicBool>>,
    external_cancel: Option<Arc<AtomicBool>>,
}

impl Read for Throttled {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if is_cancelled(self.cancel.as_deref(), self.external_cancel.as_deref()) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "upload cancelled",
            ));
        }
        let slice = (self.end - self.at).min(SLICE).min(out.len());
        out[..slice].copy_from_slice(&self.body[self.at..self.at + slice]);
        self.at += slice;
        match self
            .limit
            .as_ref()
            .and_then(|limit| limit())
            .filter(|limit| *limit > 0)
        {
            // Each slice earns the time it should have taken; sleeping off the surplus holds the average.
            Some(limit) => {
                let per_stream = (limit / self.divisor).max(1);
                self.allowance += Duration::from_secs_f64(slice as f64 / per_stream as f64);
                if let Some(ahead) =
                    (self.started + self.allowance).checked_duration_since(Instant::now())
                {
                    if sleep_or_cancel(
                        ahead,
                        self.cancel.as_deref(),
                        self.external_cancel.as_deref(),
                    ) {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "upload cancelled",
                        ));
                    }
                }
            }
            None => self.allowance = self.started.elapsed(),
        }
        Ok(slice)
    }
}

impl S3Store {
    fn put_with(&self, key: &str, body: &[u8], respect_external: bool) -> Result<Option<String>> {
        if body.len() <= self.options.part_size {
            return Ok(self
                .send_cancelable(
                    "PUT",
                    Some(key),
                    &[],
                    &[],
                    Some(BodySlice::from_bytes(body)),
                    None,
                    respect_external,
                )?
                .version_id);
        }
        let started = self.send_cancelable(
            "POST",
            Some(key),
            &[("uploads", "")],
            &[],
            None,
            None,
            respect_external,
        )?;
        let upload_id =
            tag(&String::from_utf8_lossy(&started.body), "UploadId").ok_or_else(|| Error::S3 {
                message: "The storage provider did not start an upload".into(),
                status: None,
                code: None,
            })?;
        let finished = (|| -> Result<Option<String>> {
            let part_size = self.options.part_size;
            let part_count = body.len().div_ceil(part_size);
            let shared = Arc::new(body.to_vec());
            let next_part = AtomicUsize::new(0);
            let failed = Arc::new(AtomicBool::new(false));
            let etags: Mutex<Vec<Option<String>>> = Mutex::new(vec![None; part_count]);
            let first_error: Mutex<Option<Error>> = Mutex::new(None);
            let workers = part_count.min(4);
            let upload_id_ref = upload_id.as_str();
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let shared = shared.clone();
                    let next_part = &next_part;
                    let failed = failed.clone();
                    let etags = &etags;
                    let first_error = &first_error;
                    scope.spawn(move || loop {
                        if failed.load(Ordering::Acquire)
                            || (respect_external
                                && self
                                    .options
                                    .cancel
                                    .as_ref()
                                    .is_some_and(|flag| flag.load(Ordering::Acquire)))
                        {
                            return;
                        }
                        let index = next_part.fetch_add(1, Ordering::Relaxed);
                        if index >= part_count {
                            return;
                        }
                        let start = index * part_size;
                        let end = (start + part_size).min(shared.len());
                        let number = (index + 1).to_string();
                        let outcome = self
                            .send_cancelable(
                                "PUT",
                                Some(key),
                                &[("partNumber", &number), ("uploadId", upload_id_ref)],
                                &[],
                                Some(BodySlice {
                                    data: shared.clone(),
                                    start,
                                    end,
                                    divisor: workers as u64,
                                }),
                                Some(&failed),
                                respect_external,
                            )
                            .and_then(|answer| {
                                answer.etag.ok_or_else(|| Error::S3 {
                                    message: "The storage provider did not confirm an upload"
                                        .into(),
                                    status: Some(answer.status),
                                    code: None,
                                })
                            });
                        match outcome {
                            Ok(etag) => {
                                etags.lock().unwrap()[index] = Some(etag);
                            }
                            Err(err) => {
                                if !failed.load(Ordering::Acquire) {
                                    let mut slot = first_error.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(err);
                                    }
                                    failed.store(true, Ordering::Release);
                                }
                                return;
                            }
                        }
                    });
                }
            });
            if let Some(err) = first_error.into_inner().unwrap() {
                return Err(err);
            }
            if respect_external
                && self
                    .options
                    .cancel
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
            {
                return Err(Error::Stopped);
            }
            let parts: Vec<String> = etags
                .into_inner()
                .unwrap()
                .into_iter()
                .map(|etag| etag.expect("every uploaded part produced an etag"))
                .collect();
            let list: String = parts
                .iter()
                .enumerate()
                .map(|(index, etag)| {
                    format!(
                        "<Part><PartNumber>{}</PartNumber><ETag>{etag}</ETag></Part>",
                        index + 1
                    )
                })
                .collect();
            let complete_xml = format!("<CompleteMultipartUpload>{list}</CompleteMultipartUpload>");
            let done = self.send_cancelable(
                "POST",
                Some(key),
                &[("uploadId", &upload_id)],
                &[],
                Some(BodySlice::from_bytes(complete_xml.as_bytes())),
                None,
                respect_external,
            )?;
            // S3 can answer 200 and still report a failure in the body.
            if let Some(code) = tag(&String::from_utf8_lossy(&done.body), "Code") {
                return Err(Error::S3 {
                    message: "The storage provider could not finish an upload".into(),
                    status: Some(done.status),
                    code: Some(code),
                });
            }
            Ok(done.version_id)
        })();
        if finished.is_err() {
            // Parts of an upload that never finishes are billed until removed.
            // Ignore cooperative stop here so cleanup still runs, while retaining retries & credential renewal.
            let _ = self.send_cancelable(
                "DELETE",
                Some(key),
                &[("uploadId", &upload_id)],
                &[],
                None,
                None,
                false,
            );
        }
        finished
    }
}

impl Store for S3Store {
    fn put(&self, key: &str, body: &[u8]) -> Result<Option<String>> {
        self.put_with(key, body, true)
    }

    fn put_checkpoint(&self, key: &str, body: &[u8]) -> Result<Option<String>> {
        self.put_with(key, body, false)
    }

    fn get(&self, key: &str, range: Option<ByteRange>) -> Result<Vec<u8>> {
        let header = match range {
            Some(ByteRange::Span { start, end }) if end <= start => return Ok(Vec::new()),
            Some(ByteRange::Span { start, end }) => Some(format!("bytes={start}-{}", end - 1)),
            Some(ByteRange::Suffix(suffix)) => Some(format!("bytes=-{suffix}")),
            None => None,
        };
        let headers: Vec<(&str, &str)> = header
            .iter()
            .map(|value| ("range", value.as_str()))
            .collect();
        Ok(self.send("GET", Some(key), &[], &headers, None)?.body)
    }

    fn list(&self, list_prefix: &str) -> Result<Vec<StoredObject>> {
        let prefix = &self.options.prefix;
        let full = format!("{prefix}{list_prefix}");
        let mut found = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", full.as_str())];
            if let Some(token) = &token {
                query.push(("continuation-token", token));
            }
            let xml = String::from_utf8_lossy(&self.send("GET", None, &query, &[], None)?.body)
                .into_owned();
            if !xml.contains("</ListBucketResult>") {
                return Err(Error::S3 {
                    message: "The storage provider returned a truncated bucket listing".into(),
                    status: None,
                    code: None,
                });
            }
            // Object names here are letters, digits, `-`, `_` and `/`, so nothing in them needs XML decoding.
            for item in xml.split("<Contents>").skip(1) {
                let item = item.split("</Contents>").next().unwrap_or_default();
                if let Some(key) = tag(item, "Key").filter(|key| key.starts_with(prefix.as_str())) {
                    let modified = tag(item, "LastModified")
                        .and_then(|time| {
                            time::OffsetDateTime::parse(
                                &time,
                                &time::format_description::well_known::Rfc3339,
                            )
                            .ok()
                        })
                        // Fail safe if LastModified is missing/unparseable: treat as brand new
                        // so prune never deletes young packs early.
                        .map_or_else(SystemTime::now, SystemTime::from);
                    found.push(StoredObject {
                        key: key[prefix.len()..].to_string(),
                        size: tag(item, "Size")
                            .and_then(|size| size.parse().ok())
                            .unwrap_or(0),
                        modified,
                    });
                }
            }
            let truncated = tag(&xml, "IsTruncated").as_deref() == Some("true");
            token = if truncated {
                let next = tag(&xml, "NextContinuationToken").ok_or_else(|| Error::S3 {
                    message: "The storage provider truncated a bucket listing without a continuation token".into(),
                    status: None,
                    code: None,
                })?;
                Some(next)
            } else {
                None
            };
            if token.is_none() {
                return Ok(found);
            }
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.send("DELETE", Some(key), &[], &[], None)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store(upload_limit: Option<UploadLimit>, part_timeout: Duration) -> S3Store {
        let mut options = S3Options::new(
            "http://127.0.0.1:9",
            "us-east-1",
            "bucket",
            Box::new(|_| {
                Ok(S3Credentials {
                    access_key_id: "AKID".into(),
                    secret_access_key: "secret".into(),
                    session_token: None,
                })
            }),
        );
        options.upload_limit = upload_limit;
        options.part_timeout = part_timeout;
        S3Store::new(options).unwrap()
    }

    #[test]
    fn put_timeout_divides_fallback_rate_across_multipart_workers() {
        let base = Duration::from_secs(10);
        let store = test_store(None, base);
        let data = Arc::new(vec![0u8; MIN_PUT_RATE as usize]);

        let single = BodySlice {
            data: data.clone(),
            start: 0,
            end: data.len(),
            divisor: 1,
        };
        let four_workers = BodySlice {
            data: data.clone(),
            start: 0,
            end: data.len(),
            divisor: 4,
        };
        let extreme_workers = BodySlice {
            data: data.clone(),
            start: 0,
            end: data.len(),
            divisor: MIN_PUT_RATE * 2,
        };

        // At 64 KiB/s with 2x headroom, 64 KiB adds 2s for 1 worker and 8s for 4 workers.
        assert_eq!(
            store.put_timeout(Some(&single)),
            base + Duration::from_secs(2)
        );
        assert_eq!(
            store.put_timeout(Some(&four_workers)),
            base + Duration::from_secs(8)
        );
        // When divisor exceeds MIN_PUT_RATE, rate clamps to 1 B/s instead of dividing by zero.
        assert_eq!(
            store.put_timeout(Some(&extreme_workers)),
            (base + Duration::from_secs(MIN_PUT_RATE * 2)).min(MAX_PUT_TIMEOUT)
        );

        // Zero upload limit behaves like None and still divides MIN_PUT_RATE by divisor.
        let zero_limit = test_store(Some(Arc::new(|| Some(0))), base);
        assert_eq!(
            zero_limit.put_timeout(Some(&four_workers)),
            base + Duration::from_secs(8)
        );
    }
}
