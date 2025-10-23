use crate::TlsPlusError;
use http::{HeaderName, HeaderValue, Method, Version};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use wreq::{Client, redirect};
use wreq_util::Emulation;

type TlsResult<T> = Result<T, TlsPlusError>;

/// Runtime transport configuration sent from the Burp extension.
#[derive(Debug, Clone, Deserialize, uniffi::Record)]
#[serde(rename_all = "PascalCase")]
pub struct TransportConfig {
    pub host: Option<String>,
    pub scheme: Option<String>,
    pub intercept_proxy_addr: Option<String>,
    pub burp_addr: Option<String>,
    pub fingerprint: Option<String>,
    pub hex_client_hello: Option<String>,
    pub http_timeout: Option<u64>,
    pub use_intercepted_fingerprint: Option<bool>,
    pub header_order: Option<Vec<String>>,
}

impl TransportConfig {
    pub fn require_host(&self) -> TlsResult<&str> {
        self.host
            .as_deref()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| TlsPlusError::new("transport config: host is required"))
    }

    pub fn scheme(&self) -> &str {
        self.scheme
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("https")
    }

    fn timeout(&self) -> Option<Duration> {
        self.http_timeout
            .filter(|secs| *secs > 0)
            .map(Duration::from_secs)
    }

    fn fingerprint_emulation(&self) -> TlsResult<Emulation> {
        if let Some(hex) = self
            .hex_client_hello
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Err(TlsPlusError::new(format!(
                "hex ClientHello is not supported yet (received {hex:?})"
            )));
        }

        if self.use_intercepted_fingerprint.unwrap_or_default()
            && self
                .hex_client_hello
                .as_ref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
        {
            return Err(TlsPlusError::new(
                "intercepted fingerprints requested but no captured ClientHello was supplied",
            ));
        }

        let fingerprint_raw = self
            .fingerprint
            .as_ref()
            .map(|s| s.trim())
            .unwrap_or("default");

        if fingerprint_raw.eq_ignore_ascii_case("default") || fingerprint_raw.is_empty() {
            return Ok(Emulation::default());
        }

        // Accept either raw enum names (chrome_120) or JSON encoded string "\"chrome_120\"".
        if let Ok(emu) = serde_json::from_str::<Emulation>(fingerprint_raw) {
            return Ok(emu);
        }

        let trimmed = fingerprint_raw.trim_matches('"');
        let lowered = trimmed.to_ascii_lowercase();
        let separated = insert_digit_separator(&lowered);
        let candidates = [trimmed.to_string(), lowered, separated];

        for candidate in candidates.iter() {
            if candidate.is_empty() {
                continue;
            }
            let encoded = format!("\"{candidate}\"");
            if let Ok(emu) = serde_json::from_str::<Emulation>(&encoded) {
                return Ok(emu);
            }
        }

        Err(TlsPlusError::new(format!(
            "unrecognized fingerprint '{fingerprint_raw}'"
        )))
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpRequest {
    pub method: String,
    /// Absolute URL takes precedence over host/scheme in the transport config.
    pub absolute_url: Option<String>,
    /// Path relative to the configured host/scheme. Should include query string if present.
    pub path: Option<String>,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpResponse {
    pub status: u16,
    pub http_version: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

#[derive(uniffi::Object)]
pub struct TransportClient {
    client: Client,
    config: TransportConfig,
}

#[uniffi::export(async_runtime = "tokio")]
impl TransportClient {
    #[uniffi::constructor]
    pub fn new(config: TransportConfig) -> TlsResult<Arc<Self>> {
        let client = build_client(&config)?;
        Ok(Arc::new(Self { client, config }))
    }

    pub fn config(&self) -> TransportConfig {
        self.config.clone()
    }

    pub async fn execute(&self, request: HttpRequest) -> TlsResult<HttpResponse> {
        let HttpRequest {
            method,
            absolute_url,
            path,
            headers: req_headers,
            body,
        } = request;

        let url = if let Some(abs) = absolute_url
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            abs.to_string()
        } else {
            let host = self.config.require_host()?;
            let path = sanitize_path(path.as_deref());
            format!("{}://{}{}", self.config.scheme(), host, path)
        };

        let method = Method::from_bytes(method.trim().as_bytes())
            .map_err(|e| TlsPlusError::new(format!("invalid HTTP method '{}': {e}", method)))?;

        let mut builder = self.client.request(method, url);

        if let Some(timeout) = self.config.timeout() {
            builder = builder.timeout(timeout);
        }

        // Replace Host header to match target host.
        let host_header = self.config.require_host()?.to_string();

        let mut header_map = wreq::header::HeaderMap::new();
        for header in &req_headers {
            let name = HeaderName::from_bytes(header.name.as_bytes()).map_err(|e| {
                TlsPlusError::new(format!("invalid header name '{}': {e}", header.name))
            })?;
            let value = HeaderValue::from_bytes(header.value.as_bytes()).map_err(|e| {
                TlsPlusError::new(format!("invalid header value for '{}': {e}", header.name))
            })?;

            // Skip any Host header provided by Burp so that we can set it ourselves.
            if name == http::header::HOST {
                continue;
            }

            header_map.append(name, value);
        }

        header_map.insert(
            http::header::HOST,
            HeaderValue::from_str(&host_header).map_err(|e| {
                TlsPlusError::new(format!("invalid host header '{}': {e}", host_header))
            })?,
        );

        builder = builder.headers(header_map);

        if !body.is_empty() {
            builder = builder.body(body);
        }

        let response = builder
            .send()
            .await
            .map_err(|e| TlsPlusError::new(format!("network error: {e}")))?;

        let status = response.status();
        let version = response.version();
        let headers_map = response.headers().clone();
        let body = response
            .bytes()
            .await
            .map_err(|e| TlsPlusError::new(format!("failed reading response body: {e}")))?
            .to_vec();

        let mut headers = Vec::new();
        for (name, value) in headers_map.iter() {
            let value_str = String::from_utf8_lossy(value.as_bytes()).into_owned();
            headers.push(Header {
                name: name.to_string(),
                value: value_str,
            });
        }

        Ok(HttpResponse {
            status: status.as_u16(),
            http_version: stringify_version(version),
            headers,
            body,
        })
    }
}

#[uniffi::export]
pub fn parse_transport_config(json: String) -> TlsResult<TransportConfig> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Err(TlsPlusError::new("missing transport configuration"));
    }

    serde_json::from_str(trimmed)
        .map_err(|e| TlsPlusError::new(format!("invalid transport config JSON: {e}")))
}

fn build_client(cfg: &TransportConfig) -> TlsResult<Client> {
    let mut builder = Client::builder()
        .redirect(redirect::Policy::none())
        .cert_verification(false);

    if let Some(timeout) = cfg.timeout() {
        builder = builder
            .connect_timeout(timeout)
            .timeout(timeout)
            .read_timeout(timeout);
    }

    let emulation = cfg.fingerprint_emulation()?;
    builder = builder.emulation(emulation);

    Ok(builder
        .build()
        .map_err(|e| TlsPlusError::new(format!("failed to build HTTP client: {e}")))?)
}

fn sanitize_path(path: Option<&str>) -> String {
    let path = path.unwrap_or("/");
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    }
}

fn stringify_version(version: Version) -> String {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
    .to_string()
}

fn insert_digit_separator(value: &str) -> String {
    if value.contains('_') {
        return value.to_string();
    }

    let mut out = String::with_capacity(value.len() + 1);
    let mut inserted = false;
    for (idx, ch) in value.chars().enumerate() {
        if !inserted && ch.is_ascii_digit() {
            if idx > 0 {
                out.push('_');
            }
            inserted = true;
        }
        out.push(ch);
    }
    out
}
