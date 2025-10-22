use serde::Deserialize;
use std::time::Duration;
use wreq::{Client, redirect, Proxy, Http2Config};
use wreq_util::Emulation;
use http::Version;

#[derive(Debug, Deserialize, Clone)]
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

pub fn parse_transport_config(json: &str) -> anyhow::Result<TransportConfig> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        anyhow::bail!("missing transport configuration");
    }
    Ok(serde_json::from_str(trimmed)?)
}


// pub async fn new_client(cfg: &TransportConfig) -> anyhow::Result<Client> {
//     // Start with Go’s behavior: no redirects + insecure TLS + optional timeout.
//     let mut builder = Client::builder()
//         .redirect(redirect::Policy::none())   // like WithNotFollowRedirects
//         .cert_verification(false);            // like WithInsecureSkipVerify   [oai_citation:3‡Docs.rs](https://docs.rs/wreq/latest/wreq/redirect/index.html)
// 
//     if let Some(secs) = cfg.http_timeout {
//         builder = builder.connect_timeout(Duration::from_secs(secs));
//     }
// 
//     // Apply proxy if present (prefer intercept proxy over Burp if both given).
//     if let Some(p) = cfg.intercept_proxy_addr.as_deref().or(cfg.burp_addr.as_deref()) {
//         // Accept "http://", "https://", or socks... schemes.
//         let proxy = Proxy::all(p)?;
//         builder = builder.proxy(proxy);      // global proxy; per-request also available   [oai_citation:4‡Docs.rs](https://docs.rs/wreq/latest/wreq/struct.RequestBuilder.html?utm_source=chatgpt.com)
//     }
// 
//     // TLS/HTTP2 fingerprint emulation precedence:
//     // 1) Hex ClientHello (not natively supported by wreq; see note below)
//     if cfg.hex_client_hello.as_ref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
//         // wreq doesn't import raw hex ClientHello directly. You’d need to translate
//         // that wire spec into wreq's TLS/HTTP2 knobs or your own patch.
//         anyhow::bail!("Hex ClientHello import isn't supported by wreq; map it to TLS/HTTP2 config or use an emulation preset");
//     }
//     // 2) Named fingerprint -> map to an Emulation preset
//     else if let Some(fp) = cfg.fingerprint.as_deref() {
//         let emu = match fp.to_ascii_lowercase().as_str() {
//             // extend this map as you need; these are examples
//             "firefox_136" | "firefox" => Emulation::Firefox136,
//             "chrome_136"  | "chrome"  => Emulation::Chrome136,
//             // fallback
//             "default" | "" => Emulation::Firefox136,
//             other => anyhow::bail!("unrecognized fingerprint '{other}'"),
//         };
//         builder = builder.emulation(emu);     // browser-like TLS/HTTP2 profile   [oai_citation:5‡Docs.rs](https://docs.rs/wreq)
//     } else {
//         // 3) Default profile
//         builder = builder.emulation(Emulation::Firefox136); // pick a sane default   [oai_citation:6‡Docs.rs](https://docs.rs/wreq)
//     }
// 
//     // Optional: HTTP/2 pseudo-header order (closest analog to “HeaderOrder” for H2).
//     // Note: Regular header order is typically preserved by wreq; H2 pseudo-headers
//     // can be explicitly ordered:
//     use wreq::{Http2Builder, PseudoOrder};
//     let mut h2 = Http2Config::builder();
//     let h2 = h2.headers_pseudo_order(Some([
//         PseudoOrder::Scheme,
//         PseudoOrder::Authority,
//         PseudoOrder::Path,
//         PseudoOrder::Method,
//     ])); // mirrors what many browsers do   [oai_citation:7‡Docs.rs](https://docs.rs/wreq/latest/wreq/struct.Http2Builder.html)
//     builder = builder.http2(h2);
// 
//     // If you *must* force HTTP/2 always:
//     builder = builder.http_version_pref(Version::HTTP_2);
// 
//     Ok(builder.build()?)
// }