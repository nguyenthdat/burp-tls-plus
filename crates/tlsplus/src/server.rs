use crate::{
    certificate::new_certificate_authority,
    error::TlsPlusError,
    transport::{Header as TransportHeader, HttpRequest, TransportClient, parse_transport_config},
};
use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{
    Request, Response, StatusCode,
    body::Incoming,
    header::{CONTENT_LENGTH, HeaderName, HeaderValue},
    http::Version,
};
use hyper_util::rt::TokioIo;
use once_cell::sync::Lazy;
use openssl::ssl::{SslAcceptor, SslMethod};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Notify},
    task::JoinHandle,
    time::timeout,
};
use tokio_openssl::SslStream;

type TlsResult<T> = Result<T, TlsPlusError>;

const CONFIG_HEADER_KEY: &str = "Awesometlsconfig";
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);

static SERVER_INSTANCE: Lazy<Mutex<Option<Arc<SpoofServer>>>> = Lazy::new(|| Mutex::new(None));

struct SpoofServer {
    shutdown: Arc<Notify>,
    is_shutdown: AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl SpoofServer {
    async fn spawn(addr: String) -> TlsResult<Arc<Self>> {
        let listener = TcpListener::bind(&addr)
            .await
            .map_err(|e| TlsPlusError::new(format!("listen on {addr} failed: {e}")))?;

        let ssl_acceptor = build_ssl_acceptor()?;
        let shutdown = Arc::new(Notify::new());

        let server = Arc::new(Self {
            shutdown: shutdown.clone(),
            is_shutdown: AtomicBool::new(false),
            task: Mutex::new(None),
        });

        let handle = tokio::spawn(async move {
            if let Err(err) = run_accept_loop(listener, ssl_acceptor, shutdown).await {
                eprintln!("TLS+ spoof server exited: {err}");
            }
        });

        *server.task.lock().await = Some(handle);

        Ok(server)
    }

    async fn stop(&self) -> TlsResult<()> {
        if self
            .is_shutdown
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.shutdown.notify_waiters();
            if let Some(handle) = self.task.lock().await.take() {
                match handle.await {
                    Ok(_) => {}
                    Err(join_err) if join_err.is_cancelled() => {}
                    Err(join_err) => {
                        return Err(TlsPlusError::new(format!(
                            "spoof server join failed: {join_err}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn start_server(addr: String) -> TlsResult<()> {
    let mut guard = SERVER_INSTANCE.lock().await;
    if guard.is_some() {
        return Err(TlsPlusError::new(
            "TLS+ server already running; stop the existing server first",
        ));
    }

    let server = SpoofServer::spawn(addr).await?;
    *guard = Some(server);
    Ok(())
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn stop_server() -> TlsResult<()> {
    let mut guard = SERVER_INSTANCE.lock().await;
    if let Some(server) = guard.take() {
        server.stop().await?;
    }
    Ok(())
}

fn build_ssl_acceptor() -> TlsResult<SslAcceptor> {
    let (cert, key) = new_certificate_authority()
        .map_err(|e| TlsPlusError::new(format!("failed to create certificate authority: {e}")))?;

    let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls())
        .map_err(|e| TlsPlusError::new(format!("failed to initialise TLS acceptor: {e}")))?;
    builder
        .set_private_key(&key)
        .map_err(|e| TlsPlusError::new(format!("failed to set private key: {e}")))?;
    builder
        .set_certificate(&cert)
        .map_err(|e| TlsPlusError::new(format!("failed to set certificate: {e}")))?;
    builder
        .check_private_key()
        .map_err(|e| TlsPlusError::new(format!("invalid private key: {e}")))?;

    Ok(builder.build())
}

async fn run_accept_loop(
    listener: TcpListener,
    acceptor: SslAcceptor,
    shutdown: Arc<Notify>,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                break;
            }
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((stream, peer)) => {
                        let conn_acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_connection(stream, peer, conn_acceptor).await {
                                eprintln!("TLS+ server connection error: {err}");
                            }
                        });
                    }
                    Err(err) => {
                        eprintln!("TLS+ server accept failed: {err}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    acceptor: SslAcceptor,
) -> Result<()> {
    stream.set_nodelay(true).context("set TCP_NODELAY")?;

    let ssl = openssl::ssl::Ssl::new(acceptor.context()).context("create SSL context")?;
    let tls_stream = SslStream::new(ssl, stream).context("wrap stream with TLS")?;
    let mut tls_stream = Box::pin(tls_stream);

    match timeout(ACCEPT_TIMEOUT, tls_stream.as_mut().accept()).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(anyhow!("TLS handshake failed with {peer}: {err}")),
        Err(_) => return Err(anyhow!("TLS handshake with {peer} timed out")),
    }

    let tls_stream = Pin::into_inner(tls_stream);
    let tls_stream = *tls_stream;
    let io = TokioIo::new(tls_stream);
    let service = service_fn(|req| async move {
        let response: Response<Full<Bytes>> = handle_request(req).await.unwrap_or_else(|err| {
            eprintln!("TLS+ server request error: {err}");
            let body = Bytes::from(format!("TLS+ server error: {err}"));
            let length_value = HeaderValue::from_str(&body.len().to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0"));
            Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header(CONTENT_LENGTH, length_value)
                .body(Full::new(body))
                .unwrap()
        });
        Ok::<_, hyper::Error>(response)
    });

    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(io, service)
        .await
        .context("HTTP connection failed")?;

    Ok(())
}

async fn handle_request(req: Request<Incoming>) -> TlsResult<Response<Full<Bytes>>> {
    let (mut parts, body) = req.into_parts();
    let config_header = parts
        .headers
        .remove(CONFIG_HEADER_KEY)
        .ok_or_else(|| TlsPlusError::new("missing TLS+ configuration header from request"))?;

    let config_json = config_header
        .to_str()
        .map_err(|_| TlsPlusError::new("invalid UTF-8 in TLS+ configuration header"))?
        .to_string();

    let config = parse_transport_config(config_json)?;

    let header_vec: Vec<TransportHeader> = parts
        .headers
        .iter()
        .map(|(name, value)| TransportHeader {
            name: name.to_string(),
            value: header_value_to_string(value),
        })
        .collect();

    let body_bytes = body
        .collect()
        .await
        .map_err(|e| TlsPlusError::new(format!("failed reading request body: {e}")))?
        .to_bytes()
        .to_vec();

    let path = parts.uri.path_and_query().map(|pq| pq.as_str().to_string());

    let request = HttpRequest {
        method: parts.method.to_string(),
        absolute_url: None,
        path,
        headers: header_vec,
        body: body_bytes,
    };

    let client = TransportClient::new(config)?;
    let upstream = client.execute(request).await?;

    let status = StatusCode::from_u16(upstream.status).unwrap_or(StatusCode::BAD_GATEWAY);

    let headers = upstream.headers;
    let body = Bytes::from(upstream.body);
    let body_len = body.len();

    let mut downstream = Response::builder()
        .status(status)
        .version(parse_version(&upstream.http_version))
        .body(Full::new(body))
        .map_err(|e| TlsPlusError::new(format!("failed to build response: {e}")))?;

    let resp_headers = downstream.headers_mut();
    for header in headers {
        if let Ok(name) = HeaderName::from_bytes(header.name.as_bytes()) {
            if let Ok(value) = HeaderValue::from_str(&header.value) {
                resp_headers.insert(name, value);
            }
        }
    }

    if let Ok(value) = HeaderValue::from_str(&body_len.to_string()) {
        resp_headers.insert(CONTENT_LENGTH, value);
    }

    Ok(downstream)
}

fn parse_version(version: &str) -> Version {
    match version {
        "HTTP/0.9" => Version::HTTP_09,
        "HTTP/1.0" => Version::HTTP_10,
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/2.0" | "HTTP/2" => Version::HTTP_2,
        "HTTP/3.0" | "HTTP/3" => Version::HTTP_3,
        _ => Version::HTTP_11,
    }
}

fn header_value_to_string(value: &HeaderValue) -> String {
    match value.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => String::from_utf8_lossy(value.as_bytes()).into_owned(),
    }
}
