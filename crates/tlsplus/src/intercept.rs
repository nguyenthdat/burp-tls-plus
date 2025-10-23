use crate::TlsPlusError;
use bytes::Bytes;
use hex::encode;
use http_body_util::Full;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use std::{
    fmt::Display,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, Notify, RwLock},
    task::JoinHandle,
    time::timeout,
};

const MAX_CONN_ERRORS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_BUF_SIZE: usize = 16 * 1024;

#[derive(Debug)]
struct InterceptProxyState {
    burp_addr: String,
    shutdown: Arc<Notify>,
    is_shutdown: AtomicBool,
    latest_client_hello: RwLock<Option<String>>,
}

impl InterceptProxyState {
    fn new(burp_addr: String, shutdown: Arc<Notify>) -> Self {
        Self {
            burp_addr,
            shutdown,
            is_shutdown: AtomicBool::new(false),
            latest_client_hello: RwLock::new(None),
        }
    }

    async fn record_client_hello(&self, hello: Vec<u8>) {
        let hex = encode(hello);
        let mut guard = self.latest_client_hello.write().await;
        *guard = Some(hex);
    }

    async fn latest_client_hello(&self) -> Option<String> {
        self.latest_client_hello.read().await.clone()
    }

    fn request_shutdown(&self) -> bool {
        self.is_shutdown
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn notify_shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    async fn report_error(&self, err: impl Display) {
        let message = format!("Awesome TLS intercept proxy error: {err}");
        eprintln!("{message}");
        if let Err(e) = self.send_error_notification(message.clone()).await {
            eprintln!("failed to notify Burp of intercept proxy error: {e}");
        }
    }

    async fn send_error_notification(&self, body: String) -> TlsResult<()> {
        let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.burp_addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                return Err(TlsPlusError::new(format!(
                    "connect to Burp proxy {addr} failed: {err}",
                    addr = self.burp_addr
                )));
            }
            Err(_) => {
                return Err(TlsPlusError::new(format!(
                    "connect to Burp proxy {addr} timed out",
                    addr = self.burp_addr
                )));
            }
        };

        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|e| TlsPlusError::new(format!("hyper handshake failed: {e}")))?;

        tokio::spawn(async move {
            if let Err(e) = connection.await {
                eprintln!("hyper proxy connection error: {e}");
            }
        });

        let request = Request::builder()
            .method(Method::POST)
            .uri("http://awesome-tls-error")
            .header("Host", "awesome-tls-error")
            .header("Content-Type", "text/plain; charset=utf-8")
            .header("Content-Length", body.as_bytes().len())
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| {
                TlsPlusError::new(format!("build error notification request failed: {e}"))
            })?;

        sender
            .send_request(request)
            .await
            .map_err(|e| TlsPlusError::new(format!("send error notification failed: {e}")))?;

        Ok(())
    }
}

#[derive(uniffi::Object, Debug)]
pub struct InterceptProxy {
    state: Arc<InterceptProxyState>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl InterceptProxy {
    fn new(state: Arc<InterceptProxyState>, handle: JoinHandle<()>) -> Self {
        Self {
            state,
            task: Mutex::new(Some(handle)),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl InterceptProxy {
    #[uniffi::constructor]
    pub async fn start(intercept_addr: String, burp_addr: String) -> TlsResult<Arc<Self>> {
        let listener = TcpListener::bind(&intercept_addr)
            .await
            .map_err(|e| TlsPlusError::new(format!("listen on {intercept_addr} failed: {e}")))?;

        let shutdown = Arc::new(Notify::new());
        let state = Arc::new(InterceptProxyState::new(burp_addr, shutdown.clone()));

        let accept_state = state.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = run_accept_loop(listener, accept_state).await {
                eprintln!("intercept proxy accept loop exited: {e}");
            }
        });

        Ok(Arc::new(Self::new(state, handle)))
    }

    pub async fn stop(&self) -> TlsResult<()> {
        if self.state.request_shutdown() {
            self.state.notify_shutdown();
            if let Some(handle) = self.task.lock().await.take() {
                match handle.await {
                    Ok(_) => {}
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => {
                        return Err(TlsPlusError::new(format!(
                            "intercept proxy join failed: {e}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn latest_client_hello(&self) -> Option<String> {
        self.state.latest_client_hello().await
    }
}

async fn run_accept_loop(listener: TcpListener, state: Arc<InterceptProxyState>) -> TlsResult<()> {
    let mut consecutive_errors = 0usize;
    loop {
        tokio::select! {
            _ = state.shutdown.notified() => {
                break;
            }
            result = listener.accept() => {
                match result {
                    Ok((socket, addr)) => {
                        consecutive_errors = 0;
                        let connection_state = state.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_connection(socket, connection_state).await {
                                eprintln!("intercept connection {addr} ended with error: {err}");
                            }
                        });
                    }
                    Err(err) => {
                        consecutive_errors += 1;
                        state.report_error(format!("accept failed: {err}")).await;
                        if consecutive_errors >= MAX_CONN_ERRORS {
                            return Err(TlsPlusError::new(format!(
                                "intercept proxy exceeded max consecutive accept errors ({MAX_CONN_ERRORS})"
                            )));
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    mut client: TcpStream,
    state: Arc<InterceptProxyState>,
) -> io::Result<()> {
    let client_addr = client.peer_addr().ok();
    let burp_stream = match TcpStream::connect(&state.burp_addr).await {
        Ok(stream) => stream,
        Err(err) => {
            state
                .report_error(format!(
                    "connect to Burp proxy {} failed: {err}",
                    state.burp_addr
                ))
                .await;
            return Err(err);
        }
    };

    let (mut client_reader, mut client_writer) = client.split();
    let (mut burp_reader, mut burp_writer) = burp_stream.into_split();

    let mut sniffer = ClientHelloSniffer::default();
    let state_for_capture = state.clone();

    let client_to_burp = async move {
        let mut buf = vec![0u8; READ_BUF_SIZE];
        loop {
            let n = client_reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }

            if let Some(client_hello) = sniffer.push(&buf[..n]) {
                state_for_capture.record_client_hello(client_hello).await;
            }

            burp_writer.write_all(&buf[..n]).await?;
        }
        let _ = burp_writer.shutdown().await;
        io::Result::Ok(())
    };

    let state_for_error = state.clone();
    let burp_to_client = async move {
        match tokio::io::copy(&mut burp_reader, &mut client_writer).await {
            Ok(_) => {
                let _ = client_writer.shutdown().await;
                Ok(())
            }
            Err(err) => {
                state_for_error
                    .report_error(format!("copy Burp -> client failed: {err}"))
                    .await;
                Err(err)
            }
        }
    };

    let result = tokio::try_join!(client_to_burp, burp_to_client);
    if let Err(err) = result {
        if let Some(addr) = client_addr {
            state
                .report_error(format!("connection {addr} terminated with error: {err}"))
                .await;
        } else {
            state
                .report_error(format!("connection terminated with error: {err}"))
                .await;
        }
    }
    Ok(())
}

#[derive(Default)]
struct ClientHelloSniffer {
    buffer: Vec<u8>,
    expected_len: Option<usize>,
    captured: bool,
}

impl ClientHelloSniffer {
    fn push(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if self.captured {
            return None;
        }

        self.buffer.extend_from_slice(data);

        if self.buffer.len() >= 1 && self.buffer[0] != 0x16 {
            // Not a TLS handshake record; stop attempting to capture.
            self.captured = true;
            return None;
        }

        if self.expected_len.is_none() && self.buffer.len() >= 5 {
            let len = u16::from_be_bytes([self.buffer[3], self.buffer[4]]) as usize;
            self.expected_len = Some(5 + len);
        }

        if let Some(total) = self.expected_len {
            if self.buffer.len() >= total {
                self.captured = true;
                return Some(self.buffer[..total].to_vec());
            }
        }

        None
    }
}

type TlsResult<T> = Result<T, TlsPlusError>;
