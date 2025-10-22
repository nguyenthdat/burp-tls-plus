uniffi::setup_scaffolding!();

pub mod certificate;
pub mod error;
pub mod fingerprints;
pub mod intercept;
pub mod transport;

pub use error::TlsPlusError;
pub use intercept::InterceptProxy;

#[uniffi::export]
pub fn stop_server() -> Option<String> {
    // wreq_util::stop_server();
    None
}

#[uniffi::export]
pub fn start_server(addr: &str)-> Option<String>{
    None
}