uniffi::setup_scaffolding!();

pub mod certificate;
pub mod error;
pub mod fingerprints;
pub mod transport;

pub use error::TlsPlusError;

#[uniffi::export]
pub fn stop_server() -> Result<(), TlsPlusError> {
    // wreq_util::stop_server();
    Ok(())
}
