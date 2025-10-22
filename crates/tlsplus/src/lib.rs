uniffi::setup_scaffolding!();

pub mod certificate;
pub mod fingerprints;
pub mod transport;

#[uniffi::export]
pub fn stop_server() -> Option<String> {
    // wreq_util::stop_server();
    None
}