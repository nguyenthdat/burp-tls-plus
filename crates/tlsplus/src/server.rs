use crate::TlsPlusError;

#[uniffi::export]
pub fn stop_server() -> Result<(), TlsPlusError> {
    // wreq_util::stop_server();
    Ok(())
}