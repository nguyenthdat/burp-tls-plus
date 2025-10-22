use strum::VariantArray;
use wreq_util::Emulation;

#[uniffi::export]
pub fn get_fingerprints() -> Vec<String> {
    Emulation::VARIANTS
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect()
}
