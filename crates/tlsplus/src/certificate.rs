use anyhow::{Context, Result};
use directories::BaseDirs;
use once_cell::sync::Lazy;
use std::sync::Once;
use openssl::{
    asn1::Asn1Integer,
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{
        X509, X509NameBuilder,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectAlternativeName, SubjectKeyIdentifier,
        },
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicI64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const CA_FILE: &str = "ca.der";
pub const CA_KEY_FILE: &str = "caKey.der";

static OPENSSL_INIT: Once = Once::new();

pub static CURRENT_SERIAL: Lazy<AtomicI64> = Lazy::new(|| {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    AtomicI64::new(now)
});

pub fn config_path(file: &str) -> PathBuf {
    if let Some(b) = BaseDirs::new() {
        let dir = b.config_dir().join("burp-tls-plus");
        let _ = fs::create_dir_all(&dir);
        return dir.join(file);
    }
    PathBuf::from(file)
}

pub fn read_cert_from_disk(file: &Path) -> Result<X509> {
    let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    X509::from_der(&bytes).context("parse X509 DER")
}

pub fn read_private_key_from_disk(file: &Path) -> Result<PKey<Private>> {
    let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    // PKCS#8 DER, RSA
    PKey::private_key_from_der(&bytes).context("parse PKCS#8 private key (DER)")
}

pub fn asn1_time_from_systemtime(t: SystemTime) -> Result<Asn1Time> {
    let secs = t.duration_since(UNIX_EPOCH)?.as_secs() as i64;
    Ok(Asn1Time::from_unix(secs)?)
}

/// Create or load a self-signed CA certificate and its RSA private key.
/// Returns (X509 cert, PKey private key).
pub fn new_certificate_authority() -> Result<(X509, PKey<Private>)> {
    OPENSSL_INIT.call_once(|| {
        // Ensure OpenSSL global state is initialised exactly once across threads.
        let _ = openssl::init();
    });

    let cert_path = config_path(CA_FILE);
    let key_path = config_path(CA_KEY_FILE);

    // Try to load existing CA
    if cert_path.exists() && key_path.exists() {
        if let (Ok(cert), Ok(key)) = (
            read_cert_from_disk(&cert_path),
            read_private_key_from_disk(&key_path),
        ) {
            return Ok((cert, key));
        }
        // fall through and re-generate if either fails
    }

    // Generate RSA-2048 keypair
    let rsa = Rsa::generate(2048)?;
    let pkey = PKey::from_rsa(rsa)?;

    // Subject: CN=TLS Plus, O=Bit Byte Lab
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_nid(Nid::COMMONNAME, "TLS Plus")?;
    name_builder.append_entry_by_nid(Nid::ORGANIZATIONNAME, "Bit Byte Lab")?;
    let name = name_builder.build();

    // Serial: mirror the Go logic (time-based + atomic increment)
    let serial_i64 = CURRENT_SERIAL.fetch_add(1, Ordering::SeqCst);
    let serial_bytes = serial_i64.to_be_bytes();
    let mut bn = BigNum::from_slice(&serial_bytes)?;
    // Ensure positive (ASN.1 INTEGER is signed)
    if serial_i64 < 0 {
        bn = -bn;
    }
    let serial = Asn1Integer::from_bn(&bn)?;

    // Validity: NotBefore = now - 1y, NotAfter = now + 1y
    let now = SystemTime::now();
    let not_before = asn1_time_from_systemtime(now - Duration::from_secs(365 * 24 * 3600))?;
    let not_after = asn1_time_from_systemtime(now + Duration::from_secs(365 * 24 * 3600))?;

    // Build self-signed X.509 v3
    let mut builder = X509::builder()?;
    builder.set_version(2)?; // v3
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.set_pubkey(&pkey)?;

    // Build extensions that require x509v3 context, then drop the context before mutating the builder
    let (ski, aki, san) = {
        let ctx = builder.x509v3_context(None, None);
        let ski = SubjectKeyIdentifier::new().build(&ctx)?;
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .issuer(true)
            .build(&ctx)?;
        let san = SubjectAlternativeName::new()
            .dns("tlsplus")
            .dns("localhost")
            .build(&ctx)?;
        (ski, aki, san)
    };

    // CA: true
    builder.append_extension(BasicConstraints::new().critical().ca().build()?)?;

    // KeyUsage: KeyEncipherment | DigitalSignature | CertSign
    builder.append_extension(
        KeyUsage::new()
            .key_encipherment()
            .digital_signature()
            .key_cert_sign()
            .build()?,
    )?;

    // ExtKeyUsage: ServerAuth (unusual for a CA, but keeps parity)
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;

    // Subject Key Identifier (hash of SPKI)
    builder.append_extension(ski)?;
    // Authority Key Identifier (self)
    builder.append_extension(aki)?;

    // SANs: tlsplus, localhost (again: odd for a CA, but mirrors the Go)
    builder.append_extension(san)?;

    // Sign (SHA-256 with RSA)
    builder.sign(&pkey, MessageDigest::sha256())?;
    let cert: X509 = builder.build();

    // Persist as DER (0600-ish; on Unix you can tighten perms if needed)
    fs::write(&cert_path, cert.to_der()?)
        .with_context(|| format!("writing {}", cert_path.display()))?;
    fs::write(&key_path, pkey.private_key_to_pkcs8()?)
        .with_context(|| format!("writing {}", key_path.display()))?;

    Ok((cert, pkey))
}
