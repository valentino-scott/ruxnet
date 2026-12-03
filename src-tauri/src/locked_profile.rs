use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Local, NaiveDate};
use ring::{aead, pbkdf2};
use serde::Deserialize;
use std::num::NonZeroU32;

pub const ENGINE: &str = "locked-connect";
const MAX_FILE: usize = 8 * 1024 * 1024;
const MAX_PAYLOAD: usize = 5_000_000;
const ITERATIONS: u32 = 310_000;

#[derive(Deserialize)]
struct Envelope {
    format: String,
    version: u8,
    cipher: String,
    kdf: String,
    iterations: u32,
    salt: String,
    iv: String,
    ciphertext: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockedPayload {
    format: String,
    version: u8,
    pub profile: Configuration,
    pub secrets: Secrets,
    expires_on: Option<String>,
    target_device_id: Option<String>,
}

#[derive(Deserialize)]
pub struct Configuration {
    pub name: String,
    engine: String,
    settings: Settings,
}

#[derive(Deserialize)]
struct Settings {
    injector: Injector,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Injector {
    connection_type: String,
    pub server: String,
    pub port: u16,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub proxy_username: String,
    pub custom_headers: String,
    pub timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Secrets {
    pub injector_proxy_password: Option<String>,
}

impl LockedPayload {
    pub fn into_connection(self) -> (Injector, Option<String>) {
        (
            self.profile.settings.injector,
            self.secrets.injector_proxy_password,
        )
    }
}

pub fn unlock(file: &str, passphrase: &str, device_id: &str) -> Result<LockedPayload, String> {
    if file.len() > MAX_FILE || !(12..=256).contains(&passphrase.encode_utf16().count()) {
        return Err("Invalid locked file size or passphrase length.".into());
    }
    let invalid = || "This is not a supported locked .rt profile.".to_owned();
    let envelope: Envelope = serde_json::from_str(file).map_err(|_| invalid())?;
    if envelope.format != "ruxnet-profile-share"
        || envelope.version != 2
        || envelope.cipher != "AES-256-GCM"
        || envelope.kdf != "PBKDF2-SHA-256"
        || envelope.iterations != ITERATIONS
    {
        return Err(invalid());
    }
    let salt = STANDARD.decode(envelope.salt).map_err(|_| invalid())?;
    let iv: [u8; 12] = STANDARD
        .decode(envelope.iv)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    let mut ciphertext = STANDARD
        .decode(envelope.ciphertext)
        .map_err(|_| invalid())?;
    if salt.len() != 16 || !(16..=MAX_PAYLOAD + 16).contains(&ciphertext.len()) {
        return Err(invalid());
    }

    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ITERATIONS).unwrap(),
        &salt,
        passphrase.as_bytes(),
        &mut key,
    );
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &key).map_err(|_| invalid())?,
    );
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(b"ruxnet-profile-share:2"),
            &mut ciphertext,
        )
        .map_err(|_| {
            "Could not unlock the file. Check the passphrase or file integrity.".to_owned()
        })?;
    let payload: LockedPayload = serde_json::from_slice(plaintext).map_err(|_| invalid())?;
    let config = &payload.profile.settings.injector;
    if payload.format != "ruxnet-profile"
        || payload.version != 1
        || !matches!(payload.profile.engine.as_str(), "http-injector" | "proxy")
        || config.connection_type != "http-proxy"
        || config.server.trim().is_empty()
        || config.proxy_host.trim().is_empty()
        || config.port == 0
        || config.proxy_port == 0
        || !(100..=60_000).contains(&config.timeout_ms)
        || payload.profile.name.trim().is_empty()
        || payload.profile.name.chars().count() > 100
    {
        return Err(invalid());
    }
    if let Some(expiry) = &payload.expires_on {
        let expiry = NaiveDate::parse_from_str(expiry, "%Y-%m-%d").map_err(|_| invalid())?;
        if Local::now().date_naive() > expiry {
            return Err("This locked profile has expired.".into());
        }
    }
    if payload.target_device_id.as_ref().is_some_and(|target| {
        uuid::Uuid::parse_str(target).is_err() || !target.eq_ignore_ascii_case(device_id)
    }) {
        return Err("This locked profile is restricted to a different installation.".into());
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlocks_web_crypto_export_and_enforces_integrity_and_device_binding() {
        let file = include_str!("../testdata/locked-connect.rt");
        let device = "43a8562e-53b3-4c9f-9f5d-b8edc868a758";
        let passphrase = "test fixture only";
        let payload = unlock(file, passphrase, device).unwrap();
        assert_eq!(payload.profile.name, "Fixture");
        let (config, password) = payload.into_connection();
        assert_eq!(config.server, "example.test");
        assert_eq!(config.proxy_host, "proxy.test");
        assert_eq!(password.as_deref(), Some("fixture-password"));
        assert!(unlock(file, "wrong passphrase", device).is_err());
        assert!(unlock(file, passphrase, "").is_err());

        let mut changed: serde_json::Value = serde_json::from_str(file).unwrap();
        changed["version"] = serde_json::json!(1);
        assert!(unlock(&changed.to_string(), passphrase, device).is_err());
    }
}
