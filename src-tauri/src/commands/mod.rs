use crate::profiles::{Profile, read_profiles, write_profiles};
use crate::{locked_profile, network};
use chrono::Utc;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use tauri::{AppHandle, Manager};
use uuid::Uuid;

static PROFILE_WRITE_LOCK: Mutex<()> = Mutex::new(());

fn lock_profile_write() -> Result<MutexGuard<'static, ()>, String> {
    PROFILE_WRITE_LOCK
        .lock()
        .map_err(|_| "Profile storage is unavailable.".into())
}

fn config_dir(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .app_config_dir()
        .map_err(|e| format!("Could not resolve config directory: {e}"))
}

fn public_profiles(config_dir: &std::path::Path) -> Result<Vec<Profile>, String> {
    read_profiles(config_dir).map(|profiles| {
        profiles
            .into_iter()
            .map(|mut profile| {
                if profile.engine == locked_profile::ENGINE {
                    profile.settings = serde_json::json!({});
                }
                profile
            })
            .collect()
    })
}

#[tauri::command]
pub async fn import_locked_profile(
    app: AppHandle,
    file: String,
    passphrase: String,
    device_id: String,
) -> Result<(), String> {
    let (file, name) = tauri::async_runtime::spawn_blocking(move || {
        locked_profile::unlock(&file, &passphrase, &device_id)
            .map(|payload| (file, payload.profile.name))
    })
    .await
    .map_err(|_| "Could not read the locked profile.".to_owned())??;

    let _write_guard = lock_profile_write()?;
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    let mut profile = Profile::new(name, "Shared".into(), locked_profile::ENGINE.into());
    profile.settings = serde_json::json!({ "envelope": file });
    profiles.push(profile);
    write_profiles(&dir, &profiles)
}

#[tauri::command]
pub async fn start_locked_profile(
    app: AppHandle,
    state: tauri::State<'_, network::ConnectForward>,
    id: String,
    passphrase: String,
    device_id: String,
) -> Result<String, String> {
    let dir = config_dir(&app)?;
    let (config, password) = tauri::async_runtime::spawn_blocking(move || {
        let profiles = read_profiles(&dir)?;
        let file = profiles
            .iter()
            .find(|profile| profile.id == id && profile.engine == locked_profile::ENGINE)
            .and_then(|profile| profile.settings.get("envelope"))
            .and_then(serde_json::Value::as_str)
            .ok_or("Locked profile not found.")?;
        locked_profile::unlock(file, &passphrase, &device_id)
            .map(locked_profile::LockedPayload::into_connection)
    })
    .await
    .map_err(|_| "Could not read the locked profile.".to_owned())??;

    let username =
        (!config.proxy_username.trim().is_empty()).then(|| config.proxy_username.trim().to_owned());
    let password = password.filter(|value| !value.is_empty());
    network::start_connect_forward(
        state, config.proxy_host.trim().to_owned(), config.proxy_port,
        config.server.trim().to_owned(), config.port, username, password,
        Some(config.custom_headers), None, Some(config.timeout_ms),
    ).await.map_err(|_| "Could not start the locked connection. Check that no other forward is running and contact the profile sender if the problem continues.".into())
}

#[tauri::command]
pub fn list_profiles(app: AppHandle) -> Result<Vec<Profile>, String> {
    public_profiles(&config_dir(&app)?)
}

#[tauri::command]
pub fn save_profile(app: AppHandle, mut profile: Profile) -> Result<Profile, String> {
    let _write_guard = lock_profile_write()?;
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    if profile.engine == locked_profile::ENGINE
        || profiles
            .iter()
            .any(|item| item.id == profile.id && item.engine == locked_profile::ENGINE)
    {
        return Err("Locked profiles cannot be edited.".into());
    }
    profile.name = profile.name.trim().to_string();
    if profile.name.is_empty() {
        return Err("Profile name cannot be empty".into());
    }
    profile.updated_at = Utc::now().to_rfc3339();
    if profile.id.trim().is_empty() {
        profile.id = Uuid::new_v4().to_string();
    }
    if profile.is_default {
        for item in &mut profiles {
            item.is_default = false;
        }
    }
    if let Some(index) = profiles.iter().position(|item| item.id == profile.id) {
        profiles[index] = profile.clone();
    } else {
        profiles.push(profile.clone());
    }
    write_profiles(&dir, &profiles)?;
    Ok(profile)
}

#[tauri::command]
pub fn delete_profile(app: AppHandle, id: String) -> Result<(), String> {
    let _write_guard = lock_profile_write()?;
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    let before = profiles.len();
    profiles.retain(|profile| profile.id != id);
    if profiles.len() == before {
        return Err("Profile not found".into());
    }
    write_profiles(&dir, &profiles)
}

#[tauri::command]
pub fn duplicate_profile(app: AppHandle, id: String) -> Result<Profile, String> {
    let _write_guard = lock_profile_write()?;
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    let source = profiles
        .iter()
        .find(|profile| profile.id == id)
        .cloned()
        .ok_or("Profile not found")?;
    if source.engine == locked_profile::ENGINE {
        return Err("Locked profiles cannot be duplicated.".into());
    }
    let now = Utc::now().to_rfc3339();
    let copy = Profile {
        id: Uuid::new_v4().to_string(),
        name: format!("{} Copy", source.name),
        is_default: false,
        created_at: now.clone(),
        updated_at: now,
        ..source
    };
    profiles.push(copy.clone());
    write_profiles(&dir, &profiles)?;
    Ok(copy)
}

#[tauri::command]
pub fn import_profiles(app: AppHandle, json: String) -> Result<Vec<Profile>, String> {
    let imported: Vec<Profile> =
        serde_json::from_str(&json).map_err(|e| format!("Invalid profile JSON: {e}"))?;
    if imported
        .iter()
        .any(|profile| profile.engine == locked_profile::ENGINE)
    {
        return Err("Import locked profiles using their original .rt files.".into());
    }
    let _write_guard = lock_profile_write()?;
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    for mut profile in imported {
        profile.id = Uuid::new_v4().to_string();
        profile.is_default = false;
        profiles.push(profile);
    }
    write_profiles(&dir, &profiles)?;
    public_profiles(&dir)
}

#[tauri::command]
pub fn export_profiles(app: AppHandle) -> Result<String, String> {
    let mut profiles = read_profiles(&config_dir(&app)?)?;
    profiles.retain(|profile| profile.engine != locked_profile::ENGINE);
    serde_json::to_string_pretty(&profiles).map_err(|e| format!("Could not export profiles: {e}"))
}

#[tauri::command]
pub fn check_dependencies() -> Vec<serde_json::Value> {
    let binaries = ["sing-box", "xray", "ssh", "wg", "ip", "openresolv", "ping"];
    binaries
        .iter()
        .map(|binary| {
            let available = Command::new("sh")
                .args(["-c", &format!("command -v {binary} >/dev/null 2>&1")])
                .status()
                .is_ok_and(|status| status.success());
            serde_json::json!({"name": binary, "available": available})
        })
        .collect()
}
