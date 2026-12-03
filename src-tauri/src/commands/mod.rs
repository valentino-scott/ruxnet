use crate::profiles::{read_profiles, write_profiles, Profile};
use chrono::Utc;
use std::process::Command;
use tauri::{AppHandle, Manager};
use uuid::Uuid;

fn config_dir(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .app_config_dir()
        .map_err(|e| format!("Could not resolve config directory: {e}"))
}

#[tauri::command]
pub fn list_profiles(app: AppHandle) -> Result<Vec<Profile>, String> {
    read_profiles(&config_dir(&app)?)
}

#[tauri::command]
pub fn save_profile(app: AppHandle, mut profile: Profile) -> Result<Profile, String> {
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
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
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    let source = profiles
        .iter()
        .find(|profile| profile.id == id)
        .cloned()
        .ok_or("Profile not found")?;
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
    let dir = config_dir(&app)?;
    let mut profiles = read_profiles(&dir)?;
    for mut profile in imported {
        profile.id = Uuid::new_v4().to_string();
        profile.is_default = false;
        profiles.push(profile);
    }
    write_profiles(&dir, &profiles)?;
    read_profiles(&dir)
}

#[tauri::command]
pub fn export_profiles(app: AppHandle) -> Result<String, String> {
    let profiles = read_profiles(&config_dir(&app)?)?;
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
