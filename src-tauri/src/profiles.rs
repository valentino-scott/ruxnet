use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub group: String,
    pub engine: String,
    pub server: String,
    pub port: u16,
    pub is_default: bool,
    pub settings: Value,
    pub sensitive: HashMap<String, Value>,
    pub created_at: String,
    pub updated_at: String,
}

impl Profile {
    pub fn new(name: String, group: String, engine: String) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            group,
            engine,
            server: String::new(),
            port: 443,
            is_default: false,
            settings: serde_json::json!({}),
            sensitive: HashMap::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }
}

pub fn profiles_file(config_dir: &Path) -> PathBuf {
    config_dir.join("ruxnet").join("profiles.json")
}

pub fn read_profiles(config_dir: &Path) -> Result<Vec<Profile>, String> {
    let path = profiles_file(config_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("Could not read profiles: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("Invalid profiles file: {e}"))
}

pub fn write_profiles(config_dir: &Path, profiles: &[Profile]) -> Result<(), String> {
    let path = profiles_file(config_dir);
    let parent = path.parent().ok_or("Invalid profile path")?;
    fs::create_dir_all(parent).map_err(|e| format!("Could not create config directory: {e}"))?;

    let mut temp = parent.to_path_buf();
    temp.push(format!(".profiles-{}.tmp", Uuid::new_v4()));
    let json = serde_json::to_vec_pretty(profiles)
        .map_err(|e| format!("Could not serialize profiles: {e}"))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&temp)
        .map_err(|e| format!("Could not open temporary profile file: {e}"))?;
    let written = file.write_all(&json);
    drop(file);
    let result = written
        .map_err(|e| format!("Could not write temporary profile file: {e}"))
        .and_then(|()| {
            fs::rename(&temp, path).map_err(|e| format!("Could not replace profile file: {e}"))
        });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn profile_round_trip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ruxnet-test-{nanos}"));
        let profile = Profile::new("Test".into(), "General".into(), "ssh".into());
        write_profiles(&dir, std::slice::from_ref(&profile)).unwrap();
        let loaded = read_profiles(&dir).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "Test");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(profiles_file(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
