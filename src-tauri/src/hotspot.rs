use serde::Serialize;
use std::net::Ipv4Addr;
use tokio::{process::Command, sync::Mutex};
use uuid::Uuid;

#[derive(Default)]
pub struct Hotspot(Mutex<Option<String>>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HotspotStatus {
    ssid: String,
    address: Option<Ipv4Addr>,
}

async fn nmcli(args: &[&str]) -> Result<String, String> {
    let output = Command::new("nmcli")
        .args(["--wait", "15"])
        .args(args)
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| format!("Could not run NetworkManager's nmcli: {error}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[tauri::command]
pub async fn hotspot_devices() -> Result<Vec<String>, String> {
    let output = nmcli(&[
        "-t",
        "--escape",
        "no",
        "-f",
        "DEVICE,TYPE",
        "device",
        "status",
    ])
    .await?;
    Ok(output
        .lines()
        .filter_map(|line| line.strip_suffix(":wifi"))
        .map(str::to_owned)
        .collect())
}

#[tauri::command]
pub async fn start_hotspot(
    state: tauri::State<'_, Hotspot>,
    device: String,
    ssid: String,
    password: String,
) -> Result<HotspotStatus, String> {
    let mut active = state.0.lock().await;
    if active.is_some() {
        return Err("Stop the current Ruxnet hotspot first.".into());
    }
    if !hotspot_devices().await?.contains(&device) {
        return Err("Select a Wi-Fi adapter managed by NetworkManager.".into());
    }
    if ssid.trim().is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
        return Err("Enter a hotspot name of up to 32 bytes.".into());
    }
    if !(8..=63).contains(&password.len())
        || !password.bytes().all(|byte| (32..=126).contains(&byte))
    {
        return Err("Use 8–63 printable ASCII characters for the hotspot password.".into());
    }

    let uuid = Uuid::new_v4().to_string();
    let name = format!("Ruxnet-{uuid}");
    nmcli(&[
        "connection",
        "add",
        "save",
        "no",
        "type",
        "wifi",
        "ifname",
        &device,
        "con-name",
        &name,
        "connection.uuid",
        &uuid,
        "connection.autoconnect",
        "no",
        "ssid",
        &ssid,
        "802-11-wireless.mode",
        "ap",
        "802-11-wireless-security.key-mgmt",
        "wpa-psk",
        "802-11-wireless-security.psk",
        &password,
        "ipv4.method",
        "shared",
        "ipv6.method",
        "disabled",
    ])
    .await
    .map_err(|_| {
        "NetworkManager could not create the hotspot profile. Check Wi-Fi and hotspot permissions."
            .to_owned()
    })?;
    *active = Some(uuid.clone());

    if let Err(error) = nmcli(&["connection", "up", "uuid", &uuid]).await {
        if nmcli(&["connection", "delete", "uuid", &uuid])
            .await
            .is_ok()
        {
            *active = None;
        }
        return Err(format!("Could not activate the hotspot: {error}"));
    }
    let address = nmcli(&["-g", "IP4.ADDRESS", "device", "show", &device])
        .await
        .ok()
        .and_then(|output| {
            output
                .lines()
                .find_map(|line| line.split('/').next()?.parse().ok())
        });
    Ok(HotspotStatus { ssid, address })
}

#[tauri::command]
pub async fn stop_hotspot(state: tauri::State<'_, Hotspot>) -> Result<(), String> {
    let mut active = state.0.lock().await;
    if let Some(uuid) = active.as_deref() {
        nmcli(&["connection", "delete", "uuid", uuid]).await?;
        *active = None;
    }
    Ok(())
}

impl Drop for Hotspot {
    fn drop(&mut self) {
        if let Some(uuid) = self.0.get_mut().take() {
            let _ = std::process::Command::new("nmcli")
                .args(["--wait", "3", "connection", "delete", "uuid", &uuid])
                .output();
        }
    }
}
