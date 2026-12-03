#[cfg(target_os = "android")]
mod android_tethering;
mod commands;
mod hotspot;
mod locked_profile;
mod network;
mod profiles;
mod singbox_runtime;

#[tauri::command]
async fn android_tethering_addresses(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    #[cfg(target_os = "android")]
    return android_tethering::android_tethering_addresses(app).await;
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err("Android tethering is available in the APK.".into())
    }
}

#[tauri::command]
async fn open_android_tethering_settings(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    return android_tethering::open_android_tethering_settings(app).await;
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err("Android tethering is available in the APK.".into())
    }
}

use tracing_subscriber::EnvFilter;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder.plugin(android_tethering::init());

    builder
        .plugin(tauri_plugin_opener::init())
        .manage(hotspot::Hotspot::default())
        .manage(network::ConnectForward::default())
        .manage(singbox_runtime::SingBoxRuntime::default())
        .invoke_handler(tauri::generate_handler![
            commands::list_profiles,
            commands::save_profile,
            commands::delete_profile,
            commands::duplicate_profile,
            commands::import_profiles,
            commands::import_locked_profile,
            commands::start_locked_profile,
            commands::export_profiles,
            commands::check_dependencies,
            network::test_dns,
            network::test_tcp,
            network::ping_host,
            network::test_udp_dns,
            network::test_tls,
            network::check_http_response,
            network::test_http_connect,
            network::start_connect_forward,
            android_tethering_addresses,
            open_android_tethering_settings,
            hotspot::hotspot_devices,
            hotspot::start_hotspot,
            hotspot::stop_hotspot,
            network::stop_connect_forward,
            network::connect_forward_status,
            network::system_traffic_counters,
            singbox_runtime::start_sing_box,
            singbox_runtime::stop_sing_box,
            singbox_runtime::sing_box_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
