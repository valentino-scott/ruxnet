mod commands;
mod network;
mod profiles;
mod singbox_runtime;

use tracing_subscriber::EnvFilter;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(singbox_runtime::SingBoxRuntime::default())
        .invoke_handler(tauri::generate_handler![
            commands::list_profiles,
            commands::save_profile,
            commands::delete_profile,
            commands::duplicate_profile,
            commands::import_profiles,
            commands::export_profiles,
            commands::check_dependencies,
            network::test_dns,
            network::test_tcp,
            network::ping_host,
            network::test_udp_dns,
            network::test_tls,
            network::check_http_response,
            network::test_http_connect,
            network::system_traffic_counters,
            singbox_runtime::start_sing_box,
            singbox_runtime::stop_sing_box,
            singbox_runtime::sing_box_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
