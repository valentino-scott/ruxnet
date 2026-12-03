use serde::Deserialize;
use tauri::{
    Manager, Runtime,
    plugin::{Builder, PluginHandle, TauriPlugin},
};

struct Tethering<R: Runtime>(PluginHandle<R>);

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("android-tethering")
        .setup(|app, api| {
            let handle = api.register_android_plugin("com.ruxnet.desktop", "TetheringPlugin")?;
            app.manage(Tethering(handle));
            Ok(())
        })
        .build()
}

#[derive(Deserialize)]
struct Addresses {
    addresses: Vec<String>,
}

pub async fn android_tethering_addresses(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    app.state::<Tethering<tauri::Wry>>()
        .0
        .run_mobile_plugin_async::<Addresses>("addresses", ())
        .await
        .map(|result| result.addresses)
        .map_err(|error| error.to_string())
}

pub async fn open_android_tethering_settings(app: tauri::AppHandle) -> Result<(), String> {
    app.state::<Tethering<tauri::Wry>>()
        .0
        .run_mobile_plugin_async("openSettings", ())
        .await
        .map_err(|error| error.to_string())
}
