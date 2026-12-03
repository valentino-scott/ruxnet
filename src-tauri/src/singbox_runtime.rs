use serde::Serialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager, State};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;
use uuid::Uuid;

const MAX_CONFIG_BYTES: usize = 2_000_000;
const MAX_LOG_LINES: usize = 300;
const MAX_LOG_LINE_LENGTH: usize = 2_000;
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Default)]
pub struct SingBoxRuntime {
    process: Mutex<Option<RunningSingBox>>,
    logs: Arc<Mutex<VecDeque<String>>>,
}

struct RunningSingBox {
    child: Child,
    pid: u32,
    config_path: PathBuf,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SingBoxRuntimeStatus {
    running: bool,
    pid: Option<u32>,
    logs: Vec<String>,
}

#[tauri::command]
pub async fn start_sing_box(
    app: AppHandle,
    runtime: State<'_, SingBoxRuntime>,
    config: String,
) -> Result<SingBoxRuntimeStatus, String> {
    validate_runtime_config(&config)?;
    let config_path = write_runtime_config(&app, &config)?;

    let mut check_command = Command::new("sing-box");
    check_command
        .args(["check", "-c"])
        .arg(&config_path)
        .kill_on_drop(true);
    let check_result = timeout(CHECK_TIMEOUT, check_command.output()).await;

    let check_output = match check_result {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            remove_runtime_config(&config_path)?;
            return Err(format!("Could not run sing-box check: {error}"));
        }
        Err(_) => {
            remove_runtime_config(&config_path)?;
            return Err("sing-box config validation timed out after 20 seconds.".into());
        }
    };
    if !check_output.status.success() {
        remove_runtime_config(&config_path)?;
        let detail = command_output_text(&check_output.stdout, &check_output.stderr);
        return Err(format!("sing-box rejected this configuration: {detail}"));
    }

    let mut process = runtime.process.lock().await;
    let previous_exit = match process.as_mut() {
        Some(current) => match current.child.try_wait() {
            Ok(Some(status)) => Some(status),
            Ok(None) => {
                remove_runtime_config(&config_path)?;
                return Err("sing-box is already running.".into());
            }
            Err(error) => {
                remove_runtime_config(&config_path)?;
                return Err(format!("Could not inspect the current sing-box process: {error}"));
            }
        },
        None => None,
    };
    if let Some(status) = previous_exit {
        let exited = process.take().expect("running process must be present");
        remove_runtime_config(&exited.config_path)?;
        push_log(
            &runtime.logs,
            format!("Previous sing-box process exited ({status})."),
        )
        .await;
    }

    runtime.logs.lock().await.clear();
    let mut child = match Command::new("sing-box")
        .args(["run", "-c"])
        .arg(&config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            remove_runtime_config(&config_path)?;
            return Err(format!("Could not start sing-box: {error}"));
        }
    };
    let Some(pid) = child.id() else {
        let _ = child.start_kill();
        remove_runtime_config(&config_path)?;
        return Err("Could not read the sing-box process ID.".into());
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    *process = Some(RunningSingBox {
        child,
        pid,
        config_path,
    });
    drop(process);

    if let Some(stdout) = stdout {
        tokio::spawn(read_process_output(stdout, "stdout", Arc::clone(&runtime.logs)));
    }
    if let Some(stderr) = stderr {
        tokio::spawn(read_process_output(stderr, "stderr", Arc::clone(&runtime.logs)));
    }
    push_log(&runtime.logs, format!("Started sing-box (PID {pid}).")).await;

    sing_box_status_inner(&runtime).await
}

#[tauri::command]
pub async fn stop_sing_box(
    runtime: State<'_, SingBoxRuntime>,
) -> Result<SingBoxRuntimeStatus, String> {
    let mut process = runtime.process.lock().await;
    let Some(mut running) = process.take() else {
        drop(process);
        return sing_box_status_inner(&runtime).await;
    };

    let stop_result = match running.child.try_wait() {
        Ok(Some(_)) => Ok(()),
        Ok(None) => running
            .child
            .kill()
            .await
            .map_err(|error| format!("Could not stop sing-box: {error}")),
        Err(error) => Err(format!("Could not inspect sing-box before stopping: {error}")),
    };
    let wait_result = running
        .child
        .wait()
        .await
        .map_err(|error| format!("Could not wait for sing-box to stop: {error}"));
    let cleanup_result = remove_runtime_config(&running.config_path);
    drop(process);

    stop_result?;
    let exit_status = wait_result?;
    cleanup_result?;
    push_log(
        &runtime.logs,
        format!("Stopped sing-box (PID {}, exit {exit_status}).", running.pid),
    )
    .await;
    sing_box_status_inner(&runtime).await
}

#[tauri::command]
pub async fn sing_box_status(
    runtime: State<'_, SingBoxRuntime>,
) -> Result<SingBoxRuntimeStatus, String> {
    let mut process = runtime.process.lock().await;
    let exited = match process.as_mut() {
        Some(running) => running
            .child
            .try_wait()
            .map_err(|error| format!("Could not inspect sing-box status: {error}"))?,
        None => None,
    };

    if let Some(status) = exited {
        let running = process.take().expect("exited process must be present");
        remove_runtime_config(&running.config_path)?;
        push_log(
            &runtime.logs,
            format!("sing-box exited with status {status}."),
        )
        .await;
    }
    let running = process.as_ref();
    let status = SingBoxRuntimeStatus {
        running: running.is_some(),
        pid: running.map(|process| process.pid),
        logs: Vec::new(),
    };
    drop(process);
    status_with_logs(&runtime, status).await
}

impl Drop for SingBoxRuntime {
    fn drop(&mut self) {
        if let Ok(mut process) = self.process.try_lock() {
            if let Some(mut running) = process.take() {
                let _ = running.child.start_kill();
                let _ = fs::remove_file(running.config_path);
            }
        }
    }
}

async fn sing_box_status_inner(runtime: &SingBoxRuntime) -> Result<SingBoxRuntimeStatus, String> {
    let mut process = runtime.process.lock().await;
    let exited = match process.as_mut() {
        Some(running) => running
            .child
            .try_wait()
            .map_err(|error| format!("Could not inspect sing-box status: {error}"))?,
        None => None,
    };
    if let Some(status) = exited {
        let exited = process.take().expect("exited process must be present");
        remove_runtime_config(&exited.config_path)?;
        push_log(&runtime.logs, format!("sing-box exited with status {status}.")).await;
    }
    let running = process.as_ref();
    let status = SingBoxRuntimeStatus {
        running: running.is_some(),
        pid: running.map(|process| process.pid),
        logs: Vec::new(),
    };
    drop(process);
    status_with_logs(runtime, status).await
}

async fn status_with_logs(
    runtime: &SingBoxRuntime,
    mut status: SingBoxRuntimeStatus,
) -> Result<SingBoxRuntimeStatus, String> {
    status.logs = runtime.logs.lock().await.iter().cloned().collect();
    Ok(status)
}

fn validate_runtime_config(config: &str) -> Result<(), String> {
    if config.len() > MAX_CONFIG_BYTES {
        return Err("sing-box configuration exceeds the 2 MB limit.".into());
    }
    let parsed: Value = serde_json::from_str(config)
        .map_err(|error| format!("Invalid sing-box JSON: {error}"))?;
    let root = parsed
        .as_object()
        .ok_or_else(|| "sing-box configuration root must be a JSON object.".to_string())?;
    if root
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|inbound| {
                inbound
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("tun"))
            })
        })
    {
        return Err("TUN inbounds are disabled; system routing will not be changed.".into());
    }
    Ok(())
}

fn write_runtime_config(app: &AppHandle, config: &str) -> Result<PathBuf, String> {
    let directory = app
        .path()
        .app_cache_dir()
        .map_err(|error| format!("Could not locate the app cache directory: {error}"))?
        .join("sing-box");
    fs::create_dir_all(&directory)
        .map_err(|error| format!("Could not create the sing-box runtime directory: {error}"))?;
    let path = directory.join(format!("runtime-{}.json", Uuid::new_v4()));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|error| format!("Could not create a temporary sing-box config: {error}"))?;
    if let Err(error) = file.write_all(config.as_bytes()).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&path);
        return Err(format!("Could not write temporary sing-box config: {error}"));
    }
    Ok(path)
}

fn remove_runtime_config(path: &PathBuf) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove temporary sing-box config: {error}")),
    }
}

fn command_output_text(stdout: &[u8], stderr: &[u8]) -> String {
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    );
    let detail = output.trim();
    if detail.is_empty() {
        "no details returned by sing-box".into()
    } else {
        detail.chars().take(MAX_LOG_LINE_LENGTH).collect()
    }
}

async fn push_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let mut logs = logs.lock().await;
    logs.push_back(line.chars().take(MAX_LOG_LINE_LENGTH).collect());
    while logs.len() > MAX_LOG_LINES {
        logs.pop_front();
    }
}

async fn read_process_output<R>(stream: R, label: &'static str, logs: Arc<Mutex<VecDeque<String>>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut lines = BufReader::new(stream).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => push_log(&logs, format!("[{label}] {line}")).await,
            Ok(None) => break,
            Err(error) => {
                push_log(&logs, format!("[{label}] log read failed: {error}")).await;
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::validate_runtime_config;

    #[test]
    fn rejects_tun_inbounds_case_insensitively() {
        let result = validate_runtime_config(r#"{"inbounds":[{"type":"TuN"}]}"#);
        assert!(result.unwrap_err().contains("TUN inbounds are disabled"));
    }

    #[test]
    fn allows_non_tun_user_space_inbounds() {
        assert!(validate_runtime_config(r#"{"inbounds":[{"type":"socks"}]}"#).is_ok());
    }
}
