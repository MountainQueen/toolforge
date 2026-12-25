#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::{Child, Command};
use std::sync::Mutex;
use tauri::State;

struct ProxyProcess(Mutex<Option<Child>>);

#[tauri::command]
fn start_go_proxy(target: String, preset: String, state: State<'_, ProxyProcess>) -> Result<String, String> {
    let mut guard = state.0.lock().map_err(|_| "lock poisoned")?;
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
    }
    let child = Command::new("net-chaos")
        .args(["--target", &target, "--preset", &preset])
        .spawn()
        .map_err(|e| format!("Failed starting net-chaos Go proxy binary: {e}"))?;
    *guard = Some(child);
    Ok(format!("Started NetChaos proxy -> {target} ({preset})"))
}

#[tauri::command]
fn stop_go_proxy(state: State<'_, ProxyProcess>) -> Result<String, String> {
    let mut guard = state.0.lock().map_err(|_| "lock poisoned")?;
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        return Ok("Stopped NetChaos proxy.".into());
    }
    Ok("Proxy not running.".into())
}

fn main() {
    tauri::Builder::default()
        .manage(ProxyProcess(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![start_go_proxy, stop_go_proxy])
        .run(tauri::generate_context!())
        .expect("error running NetChaos Tauri app");
}
