use std::path::PathBuf;
use std::sync::Mutex;

use port_guardian_core::collectors::collect_live_snapshot;
use port_guardian_core::control::terminate_process;
use port_guardian_core::demo::create_demo_scan_with_diff;
use port_guardian_core::diff::diff_snapshots;
use port_guardian_core::models::{NetworkSnapshot, ScanWithDiff};
use port_guardian_core::report::{write_html_report, write_json_report};
use tauri::State;

pub struct GuardianState {
    pub last_snapshot: Mutex<Option<NetworkSnapshot>>,
    pub last_scan: Mutex<Option<ScanWithDiff>>,
}

impl Default for GuardianState {
    fn default() -> Self {
        Self {
            last_snapshot: Mutex::new(None),
            last_scan: Mutex::new(None),
        }
    }
}

#[tauri::command]
fn scan_ports(state: State<'_, GuardianState>) -> Result<ScanWithDiff, String> {
    let current = collect_live_snapshot();
    let mut prev_guard = state
        .last_snapshot
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let changes = diff_snapshots(prev_guard.as_ref(), &current);
    *prev_guard = Some(current.clone());

    let result = ScanWithDiff {
        snapshot: current,
        changes,
    };
    if let Ok(mut last) = state.last_scan.lock() {
        *last = Some(result.clone());
    }
    Ok(result)
}

#[tauri::command]
fn load_demo_snapshot(state: State<'_, GuardianState>) -> Result<ScanWithDiff, String> {
    let demo = create_demo_scan_with_diff();
    if let Ok(mut last) = state.last_scan.lock() {
        *last = Some(demo.clone());
    }
    Ok(demo)
}

#[tauri::command]
fn stop_process(pid: u32) -> Result<String, String> {
    terminate_process(pid)
}

#[tauri::command]
fn export_report(
    format: String,
    output_path: String,
    state: State<'_, GuardianState>,
) -> Result<String, String> {
    let guard = state
        .last_scan
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let scan = guard
        .as_ref()
        .ok_or_else(|| "Run a scan before exporting a report.".to_string())?;

    let path = PathBuf::from(output_path);
    match format.to_lowercase().as_str() {
        "html" => write_html_report(scan, &path),
        "json" => write_json_report(scan, &path),
        other => Err(format!("Unsupported format: {other}")),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(GuardianState::default())
        .invoke_handler(tauri::generate_handler![
            scan_ports,
            load_demo_snapshot,
            stop_process,
            export_report
        ])
        .run(tauri::generate_context!())
        .expect("error while running PortGuardian Tauri application");
}
