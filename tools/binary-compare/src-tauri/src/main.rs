#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use binary_compare_core::{compare_binaries, parse_binary, run_demo_comparison, BinaryDiffReport};

#[tauri::command]
fn compare_files(old_path: String, new_path: String) -> Result<BinaryDiffReport, String> {
    let b1 = fs::read(&old_path).map_err(|e| format!("Failed reading {old_path}: {e}"))?;
    let b2 = fs::read(&new_path).map_err(|e| format!("Failed reading {new_path}: {e}"))?;
    Ok(compare_binaries(parse_binary(&old_path, &b1), parse_binary(&new_path, &b2)))
}

#[tauri::command]
fn load_demo_diff() -> BinaryDiffReport {
    run_demo_comparison()
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![compare_files, load_demo_diff])
        .run(tauri::generate_context!())
        .expect("error running BinaryCompare Tauri app");
}
