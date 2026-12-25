pub mod linux_proc;
pub mod windows_netstat;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::models::{NetworkSnapshot, NetworkSummary, RiskLevel, SocketEntry, TOOL_NAME, TOOL_VERSION};
use crate::risk::{assess_risk, classify_exposure, well_known_service};

pub fn collect_live_snapshot() -> NetworkSnapshot {
    let mut entries = collect_platform_entries();

    entries.sort_by(|a, b| {
        b.is_listening
            .cmp(&a.is_listening)
            .then_with(|| b.risk.cmp(&a.risk))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.protocol.as_str().cmp(b.protocol.as_str()))
    });

    build_snapshot(entries, std::env::consts::OS.to_string())
}

pub fn build_snapshot(entries: Vec<SocketEntry>, host_os: String) -> NetworkSnapshot {
    let listening_ports = entries.iter().filter(|e| e.is_listening).count();
    let active_connections = entries.iter().filter(|e| !e.is_listening).count();
    let public_exposed_listening = entries
        .iter()
        .filter(|e| e.is_listening && matches!(e.exposure, crate::models::ExposureScope::PublicAllInterfaces))
        .count();
    let loopback_listening = entries
        .iter()
        .filter(|e| e.is_listening && matches!(e.exposure, crate::models::ExposureScope::Loopback))
        .count();
    let critical_risks = entries.iter().filter(|e| e.risk == RiskLevel::Critical).count();
    let high_risks = entries.iter().filter(|e| e.risk == RiskLevel::High).count();
    let watch_risks = entries.iter().filter(|e| e.risk == RiskLevel::Watch).count();

    let summary = NetworkSummary {
        total_sockets: entries.len(),
        listening_ports,
        active_connections,
        public_exposed_listening,
        loopback_listening,
        critical_risks,
        high_risks,
        watch_risks,
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    NetworkSnapshot {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        captured_at_unix: now,
        host_os,
        entries,
        summary,
    }
}

#[cfg(target_os = "linux")]
fn collect_platform_entries() -> Vec<SocketEntry> {
    let (rows, inode_map) = linux_proc::collect_linux_raw();
    rows.into_iter()
        .map(|r| {
            let proc_info = inode_map.get(&r.inode);
            let pid = proc_info.map(|p| p.pid);
            let process_name = proc_info
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "unknown (elevated)".to_string());
            let exposure = classify_exposure(&r.local_addr);
            let (risk, risk_reason) = assess_risk(r.local_port, r.is_listening, exposure, &process_name);
            let service_hint = well_known_service(r.local_port).map(str::to_string);
            let id = format!(
                "{}::{}:{}->{}:{}::{}",
                r.protocol.as_str(),
                r.local_addr,
                r.local_port,
                r.remote_addr,
                r.remote_port,
                r.state
            );

            SocketEntry {
                id,
                protocol: r.protocol,
                local_addr: r.local_addr,
                local_port: r.local_port,
                remote_addr: r.remote_addr,
                remote_port: r.remote_port,
                state: r.state,
                is_listening: r.is_listening,
                exposure,
                pid,
                process_name,
                command_line: proc_info.and_then(|p| p.cmdline.clone()),
                executable_path: proc_info.and_then(|p| p.exe_path.clone()),
                service_hint,
                risk,
                risk_reason,
            }
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn collect_platform_entries() -> Vec<SocketEntry> {
    let (rows, pid_map) = windows_netstat::collect_windows_raw();
    rows.into_iter()
        .map(|r| {
            let process_name = pid_map
                .get(&r.pid)
                .cloned()
                .unwrap_or_else(|| if r.pid == 4 { "System".into() } else { format!("pid-{}", r.pid) });
            let exposure = classify_exposure(&r.local_addr);
            let (risk, risk_reason) = assess_risk(r.local_port, r.is_listening, exposure, &process_name);
            let service_hint = well_known_service(r.local_port).map(str::to_string);
            let id = format!(
                "{}::{}:{}->{}:{}::{}",
                r.protocol.as_str(),
                r.local_addr,
                r.local_port,
                r.remote_addr,
                r.remote_port,
                r.state
            );

            SocketEntry {
                id,
                protocol: r.protocol,
                local_addr: r.local_addr,
                local_port: r.local_port,
                remote_addr: r.remote_addr,
                remote_port: r.remote_port,
                state: r.state,
                is_listening: r.is_listening,
                exposure,
                pid: Some(r.pid),
                process_name,
                command_line: None,
                executable_path: None,
                service_hint,
                risk,
                risk_reason,
            }
        })
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn collect_platform_entries() -> Vec<SocketEntry> {
    Vec::new()
}
