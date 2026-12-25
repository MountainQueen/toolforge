use std::collections::HashMap;
use std::process::Command;

use crate::models::Protocol;

#[derive(Debug, Clone)]
pub struct WindowsSocketRow {
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub is_listening: bool,
    pub pid: u32,
}

/// Parses `netstat -ano` output into structured socket rows.
pub fn parse_netstat_ano(output: &str) -> Vec<WindowsSocketRow> {
    let mut rows = Vec::new();

    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }

        let proto_upper = cols[0].to_ascii_uppercase();
        if proto_upper != "TCP" && proto_upper != "UDP" {
            continue;
        }

        let Some((local_addr, local_port, is_v6)) = split_host_port(cols[1]) else {
            continue;
        };

        if proto_upper == "TCP" && cols.len() >= 5 {
            let Some((remote_addr, remote_port, _)) = split_host_port(cols[2]) else {
                continue;
            };
            let state = cols[3].to_ascii_uppercase();
            let pid = cols[4].parse::<u32>().unwrap_or(0);
            let is_listening = state == "LISTENING";
            let protocol = if is_v6 { Protocol::Tcp6 } else { Protocol::Tcp };

            rows.push(WindowsSocketRow {
                protocol,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                state: if is_listening { "LISTEN".into() } else { state },
                is_listening,
                pid,
            });
        } else if proto_upper == "UDP" {
            let pid = cols[3].parse::<u32>().unwrap_or(0);
            let protocol = if is_v6 { Protocol::Udp6 } else { Protocol::Udp };
            rows.push(WindowsSocketRow {
                protocol,
                local_addr,
                local_port,
                remote_addr: "*".into(),
                remote_port: 0,
                state: "LISTEN".into(),
                is_listening: true,
                pid,
            });
        }
    }

    rows
}

/// Parses `tasklist /FO CSV /NH` into a `PID -> ProcessName` map.
pub fn parse_tasklist_csv(output: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split("\",\"").collect();
        if parts.len() < 2 {
            continue;
        }
        let name = parts[0].trim_matches('"').to_string();
        let pid_str = parts[1].trim_matches('"');
        if let Ok(pid) = pid_str.parse::<u32>() {
            map.insert(pid, name);
        }
    }
    map
}

fn split_host_port(endpoint: &str) -> Option<(String, u16, bool)> {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, port_str) = rest.split_once("]:")?;
        let port = port_str.parse::<u16>().unwrap_or(0);
        return Some((addr.to_string(), port, true));
    }

    let idx = trimmed.rfind(':')?;
    let addr = &trimmed[..idx];
    let port_str = &trimmed[idx + 1..];
    let port = if port_str == "*" {
        0
    } else {
        port_str.parse::<u16>().ok()?
    };
    Some((addr.to_string(), port, false))
}

#[cfg(target_os = "windows")]
pub fn collect_windows_raw() -> (Vec<WindowsSocketRow>, HashMap<u32, String>) {
    let netstat_out = Command::new("netstat")
        .args(["-ano"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let tasklist_out = Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    (parse_netstat_ano(&netstat_out), parse_tasklist_csv(&tasklist_out))
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn collect_windows_raw() -> (Vec<WindowsSocketRow>, HashMap<u32, String>) {
    let _ = Command::new("netstat");
    (Vec::new(), HashMap::new())
}
