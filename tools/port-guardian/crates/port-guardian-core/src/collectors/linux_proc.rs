use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::models::Protocol;

#[derive(Debug, Clone)]
pub struct RawSocketRow {
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub is_listening: bool,
    pub inode: u64,
}

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub cmdline: Option<String>,
    pub exe_path: Option<String>,
}

/// Parses Linux `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6` text.
pub fn parse_proc_net_table(content: &str, proto: Protocol) -> Vec<RawSocketRow> {
    let mut rows = Vec::new();
    let is_ipv6 = matches!(proto, Protocol::Tcp6 | Protocol::Udp6);

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }

        let Some((local_addr, local_port)) = parse_hex_endpoint(cols[1], is_ipv6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_hex_endpoint(cols[2], is_ipv6) else {
            continue;
        };

        let state_code = u8::from_str_radix(cols[3], 16).unwrap_or(0);
        let (state, is_listening) = map_linux_state(state_code, proto);
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        rows.push(RawSocketRow {
            protocol: proto,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            is_listening,
            inode,
        });
    }

    rows
}

fn map_linux_state(code: u8, proto: Protocol) -> (String, bool) {
    if !proto.is_tcp() {
        // UDP sockets in /proc/net/udp use 0x07 (CLOSE/UNCONN) when bound & listening
        return match code {
            0x01 => ("ESTABLISHED".into(), false),
            _ => ("LISTEN".into(), true),
        };
    }

    match code {
        0x01 => ("ESTABLISHED".into(), false),
        0x02 => ("SYN_SENT".into(), false),
        0x03 => ("SYN_RECV".into(), false),
        0x04 => ("FIN_WAIT1".into(), false),
        0x05 => ("FIN_WAIT2".into(), false),
        0x06 => ("TIME_WAIT".into(), false),
        0x07 => ("CLOSE".into(), false),
        0x08 => ("CLOSE_WAIT".into(), false),
        0x09 => ("LAST_ACK".into(), false),
        0x0A => ("LISTEN".into(), true),
        0x0B => ("CLOSING".into(), false),
        _ => (format!("STATE_{code:02X}"), false),
    }
}

pub fn parse_hex_endpoint(hex_ep: &str, is_ipv6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_ep.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        // Linux /proc/net/tcp stores IPv4 in host byte order (little-endian on x86_64/arm64)
        let bytes = raw.to_le_bytes();
        let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        Some((ip.to_string(), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for word_idx in 0..4 {
            let chunk = &ip_hex[word_idx * 8..(word_idx + 1) * 8];
            let word = u32::from_str_radix(chunk, 16).ok()?;
            let le = word.to_le_bytes();
            octets[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&le);
        }
        let ip = Ipv6Addr::from(octets);
        Some((ip.to_string(), port))
    }
}

/// Maps socket inode numbers -> owning process metadata by walking `/proc/<pid>/fd`.
pub fn build_inode_process_map() -> HashMap<u64, ProcInfo> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in entries.flatten() {
        let Ok(name_os) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name_os.parse::<u32>() else {
            continue;
        };

        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        let mut inodes = Vec::new();
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if let Some(s) = target.to_str() {
                    if let Some(rest) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                        if let Ok(inode) = rest.parse::<u64>() {
                            inodes.push(inode);
                        }
                    }
                }
            }
        }

        if inodes.is_empty() {
            continue;
        }

        let name = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{pid}"));

        let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|seg| !seg.is_empty())
                    .map(|seg| String::from_utf8_lossy(seg).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|s| !s.is_empty());

        let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());

        let info = ProcInfo {
            pid,
            name,
            cmdline,
            exe_path,
        };

        for inode in inodes {
            map.entry(inode).or_insert_with(|| info.clone());
        }
    }

    map
}

pub fn collect_linux_raw() -> (Vec<RawSocketRow>, HashMap<u64, ProcInfo>) {
    let tables = [
        ("/proc/net/tcp", Protocol::Tcp),
        ("/proc/net/tcp6", Protocol::Tcp6),
        ("/proc/net/udp", Protocol::Udp),
        ("/proc/net/udp6", Protocol::Udp6),
    ];

    let mut rows = Vec::new();
    for (path, proto) in tables {
        if let Ok(text) = fs::read_to_string(path) {
            rows.extend(parse_proc_net_table(&text, proto));
        }
    }

    let inode_map = build_inode_process_map();
    (rows, inode_map)
}
