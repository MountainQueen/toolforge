use crate::collectors::build_snapshot;
use crate::diff::diff_snapshots;
use crate::models::{NetworkSnapshot, Protocol, ScanWithDiff, SocketEntry};
use crate::risk::{assess_risk, classify_exposure, well_known_service};

fn make_entry(
    protocol: Protocol,
    local_addr: &str,
    local_port: u16,
    remote_addr: &str,
    remote_port: u16,
    state: &str,
    is_listening: bool,
    pid: u32,
    process_name: &str,
    cmd: &str,
) -> SocketEntry {
    let exposure = classify_exposure(local_addr);
    let (risk, risk_reason) = assess_risk(local_port, is_listening, exposure, process_name);
    SocketEntry {
        id: format!(
            "{}::{}:{}->{}:{}::{}",
            protocol.as_str(),
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state
        ),
        protocol,
        local_addr: local_addr.into(),
        local_port,
        remote_addr: remote_addr.into(),
        remote_port,
        state: state.into(),
        is_listening,
        exposure,
        pid: Some(pid),
        process_name: process_name.into(),
        command_line: Some(cmd.into()),
        executable_path: Some(format!("/usr/bin/{process_name}")),
        service_hint: well_known_service(local_port).map(str::to_string),
        risk,
        risk_reason,
    }
}

pub fn create_demo_scan_with_diff() -> ScanWithDiff {
    let prev_entries = vec![
        make_entry(Protocol::Tcp, "127.0.0.1", 3000, "0.0.0.0", 0, "LISTEN", true, 4120, "node", "node server.js --port 3000"),
        make_entry(Protocol::Tcp, "0.0.0.0", 22, "0.0.0.0", 0, "LISTEN", true, 882, "sshd", "/usr/sbin/sshd -D"),
        make_entry(Protocol::Tcp, "0.0.0.0", 5432, "0.0.0.0", 0, "LISTEN", true, 1405, "postgres", "/usr/lib/postgresql/bin/postgres -c listen_addresses=*"),
        make_entry(Protocol::Tcp, "127.0.0.1", 8081, "0.0.0.0", 0, "LISTEN", true, 5100, "old-proxy", "old-proxy --bind 127.0.0.1:8081"),
    ];
    let prev: NetworkSnapshot = build_snapshot(prev_entries, "demo-workstation".into());

    let curr_entries = vec![
        make_entry(Protocol::Tcp, "0.0.0.0", 5432, "0.0.0.0", 0, "LISTEN", true, 1405, "postgres", "/usr/lib/postgresql/bin/postgres -c listen_addresses=*"),
        make_entry(Protocol::Tcp, "0.0.0.0", 6379, "0.0.0.0", 0, "LISTEN", true, 6214, "redis-server", "redis-server *:6379 --protected-mode no"),
        make_entry(Protocol::Tcp, "0.0.0.0", 5173, "0.0.0.0", 0, "LISTEN", true, 7310, "vite", "node ./node_modules/.bin/vite --host 0.0.0.0"),
        make_entry(Protocol::Tcp, "0.0.0.0", 22, "0.0.0.0", 0, "LISTEN", true, 882, "sshd", "/usr/sbin/sshd -D"),
        make_entry(Protocol::Tcp, "127.0.0.1", 3000, "0.0.0.0", 0, "LISTEN", true, 4120, "node", "node server.js --port 3000"),
        make_entry(Protocol::Tcp, "192.168.1.42", 52418, "140.82.121.4", 443, "ESTABLISHED", false, 4120, "node", "node server.js --port 3000"),
        make_entry(Protocol::Tcp, "192.168.1.42", 52420, "1.1.1.1", 443, "ESTABLISHED", false, 2910, "chrome", "chrome --type=network"),
    ];
    let curr = build_snapshot(curr_entries, "demo-workstation".into());
    let changes = diff_snapshots(Some(&prev), &curr);

    ScanWithDiff {
        snapshot: curr,
        changes,
    }
}
