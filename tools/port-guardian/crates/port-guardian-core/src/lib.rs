pub mod collectors;
pub mod control;
pub mod demo;
pub mod diff;
pub mod models;
pub mod report;
pub mod risk;

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use crate::collectors::linux_proc::{parse_hex_endpoint, parse_proc_net_table};
    use crate::collectors::windows_netstat::{parse_netstat_ano, parse_tasklist_csv};
    use crate::collectors::collect_live_snapshot;
    use crate::demo::create_demo_scan_with_diff;
    use crate::models::{ChangeKind, ExposureScope, Protocol, RiskLevel};
    use crate::report::render_html;
    use crate::risk::{assess_risk, classify_exposure};

    #[test]
    fn parses_linux_proc_net_tcp_hex_endpoints() {
        assert_eq!(parse_hex_endpoint("0100007F:0BB8", false), Some(("127.0.0.1".into(), 3000)));
        assert_eq!(parse_hex_endpoint("00000000:1538", false), Some(("0.0.0.0".into(), 5432)));

        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 98765 1 00000000 100 0 0 10 0
   1: 0100007F:0BB8 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1 00000000 100 0 0 10 0";
        let rows = parse_proc_net_table(sample, Protocol::Tcp);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].is_listening);
        assert_eq!(rows[0].local_port, 5432);
        assert_eq!(rows[0].inode, 98765);
        assert!(!rows[1].is_listening);
        assert_eq!(rows[1].state, "ESTABLISHED");
    }

    #[test]
    fn parses_windows_netstat_and_tasklist() {
        let netstat = "\
Active Connections
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:5432           0.0.0.0:0              LISTENING       1405
  TCP    [::]:3389              [::]:0                 LISTENING       888
  TCP    192.168.1.10:51234     140.82.121.4:443       ESTABLISHED     4210
  UDP    0.0.0.0:5353           *:*                                    1200";
        let rows = parse_netstat_ano(netstat);
        assert_eq!(rows.len(), 4);
        assert!(rows[0].is_listening);
        assert_eq!(rows[0].local_port, 5432);
        assert_eq!(rows[1].protocol, Protocol::Tcp6);
        assert_eq!(rows[1].local_port, 3389);
        assert_eq!(rows[2].state, "ESTABLISHED");
        assert_eq!(rows[3].protocol, Protocol::Udp);

        let tasklist = "\"postgres.exe\",\"1405\",\"Services\",\"0\",\"42,000 K\"\n\"node.exe\",\"4210\",\"Console\",\"1\",\"91,200 K\"";
        let map = parse_tasklist_csv(tasklist);
        assert_eq!(map.get(&1405).map(String::as_str), Some("postgres.exe"));
        assert_eq!(map.get(&4210).map(String::as_str), Some("node.exe"));
    }

    #[test]
    fn assesses_exposed_database_as_critical_and_loopback_as_safe() {
        let (lvl_pub, _) = assess_risk(5432, true, classify_exposure("0.0.0.0"), "postgres");
        let (lvl_loc, _) = assess_risk(5432, true, classify_exposure("127.0.0.1"), "postgres");
        let (lvl_rdp, _) = assess_risk(3389, true, ExposureScope::PublicAllInterfaces, "svchost.exe");

        assert_eq!(lvl_pub, RiskLevel::Critical);
        assert_eq!(lvl_loc, RiskLevel::Safe);
        assert_eq!(lvl_rdp, RiskLevel::High);
    }

    #[test]
    fn demo_snapshot_and_diff_and_html_report_work() {
        let scan = create_demo_scan_with_diff();
        assert!(scan.snapshot.summary.critical_risks >= 2);
        assert!(scan.changes.iter().any(|c| c.kind == ChangeKind::Opened && c.entry.local_port == 6379));
        assert!(scan.changes.iter().any(|c| c.kind == ChangeKind::Closed && c.entry.local_port == 8081));

        let html = render_html(&scan);
        assert!(html.contains("PortGuardian Network Posture Report"));
        assert!(html.contains("redis-server"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_linux_scan_detects_our_own_listening_tcp_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();

        let snap = collect_live_snapshot();
        let found = snap
            .entries
            .iter()
            .find(|e| e.is_listening && e.local_port == port);
        assert!(found.is_some(), "Expected live scan to find our listening socket on port {port}");
        assert_eq!(found.unwrap().pid, Some(std::process::id()));
        drop(listener);
    }
}
