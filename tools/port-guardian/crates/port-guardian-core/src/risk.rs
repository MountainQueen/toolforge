use crate::models::{ExposureScope, RiskLevel};

pub fn classify_exposure(local_addr: &str) -> ExposureScope {
    let clean = local_addr.trim().trim_matches(|c| c == '[' || c == ']');
    match clean {
        "0.0.0.0" | "::" | "*" | "0:0:0:0:0:0:0:0" => ExposureScope::PublicAllInterfaces,
        "127.0.0.1" | "::1" | "0:0:0:0:0:0:0:1" | "localhost" => ExposureScope::Loopback,
        addr if addr.starts_with("127.") => ExposureScope::Loopback,
        _ => ExposureScope::LanBound,
    }
}

pub fn well_known_service(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        135 => Some("MSRPC"),
        139 => Some("NetBIOS"),
        143 => Some("IMAP"),
        443 => Some("HTTPS"),
        445 => Some("SMB"),
        1433 => Some("MSSQL"),
        2375 => Some("Docker (Unencrypted)"),
        2376 => Some("Docker TLS"),
        3000 => Some("Dev Web Server"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        4200 => Some("Angular Dev"),
        5173 => Some("Vite Dev"),
        5432 => Some("PostgreSQL"),
        5672 => Some("RabbitMQ"),
        5900 => Some("VNC"),
        5985 => Some("WinRM HTTP"),
        6379 => Some("Redis"),
        6443 => Some("Kubernetes API"),
        8000 | 8080 | 8081 | 8443 => Some("HTTP Alt / App Server"),
        9090 => Some("Prometheus / Admin"),
        9200 => Some("Elasticsearch"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

pub fn assess_risk(
    local_port: u16,
    is_listening: bool,
    exposure: ExposureScope,
    process_name: &str,
) -> (RiskLevel, Option<String>) {
    if !is_listening {
        return (RiskLevel::Safe, None);
    }

    let is_public = matches!(exposure, ExposureScope::PublicAllInterfaces);
    let is_lan = matches!(exposure, ExposureScope::LanBound);

    // Unencrypted / extreme-risk management ports on all interfaces
    match local_port {
        23 => {
            return (
                RiskLevel::Critical,
                Some("Unencrypted Telnet daemon listening — disable immediately and use SSH.".into()),
            );
        }
        2375 => {
            return (
                RiskLevel::Critical,
                Some("Unencrypted Docker API (2375) allows unauthenticated root container execution.".into()),
            );
        }
        _ => {}
    }

    // Databases & caches bound to 0.0.0.0 / ::
    if is_public {
        match local_port {
            5432 | 3306 | 1433 | 27017 | 6379 | 9200 | 5672 => {
                let svc = well_known_service(local_port).unwrap_or("Database");
                return (
                    RiskLevel::Critical,
                    Some(format!(
                        "{svc} (port {local_port}) is listening on all interfaces (0.0.0.0/::) — bind to 127.0.0.1 or restrict via firewall."
                    )),
                );
            }
            445 | 3389 | 5900 | 5985 => {
                let svc = well_known_service(local_port).unwrap_or("Remote Admin");
                return (
                    RiskLevel::High,
                    Some(format!(
                        "{svc} (port {local_port}) exposed on all interfaces — verify firewall / VPN restrictions."
                    )),
                );
            }
            3000 | 4200 | 5173 | 8000 | 8080 | 9090 => {
                return (
                    RiskLevel::Watch,
                    Some(format!(
                        "Dev/app port {local_port} ({process_name}) is listening on all interfaces — bind to 127.0.0.1 if local-only."
                    )),
                );
            }
            22 | 80 | 443 => {
                return (
                    RiskLevel::Info,
                    Some(format!("Standard public service port {local_port} exposed on all interfaces.")),
                );
            }
            _ => {
                return (
                    RiskLevel::Watch,
                    Some(format!("Port {local_port} ({process_name}) listening on all network interfaces.")),
                );
            }
        }
    }

    if is_lan {
        match local_port {
            5432 | 3306 | 27017 | 6379 | 9200 => {
                return (
                    RiskLevel::High,
                    Some(format!("Database port {local_port} bound to LAN interface — confirm network segmentation.")),
                );
            }
            _ => return (RiskLevel::Info, None),
        }
    }

    // Loopback-only listening port
    (RiskLevel::Safe, None)
}
