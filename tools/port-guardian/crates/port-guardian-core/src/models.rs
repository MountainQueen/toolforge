use serde::{Deserialize, Serialize};

pub const TOOL_NAME: &str = "@toolforge/port-guardian";
pub const TOOL_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Tcp6 => "TCP6",
            Protocol::Udp => "UDP",
            Protocol::Udp6 => "UDP6",
        }
    }

    pub fn is_tcp(&self) -> bool {
        matches!(self, Protocol::Tcp | Protocol::Tcp6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExposureScope {
    Loopback,
    LanBound,
    PublicAllInterfaces,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Safe,
    Info,
    Watch,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "SAFE",
            RiskLevel::Info => "INFO",
            RiskLevel::Watch => "WATCH",
            RiskLevel::High => "HIGH",
            RiskLevel::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketEntry {
    pub id: String,
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub is_listening: bool,
    pub exposure: ExposureScope,
    pub pid: Option<u32>,
    pub process_name: String,
    pub command_line: Option<String>,
    pub executable_path: Option<String>,
    pub service_hint: Option<String>,
    pub risk: RiskLevel,
    pub risk_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSummary {
    pub total_sockets: usize,
    pub listening_ports: usize,
    pub active_connections: usize,
    pub public_exposed_listening: usize,
    pub loopback_listening: usize,
    pub critical_risks: usize,
    pub high_risks: usize,
    pub watch_risks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub tool: String,
    pub version: String,
    pub captured_at_unix: u64,
    pub host_os: String,
    pub entries: Vec<SocketEntry>,
    pub summary: NetworkSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Opened,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketChange {
    pub kind: ChangeKind,
    pub entry: SocketEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanWithDiff {
    pub snapshot: NetworkSnapshot,
    pub changes: Vec<SocketChange>,
}
