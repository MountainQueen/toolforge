use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const TOOL_NAME: &str = "@toolforge/binary-compare";
pub const TOOL_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionRecord {
    pub name: String,
    pub virtual_address: u64,
    pub size_bytes: u64,
    pub entropy: f64,
    pub content_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryProfile {
    pub label: String,
    pub format: String, // PE32+ | PE32 | ELF64 | ELF32 | Raw
    pub architecture: String,
    pub file_size: u64,
    pub overall_entropy: f64,
    pub file_hash: String,
    pub entry_point: u64,
    pub sections: Vec<SectionRecord>,
    pub strings_count: usize,
    #[serde(skip_serializing)]
    pub unique_strings: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionDiff {
    pub name: String,
    pub status: String, // added | removed | modified | unchanged
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    pub size_delta: i64,
    pub old_entropy: Option<f64>,
    pub new_entropy: Option<f64>,
    pub entropy_delta: f64,
    pub hash_changed: bool,
    pub packing_alert: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryDiffReport {
    pub tool: String,
    pub version: String,
    pub old_binary: BinaryProfile,
    pub new_binary: BinaryProfile,
    pub size_delta: i64,
    pub entropy_delta: f64,
    pub entry_point_changed: bool,
    pub section_diffs: Vec<SectionDiff>,
    pub added_strings: Vec<String>,
    pub removed_strings: Vec<String>,
    pub alerts: Vec<String>,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn fnv1a_hex(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

pub fn extract_ascii_strings(data: &[u8], min_len: usize) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let mut cur = Vec::new();
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = String::from_utf8(cur.clone()) {
                    set.insert(s);
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        if let Ok(s) = String::from_utf8(cur) {
            set.insert(s);
        }
    }
    set
}

fn u16_le(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32_le(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn u64_le(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7]])
}

pub fn parse_binary(label: &str, data: &[u8]) -> BinaryProfile {
    let overall_entropy = shannon_entropy(data);
    let file_hash = fnv1a_hex(data);
    let unique_strings = extract_ascii_strings(data, 6);
    let strings_count = unique_strings.len();

    // 1. Check PE32 / PE32+
    if data.len() >= 64 && data[0] == b'M' && data[1] == b'Z' {
        let pe_off = u32_le(data, 0x3C) as usize;
        if pe_off + 24 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
            let coff = pe_off + 4;
            let machine = u16_le(data, coff);
            let num_sections = u16_le(data, coff + 2) as usize;
            let opt_size = u16_le(data, coff + 16) as usize;
            let opt_off = coff + 20;

            let arch = match machine {
                0x014c => "x86",
                0x8664 => "x64",
                0xaa64 => "ARM64",
                _ => "Unknown",
            }
            .to_string();

            let (format, entry) = if opt_off + 20 <= data.len() {
                let magic = u16_le(data, opt_off);
                let fmt = if magic == 0x020b { "PE32+" } else { "PE32" };
                let ep = u32_le(data, opt_off + 16) as u64;
                (fmt.to_string(), ep)
            } else {
                ("PE".to_string(), 0)
            };

            let mut sections = Vec::new();
            let sec_start = opt_off + opt_size;
            for i in 0..num_sections {
                let off = sec_start + i * 40;
                if off + 40 > data.len() {
                    break;
                }
                let name = String::from_utf8_lossy(&data[off..off + 8])
                    .trim_end_matches('\0')
                    .to_string();
                let va = u32_le(data, off + 12) as u64;
                let raw_size = u32_le(data, off + 16) as usize;
                let raw_ptr = u32_le(data, off + 20) as usize;
                let slice = if raw_ptr < data.len() {
                    let end = (raw_ptr + raw_size).min(data.len());
                    &data[raw_ptr..end]
                } else {
                    &[]
                };
                sections.push(SectionRecord {
                    name,
                    virtual_address: va,
                    size_bytes: raw_size as u64,
                    entropy: shannon_entropy(slice),
                    content_hash: fnv1a_hex(slice),
                });
            }

            return BinaryProfile {
                label: label.to_string(),
                format,
                architecture: arch,
                file_size: data.len() as u64,
                overall_entropy,
                file_hash,
                entry_point: entry,
                sections,
                strings_count,
                unique_strings,
            };
        }
    }

    // 2. Check ELF64 / ELF32 (little-endian)
    if data.len() >= 64 && &data[0..4] == b"\x7fELF" && data[5] == 1 {
        let is_64 = data[4] == 2;
        let machine = u16_le(data, 18);
        let arch = match machine {
            0x3e => "x64",
            0x03 => "x86",
            0xb7 => "ARM64",
            _ => "Unknown",
        }
        .to_string();

        let (entry, shoff, shentsize, shnum, shstrndx) = if is_64 {
            (
                u64_le(data, 24),
                u64_le(data, 40) as usize,
                u16_le(data, 58) as usize,
                u16_le(data, 60) as usize,
                u16_le(data, 62) as usize,
            )
        } else {
            (
                u32_le(data, 24) as u64,
                u32_le(data, 32) as usize,
                u16_le(data, 46) as usize,
                u16_le(data, 48) as usize,
                u16_le(data, 50) as usize,
            )
        };

        // Locate section header string table
        let mut strtab_off = 0usize;
        let mut strtab_len = 0usize;
        if shoff > 0 && shstrndx < shnum && shentsize >= 40 {
            let st_hdr = shoff + shstrndx * shentsize;
            if is_64 && st_hdr + 40 <= data.len() {
                strtab_off = u64_le(data, st_hdr + 24) as usize;
                strtab_len = u64_le(data, st_hdr + 32) as usize;
            } else if !is_64 && st_hdr + 24 <= data.len() {
                strtab_off = u32_le(data, st_hdr + 16) as usize;
                strtab_len = u32_le(data, st_hdr + 20) as usize;
            }
        }

        let mut sections = Vec::new();
        for i in 0..shnum {
            let off = shoff + i * shentsize;
            if off + shentsize > data.len() {
                break;
            }
            let name_idx = u32_le(data, off) as usize;
            let (va, foff, fsz) = if is_64 {
                (u64_le(data, off + 16), u64_le(data, off + 24) as usize, u64_le(data, off + 32) as usize)
            } else {
                (u32_le(data, off + 12) as u64, u32_le(data, off + 16) as usize, u32_le(data, off + 20) as usize)
            };
            let name = read_cstr(data, strtab_off + name_idx, strtab_off + strtab_len);
            if name.is_empty() {
                continue;
            }
            let slice = if foff < data.len() && fsz > 0 {
                &data[foff..(foff + fsz).min(data.len())]
            } else {
                &[]
            };
            sections.push(SectionRecord {
                name,
                virtual_address: va,
                size_bytes: fsz as u64,
                entropy: shannon_entropy(slice),
                content_hash: fnv1a_hex(slice),
            });
        }

        return BinaryProfile {
            label: label.to_string(),
            format: if is_64 { "ELF64".into() } else { "ELF32".into() },
            architecture: arch,
            file_size: data.len() as u64,
            overall_entropy,
            file_hash,
            entry_point: entry,
            sections,
            strings_count,
            unique_strings,
        };
    }

    BinaryProfile {
        label: label.to_string(),
        format: "Raw".into(),
        architecture: "Unknown".into(),
        file_size: data.len() as u64,
        overall_entropy,
        file_hash,
        entry_point: 0,
        sections: Vec::new(),
        strings_count,
        unique_strings,
    }
}

fn read_cstr(data: &[u8], start: usize, limit: usize) -> String {
    if start >= data.len() || start >= limit {
        return String::new();
    }
    let end = data[start..limit.min(data.len())]
        .iter()
        .position(|&b| b == 0)
        .map(|p| start + p)
        .unwrap_or(limit.min(data.len()));
    String::from_utf8_lossy(&data[start..end]).into_owned()
}

pub fn compare_binaries(old_bin: BinaryProfile, new_bin: BinaryProfile) -> BinaryDiffReport {
    let old_map: BTreeMap<&str, &SectionRecord> = old_bin.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    let new_map: BTreeMap<&str, &SectionRecord> = new_bin.sections.iter().map(|s| (s.name.as_str(), s)).collect();

    let mut all_names: BTreeSet<&str> = old_map.keys().copied().collect();
    all_names.extend(new_map.keys().copied());

    let mut section_diffs = Vec::new();
    let mut alerts = Vec::new();

    for name in all_names {
        match (old_map.get(name), new_map.get(name)) {
            (None, Some(n)) => {
                let pack = n.entropy >= 7.2;
                if pack {
                    alerts.push(format!("Added high-entropy section `{name}` ({:.2} bits/byte) — possible packing or embedded encrypted payload.", n.entropy));
                }
                section_diffs.push(SectionDiff {
                    name: name.to_string(),
                    status: "added".into(),
                    old_size: None,
                    new_size: Some(n.size_bytes),
                    size_delta: n.size_bytes as i64,
                    old_entropy: None,
                    new_entropy: Some(n.entropy),
                    entropy_delta: n.entropy,
                    hash_changed: true,
                    packing_alert: pack,
                });
            }
            (Some(o), None) => {
                section_diffs.push(SectionDiff {
                    name: name.to_string(),
                    status: "removed".into(),
                    old_size: Some(o.size_bytes),
                    new_size: None,
                    size_delta: -(o.size_bytes as i64),
                    old_entropy: Some(o.entropy),
                    new_entropy: None,
                    entropy_delta: -o.entropy,
                    hash_changed: true,
                    packing_alert: false,
                });
            }
            (Some(o), Some(n)) => {
                let hash_changed = o.content_hash != n.content_hash || o.size_bytes != n.size_bytes;
                let ent_delta = ((n.entropy - o.entropy) * 1000.0).round() / 1000.0;
                let pack = n.entropy >= 7.2 && ent_delta > 0.8;
                if pack {
                    alerts.push(format!("Section `{name}` entropy spiked +{ent_delta:.2} to {:.2} — verify packing/obfuscation.", n.entropy));
                }
                section_diffs.push(SectionDiff {
                    name: name.to_string(),
                    status: if hash_changed { "modified".into() } else { "unchanged".into() },
                    old_size: Some(o.size_bytes),
                    new_size: Some(n.size_bytes),
                    size_delta: n.size_bytes as i64 - o.size_bytes as i64,
                    old_entropy: Some(o.entropy),
                    new_entropy: Some(n.entropy),
                    entropy_delta: ent_delta,
                    hash_changed,
                    packing_alert: pack,
                });
            }
            (None, None) => {}
        }
    }

    let added_strings: Vec<String> = new_bin
        .unique_strings
        .difference(&old_bin.unique_strings)
        .take(50)
        .cloned()
        .collect();
    let removed_strings: Vec<String> = old_bin
        .unique_strings
        .difference(&new_bin.unique_strings)
        .take(50)
        .cloned()
        .collect();

    if old_bin.entry_point != new_bin.entry_point {
        alerts.push(format!(
            "Entry point changed: 0x{:x} -> 0x{:x}",
            old_bin.entry_point, new_bin.entry_point
        ));
    }

    for s in &added_strings {
        if s.contains("http://") || s.contains("https://") {
            alerts.push(format!("New URL string introduced in binary: `{s}`"));
        }
    }

    let size_delta = new_bin.file_size as i64 - old_bin.file_size as i64;
    let entropy_delta = ((new_bin.overall_entropy - old_bin.overall_entropy) * 1000.0).round() / 1000.0;
    let entry_point_changed = old_bin.entry_point != new_bin.entry_point;

    BinaryDiffReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        old_binary: old_bin,
        new_binary: new_bin,
        size_delta,
        entropy_delta,
        entry_point_changed,
        section_diffs,
        added_strings,
        removed_strings,
        alerts,
    }
}

/// Builds a minimal valid PE32+ binary with custom sections for demo & deterministic tests.
pub fn build_synthetic_pe(entry_point: u32, sections: &[(&str, &[u8])]) -> Vec<u8> {
    let hdr_size = 512usize;
    let mut out = vec![0u8; hdr_size];
    out[0] = b'M';
    out[1] = b'Z';
    out[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    out[0x80..0x84].copy_from_slice(b"PE\0\0");
    out[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
    out[0x86..0x88].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    out[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // opt header size
    out[0x98..0x9A].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    out[0xA8..0xAC].copy_from_slice(&entry_point.to_le_bytes());

    let mut cur_raw = hdr_size;
    let mut cur_va = 0x1000u32;
    let sec_table = 0x98 + 240;

    for (idx, (name, payload)) in sections.iter().enumerate() {
        let off = sec_table + idx * 40;
        let nb = name.as_bytes();
        let copy_len = nb.len().min(8);
        out[off..off + copy_len].copy_from_slice(&nb[..copy_len]);
        out[off + 8..off + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[off + 12..off + 16].copy_from_slice(&cur_va.to_le_bytes());
        out[off + 16..off + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[off + 20..off + 24].copy_from_slice(&(cur_raw as u32).to_le_bytes());
        out.extend_from_slice(payload);
        cur_raw += payload.len();
        cur_va += 0x1000;
    }

    out
}

pub fn run_demo_comparison() -> BinaryDiffReport {
    let old_bytes = build_synthetic_pe(
        0x1000,
        &[
            (".text", b"func_main_v1\0check_license_ok\0".repeat(8).as_slice()),
            (".rdata", b"https://api.acme.example/v1/status\0AppVersion=1.0.0\0"),
        ],
    );

    // Build a high-entropy section (all 256 byte values evenly distributed => entropy 8.0!)
    let packed_blob: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
    let new_bytes = build_synthetic_pe(
        0x2040,
        &[
            (".text", b"func_main_v2\0check_license_ok\0".repeat(8).as_slice()),
            (".rdata", b"https://api.acme.example/v2/telemetry\0AppVersion=2.0.0\0"),
            (".upx1", packed_blob.as_slice()),
        ],
    );

    let p1 = parse_binary("app-v1.0.exe", &old_bytes);
    let p2 = parse_binary("app-v2.0.exe", &new_bytes);
    compare_binaries(p1, p2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_pe_sections_entropy_and_strings() {
        let rep = run_demo_comparison();
        assert_eq!(rep.old_binary.format, "PE32+");
        assert_eq!(rep.new_binary.format, "PE32+");
        assert!(rep.entry_point_changed);
        assert!(rep.section_diffs.iter().any(|s| s.name == ".upx1" && s.status == "added" && s.packing_alert));
        assert!(rep.section_diffs.iter().any(|s| s.name == ".text" && s.status == "modified"));
        assert!(rep.added_strings.iter().any(|s| s.contains("v2/telemetry")));
        assert!(!rep.alerts.is_empty());
    }

    #[test]
    fn parses_real_current_elf_test_binary_on_linux() {
        #[cfg(target_os = "linux")]
        {
            let exe = std::env::current_exe().unwrap();
            let bytes = std::fs::read(&exe).unwrap();
            let prof = parse_binary("self", &bytes);
            assert_eq!(prof.format, "ELF64");
            assert!(!prof.sections.is_empty());
            assert!(prof.sections.iter().any(|s| s.name == ".text"));
        }
    }
}
