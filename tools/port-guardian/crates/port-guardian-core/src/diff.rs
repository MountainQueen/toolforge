use std::collections::HashMap;

use crate::models::{ChangeKind, NetworkSnapshot, SocketChange, SocketEntry};

/// Computes sockets that opened or closed between `previous` and `current` snapshots.
pub fn diff_snapshots(previous: Option<&NetworkSnapshot>, current: &NetworkSnapshot) -> Vec<SocketChange> {
    let Some(prev) = previous else {
        return Vec::new();
    };

    let prev_map: HashMap<&str, &SocketEntry> =
        prev.entries.iter().map(|e| (e.id.as_str(), e)).collect();
    let curr_map: HashMap<&str, &SocketEntry> =
        current.entries.iter().map(|e| (e.id.as_str(), e)).collect();

    let mut changes = Vec::new();

    for entry in &current.entries {
        if !prev_map.contains_key(entry.id.as_str()) {
            changes.push(SocketChange {
                kind: ChangeKind::Opened,
                entry: entry.clone(),
            });
        }
    }

    for entry in &prev.entries {
        if !curr_map.contains_key(entry.id.as_str()) {
            changes.push(SocketChange {
                kind: ChangeKind::Closed,
                entry: entry.clone(),
            });
        }
    }

    changes.sort_by(|a, b| {
        b.entry
            .risk
            .cmp(&a.entry.risk)
            .then_with(|| a.entry.local_port.cmp(&b.entry.local_port))
    });

    changes
}
