# BinaryCompare (`@toolforge/binary-compare`)

A **Rust / Tauri v2** structural comparator for **Windows PE32/PE32+ (`.exe`/`.dll`)** and **Linux ELF32/ELF64** binaries. Diffs sections, sizes, entry points, **Shannon entropy** (flags packing/encryption spikes > 7.2 bits/byte), and newly added/removed ASCII strings & URLs.

## Usage

```bash
# Built-in PE32+ comparison demo (detects added high-entropy .upx1 section & new telemetry URL)
npm run demo:binary-compare

# Compare two real executables
./tools/binary-compare/target/release/binary-compare diff ./build-v1/app ./build-v2/app --json diff.json
```
