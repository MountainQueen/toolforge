using System.Text;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Export;

/// <summary>
/// Generates a Windows Registry Editor Version 5.00 (.reg) rollback script
/// that reverts Added keys/values and restores Removed/Modified values back to the BEFORE snapshot.
/// </summary>
public static class RollbackRegGenerator
{
    public static string Generate(RegistryDiffReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Windows Registry Editor Version 5.00");
        sb.AppendLine();
        sb.AppendLine($"; RegistryTime Rollback Script — Reverts '{report.AfterLabel}' back to '{report.BeforeLabel}'");
        sb.AppendLine($"; Generated UTC: {DateTimeOffset.UtcNow:u}");
        sb.AppendLine("; REVIEW CAREFULLY BEFORE IMPORTING!");
        sb.AppendLine();

        // 1. Delete keys that were Added (deepest children first)
        var addedKeys = report.Entries
            .Where(e => e.TargetKind == DiffTargetKind.Key && e.Change == ChangeKind.Added)
            .Select(e => e.KeyPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(p => p.Length)
            .ToList();

        var addedKeySet = new HashSet<string>(addedKeys, StringComparer.OrdinalIgnoreCase);

        foreach (var keyPath in addedKeys)
        {
            sb.AppendLine($"[-{keyPath}]");
        }
        if (addedKeys.Count > 0) sb.AppendLine();

        // 2. Recreate Removed keys + restore Removed/Modified values + delete Added values on existing keys
        var valueOpsByKey = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        void EnsureKeyBucket(string keyPath)
        {
            if (!valueOpsByKey.ContainsKey(keyPath))
            {
                valueOpsByKey[keyPath] = [];
            }
        }

        foreach (var entry in report.Entries)
        {
            if (entry.TargetKind == DiffTargetKind.Key && entry.Change == ChangeKind.Removed)
            {
                EnsureKeyBucket(entry.KeyPath);
                continue;
            }

            if (entry.TargetKind != DiffTargetKind.Value || entry.ValueName is null) continue;

            // If entire key was added, the [-Key] entry above already removes all its values
            if (entry.Change == ChangeKind.Added && addedKeySet.Contains(entry.KeyPath)) continue;

            EnsureKeyBucket(entry.KeyPath);

            var lhs = entry.ValueName == "(Default)"
                ? "@"
                : $"\"{EscapeRegString(entry.ValueName)}\"";

            if (entry.Change == ChangeKind.Added)
            {
                // Revert added value -> delete value
                valueOpsByKey[entry.KeyPath].Add($"{lhs}=-");
            }
            else if (entry.Change is ChangeKind.Removed or ChangeKind.Modified)
            {
                // Restore original BEFORE value
                var rhs = FormatRegValue(entry.OldKind ?? RegistryValueKindDto.String, entry.OldValue ?? string.Empty, entry.OldRawBase64);
                valueOpsByKey[entry.KeyPath].Add($"{lhs}={rhs}");
            }
        }

        foreach (var (keyPath, ops) in valueOpsByKey.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            sb.AppendLine($"[{keyPath}]");
            foreach (var op in ops)
            {
                sb.AppendLine(op);
            }
            sb.AppendLine();
        }

        return sb.ToString();
    }

    public static string WriteToFile(RegistryDiffReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(abs);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        // UTF-16 LE with BOM is the native format expected by regedit.exe for Version 5.00
        File.WriteAllText(abs, Generate(report), new UnicodeEncoding(bigEndian: false, byteOrderMark: true));
        return abs;
    }

    private static string FormatRegValue(RegistryValueKindDto kind, string formatted, string? rawBase64)
    {
        switch (kind)
        {
            case RegistryValueKindDto.DWord:
            {
                uint val = ParseDword(formatted);
                return $"dword:{val:x8}";
            }
            case RegistryValueKindDto.QWord:
            {
                ulong val = ParseQword(formatted);
                var bytes = BitConverter.GetBytes(val);
                return $"hex(b):{FormatHexCsv(bytes)}";
            }
            case RegistryValueKindDto.Binary:
            {
                var bytes = !string.IsNullOrEmpty(rawBase64)
                    ? Convert.FromBase64String(rawBase64)
                    : ParseSpaceHex(formatted);
                return $"hex:{FormatHexCsv(bytes)}";
            }
            case RegistryValueKindDto.ExpandString:
            {
                var bytes = Encoding.Unicode.GetBytes(formatted + "\0");
                return $"hex(2):{FormatHexCsv(bytes)}";
            }
            case RegistryValueKindDto.MultiString:
            {
                var joined = formatted.Replace("\r\n", "\n").Replace('\n', '\0') + "\0\0";
                var bytes = Encoding.Unicode.GetBytes(joined);
                return $"hex(7):{FormatHexCsv(bytes)}";
            }
            default:
                return $"\"{EscapeRegString(formatted)}\"";
        }
    }

    private static uint ParseDword(string formatted)
    {
        var token = formatted.Split(' ')[0].Trim();
        if (token.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            uint.TryParse(token[2..], System.Globalization.NumberStyles.HexNumber, null, out uint h))
            return h;
        return uint.TryParse(token, out uint d) ? d : 0;
    }

    private static ulong ParseQword(string formatted)
    {
        var token = formatted.Split(' ')[0].Trim();
        if (token.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            ulong.TryParse(token[2..], System.Globalization.NumberStyles.HexNumber, null, out ulong h))
            return h;
        return ulong.TryParse(token, out ulong d) ? d : 0;
    }

    private static byte[] ParseSpaceHex(string s) =>
        s.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries)
            .Select(h => byte.TryParse(h, System.Globalization.NumberStyles.HexNumber, null, out byte b) ? b : (byte)0)
            .ToArray();

    private static string FormatHexCsv(byte[] bytes) =>
        string.Join(",", bytes.Select(b => b.ToString("x2")));

    private static string EscapeRegString(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"");
}
