using System.Text;
using RegistryTime.Core.Capture;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Parsing;

/// <summary>
/// Parses standard Windows Registry Editor Version 5.00 (.reg) files into a RegistrySnapshot
/// so users can diff exported .reg files on any machine.
/// </summary>
public static class RegFileParser
{
    public static RegistrySnapshot ParseFile(string filePath, string? label = null)
    {
        var content = File.ReadAllText(filePath);
        return ParseText(content, label ?? Path.GetFileName(filePath));
    }

    public static RegistrySnapshot ParseText(string regText, string label)
    {
        var keys = new Dictionary<string, Dictionary<string, RegistryValueRecord>>(StringComparer.OrdinalIgnoreCase);
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Unfold backslash line continuations used by regedit for hex values
        var logicalLines = UnfoldLines(regText);
        string? currentKey = null;

        foreach (var rawLine in logicalLines)
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith(';') ||
                line.StartsWith("Windows Registry Editor", StringComparison.OrdinalIgnoreCase) ||
                line.Equals("REGEDIT4", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var inner = line[1..^1].Trim();
                if (inner.StartsWith('-'))
                {
                    currentKey = null;
                    continue;
                }

                currentKey = RegistryPresets.NormalizeHivePrefix(inner);
                if (!keys.ContainsKey(currentKey))
                {
                    keys[currentKey] = new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase);
                }
                roots.Add(GetTopRoot(currentKey));
                continue;
            }

            if (currentKey is null) continue;

            var parsed = ParseValueLine(line);
            if (parsed is not null)
            {
                keys[currentKey][parsed.Name] = parsed;
            }
        }

        var immutableKeys = keys.ToDictionary(
            kv => kv.Key,
            kv => new RegistryKeySnapshot(kv.Key, kv.Value),
            StringComparer.OrdinalIgnoreCase);

        int totalValues = immutableKeys.Values.Sum(k => k.Values.Count);

        return new RegistrySnapshot(
            Tool: WindowsRegistryReader.ToolName,
            Version: WindowsRegistryReader.ToolVersion,
            Label: label,
            CapturedAtUtc: DateTimeOffset.UtcNow,
            MachineName: "Imported .reg",
            RootPaths: roots.OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToList(),
            TotalKeys: immutableKeys.Count,
            TotalValues: totalValues,
            AccessDeniedCount: 0,
            CaptureDurationMs: 0,
            Keys: immutableKeys
        );
    }

    private static List<string> UnfoldLines(string text)
    {
        var result = new List<string>();
        var buffer = new StringBuilder();
        using var reader = new StringReader(text);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmedEnd = line.TrimEnd();
            if (trimmedEnd.EndsWith('\\') && buffer.Length > 0 || (trimmedEnd.EndsWith('\\') && trimmedEnd.Contains("=hex")))
            {
                buffer.Append(trimmedEnd[..^1].TrimStart());
            }
            else if (buffer.Length > 0)
            {
                buffer.Append(line.TrimStart());
                result.Add(buffer.ToString());
                buffer.Clear();
            }
            else
            {
                result.Add(line);
            }
        }
        if (buffer.Length > 0) result.Add(buffer.ToString());
        return result;
    }

    private static RegistryValueRecord? ParseValueLine(string line)
    {
        string name;
        string rhs;

        if (line.StartsWith("@=", StringComparison.Ordinal))
        {
            name = "(Default)";
            rhs = line[2..].Trim();
        }
        else if (line.StartsWith('"'))
        {
            int endQuote = FindClosingQuote(line, 1);
            if (endQuote < 0) return null;
            name = UnescapeRegString(line[1..endQuote]);
            int eq = line.IndexOf('=', endQuote + 1);
            if (eq < 0) return null;
            rhs = line[(eq + 1)..].Trim();
        }
        else
        {
            return null;
        }

        if (rhs == "-") return null;

        if (rhs.StartsWith('"') && rhs.EndsWith('"') && rhs.Length >= 2)
        {
            return new RegistryValueRecord(name, RegistryValueKindDto.String, UnescapeRegString(rhs[1..^1]));
        }

        if (rhs.StartsWith("dword:", StringComparison.OrdinalIgnoreCase))
        {
            var hex = rhs[6..].Trim();
            if (uint.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out uint val))
            {
                return new RegistryValueRecord(name, RegistryValueKindDto.DWord, $"0x{val:x8} ({val})");
            }
            return new RegistryValueRecord(name, RegistryValueKindDto.DWord, rhs);
        }

        if (rhs.StartsWith("hex(2):", StringComparison.OrdinalIgnoreCase))
        {
            var bytes = ParseHexBytes(rhs[7..]);
            var text = DecodeUtf16Z(bytes);
            return new RegistryValueRecord(name, RegistryValueKindDto.ExpandString, text);
        }

        if (rhs.StartsWith("hex(7):", StringComparison.OrdinalIgnoreCase))
        {
            var bytes = ParseHexBytes(rhs[7..]);
            var text = Encoding.Unicode.GetString(bytes).TrimEnd('\0').Replace('\0', '\n');
            return new RegistryValueRecord(name, RegistryValueKindDto.MultiString, text);
        }

        if (rhs.StartsWith("hex(b):", StringComparison.OrdinalIgnoreCase))
        {
            var bytes = ParseHexBytes(rhs[7..]);
            if (bytes.Length >= 8)
            {
                ulong q = BitConverter.ToUInt64(bytes, 0);
                return new RegistryValueRecord(name, RegistryValueKindDto.QWord, $"0x{q:x16} ({q})");
            }
        }

        if (rhs.StartsWith("hex:", StringComparison.OrdinalIgnoreCase))
        {
            var bytes = ParseHexBytes(rhs[4..]);
            return new RegistryValueRecord(
                name,
                RegistryValueKindDto.Binary,
                BitConverter.ToString(bytes).Replace("-", " ").ToLowerInvariant(),
                Convert.ToBase64String(bytes));
        }

        return new RegistryValueRecord(name, RegistryValueKindDto.Unknown, rhs);
    }

    private static int FindClosingQuote(string s, int start)
    {
        for (int i = start; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length) { i++; continue; }
            if (s[i] == '"') return i;
        }
        return -1;
    }

    private static string UnescapeRegString(string s) =>
        s.Replace("\\\"", "\"").Replace("\\\\", "\\");

    private static byte[] ParseHexBytes(string csv) =>
        csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(h => byte.TryParse(h, System.Globalization.NumberStyles.HexNumber, null, out byte b) ? b : (byte)0)
            .ToArray();

    private static string DecodeUtf16Z(byte[] bytes) =>
        Encoding.Unicode.GetString(bytes).TrimEnd('\0');

    private static string GetTopRoot(string path)
    {
        var parts = path.Split('\\');
        return parts.Length >= 2 ? $"{parts[0]}\\{parts[1]}" : path;
    }
}
