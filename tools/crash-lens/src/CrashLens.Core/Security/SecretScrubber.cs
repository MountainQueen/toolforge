using System.Text.RegularExpressions;

namespace CrashLens.Core.Security;

/// <summary>
/// Scrubs sensitive credentials (Bearer tokens, JWTs, API keys, passwords, connection-string secrets)
/// from crash logs and stack traces so bundles can safely be shared in bug trackers.
/// </summary>
public static partial class SecretScrubber
{
    [GeneratedRegex(@"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", RegexOptions.Compiled)]
    private static partial Regex BearerRegex();

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", RegexOptions.Compiled)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|connectionstring)\s*([=:])\s*([^\s;,'""]+)", RegexOptions.Compiled)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(@"\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b", RegexOptions.Compiled)]
    private static partial Regex TokenPrefixRegex();

    public static (string Scrubbed, int Redactions) Scrub(string input)
    {
        if (string.IsNullOrEmpty(input)) return (input, 0);

        int count = 0;
        string current = input;

        current = JwtRegex().Replace(current, _ => { count++; return "[REDACTED_JWT]"; });
        current = BearerRegex().Replace(current, m => { count++; return $"{m.Groups[1].Value}[REDACTED_TOKEN]"; });
        current = TokenPrefixRegex().Replace(current, _ => { count++; return "[REDACTED_KEY]"; });
        current = KeyValueSecretRegex().Replace(current, m =>
        {
            count++;
            return $"{m.Groups[1].Value}{m.Groups[2].Value}[REDACTED]";
        });

        return (current, count);
    }

    public static (List<string> Lines, int TotalRedactions) ScrubLines(IEnumerable<string> lines)
    {
        var result = new List<string>();
        int total = 0;
        foreach (var line in lines)
        {
            var (scrubbed, count) = Scrub(line);
            result.Add(scrubbed);
            total += count;
        }
        return (result, total);
    }
}
