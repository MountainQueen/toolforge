using System.Collections;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using CrashLens.Core.Models;
using CrashLens.Core.Security;

namespace CrashLens.Core.Analysis;

/// <summary>
/// Unwraps live .NET Exception chains (including AggregateException) or parses raw crash text/stack traces,
/// identifies user vs framework frames, computes deterministic crash fingerprints, and suggests root-cause hints.
/// </summary>
public static partial class ExceptionAnalyzer
{
    private static readonly string[] FrameworkPrefixes =
    [
        "System.",
        "Microsoft.",
        "Internal.",
        "Interop.",
        "Windows.",
        "MS."
    ];

    [GeneratedRegex(@"^\s*at\s+(?<method>.+?)(?:\s+in\s+(?<file>.+?):line\s+(?<line>\d+))?\s*$", RegexOptions.Compiled)]
    private static partial Regex DotNetFrameRegex();

    [GeneratedRegex(@"^(?:Unhandled exception\.\s*)?(?<type>[A-Za-z_][A-Za-z0-9_.+`]*Exception|[A-Za-z_][A-Za-z0-9_.+`]*Error):\s*(?<msg>.*)$", RegexOptions.Compiled)]
    private static partial Regex ExceptionHeaderRegex();

    public static (ExceptionDetail Detail, int Redactions) FromException(Exception ex)
    {
        int totalRedactions = 0;
        var detail = ConvertException(ex, ref totalRedactions, depth: 0);
        return (detail, totalRedactions);
    }

    private static ExceptionDetail ConvertException(Exception ex, ref int redactions, int depth)
    {
        var (cleanMsg, msgRedactions) = SecretScrubber.Scrub(ex.Message);
        redactions += msgRedactions;

        var frames = ParseStackTraceText(ex.StackTrace ?? string.Empty);
        var data = new Dictionary<string, string>();
        foreach (DictionaryEntry kv in ex.Data)
        {
            var k = kv.Key?.ToString() ?? string.Empty;
            var (v, r) = SecretScrubber.Scrub(kv.Value?.ToString() ?? string.Empty);
            redactions += r;
            if (!string.IsNullOrEmpty(k)) data[k] = v;
        }

        var inners = new List<ExceptionDetail>();
        if (depth < 8)
        {
            if (ex is AggregateException agg && agg.InnerExceptions.Count > 0)
            {
                foreach (var inner in agg.InnerExceptions)
                {
                    inners.Add(ConvertException(inner, ref redactions, depth + 1));
                }
            }
            else if (ex.InnerException is not null)
            {
                inners.Add(ConvertException(ex.InnerException, ref redactions, depth + 1));
            }
        }

        return new ExceptionDetail(
            TypeName: ex.GetType().FullName ?? ex.GetType().Name,
            Message: cleanMsg,
            HResultHex: $"0x{unchecked((uint)ex.HResult):X8}",
            Source: ex.Source,
            Frames: frames,
            Data: data,
            InnerExceptions: inners
        );
    }

    public static (ExceptionDetail? Detail, int Redactions) TryParseFromText(string rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText)) return (null, 0);

        var (scrubbed, redactions) = SecretScrubber.Scrub(rawText);
        var lines = scrubbed.Replace("\r\n", "\n").Split('\n');

        string? typeName = null;
        string message = string.Empty;
        var frameLines = new List<string>();
        var innerTexts = new List<string>();

        bool inInner = false;
        var currentInner = new StringBuilder();

        foreach (var rawLine in lines)
        {
            var trimmed = rawLine.Trim();
            if (trimmed.StartsWith("---> ", StringComparison.Ordinal))
            {
                if (currentInner.Length > 0)
                {
                    innerTexts.Add(currentInner.ToString());
                    currentInner.Clear();
                }
                inInner = true;
                currentInner.AppendLine(trimmed[5..].Trim());
                continue;
            }

            if (trimmed.StartsWith("--- End of inner exception stack trace ---", StringComparison.OrdinalIgnoreCase))
            {
                if (currentInner.Length > 0)
                {
                    innerTexts.Add(currentInner.ToString());
                    currentInner.Clear();
                }
                inInner = false;
                continue;
            }

            if (inInner)
            {
                currentInner.AppendLine(rawLine);
                continue;
            }

            if (typeName is null)
            {
                var m = ExceptionHeaderRegex().Match(trimmed);
                if (m.Success)
                {
                    typeName = m.Groups["type"].Value;
                    message = m.Groups["msg"].Value.Trim();
                    continue;
                }
            }

            if (trimmed.StartsWith("at ", StringComparison.Ordinal))
            {
                frameLines.Add(rawLine);
            }
        }

        if (currentInner.Length > 0)
        {
            innerTexts.Add(currentInner.ToString());
        }

        if (typeName is null && frameLines.Count == 0)
        {
            return (null, redactions);
        }

        var inners = new List<ExceptionDetail>();
        foreach (var innerTxt in innerTexts)
        {
            var (innerDetail, innerRed) = TryParseFromText(innerTxt);
            redactions += innerRed;
            if (innerDetail is not null) inners.Add(innerDetail);
        }

        var detail = new ExceptionDetail(
            TypeName: typeName ?? "UnhandledCrash",
            Message: string.IsNullOrEmpty(message) ? "Crash extracted from logs" : message,
            HResultHex: null,
            Source: null,
            Frames: ParseStackTraceText(string.Join('\n', frameLines)),
            Data: new Dictionary<string, string>(),
            InnerExceptions: inners
        );

        return (detail, redactions);
    }

    public static List<StackFrameRecord> ParseStackTraceText(string stackTrace)
    {
        var frames = new List<StackFrameRecord>();
        if (string.IsNullOrWhiteSpace(stackTrace)) return frames;

        foreach (var rawLine in stackTrace.Replace("\r\n", "\n").Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed)) continue;

            var match = DotNetFrameRegex().Match(trimmed);
            if (!match.Success) continue;

            var method = match.Groups["method"].Value.Trim();
            var file = match.Groups["file"].Success ? match.Groups["file"].Value.Trim() : null;
            int? line = match.Groups["line"].Success && int.TryParse(match.Groups["line"].Value, out int ln) ? ln : null;
            bool isUser = !FrameworkPrefixes.Any(p => method.StartsWith(p, StringComparison.Ordinal));

            frames.Add(new StackFrameRecord(method, file, line, isUser, trimmed));
        }

        return frames;
    }

    /// <summary>
    /// Computes a stable short fingerprint (12 hex chars) from exception types + top user stack frames
    /// so duplicate crashes across machines group cleanly.
    /// </summary>
    public static string ComputeFingerprint(ExceptionDetail? ex, string fallbackAppName)
    {
        var sb = new StringBuilder();
        if (ex is null)
        {
            sb.Append("NO_EX::").Append(fallbackAppName.ToLowerInvariant());
        }
        else
        {
            AppendFingerprintParts(ex, sb, depth: 0);
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(hash)[..12].ToLowerInvariant();
    }

    private static void AppendFingerprintParts(ExceptionDetail ex, StringBuilder sb, int depth)
    {
        sb.Append(ex.TypeName).Append('|');
        var topFrames = ex.Frames.Where(f => f.IsUserCode).Take(3).ToList();
        if (topFrames.Count == 0) topFrames = ex.Frames.Take(2).ToList();

        foreach (var f in topFrames)
        {
            sb.Append(f.Method).Append(';');
        }

        if (depth < 4 && ex.InnerExceptions.Count > 0)
        {
            sb.Append("->");
            AppendFingerprintParts(ex.InnerExceptions[0], sb, depth + 1);
        }
    }

    public static List<string> GenerateDiagnosticHints(ExceptionDetail? ex, SystemDiagnostics sys)
    {
        var hints = new List<string>();
        var types = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        CollectTypes(ex, types);

        if (types.Any(t => t.Contains("NullReferenceException")))
            hints.Add("NullReferenceException detected — enable Nullable Reference Types (<Nullable>enable</Nullable>) and guard external/API inputs before dereferencing.");
        if (types.Any(t => t.Contains("OutOfMemoryException")) || sys.WorkingSetBytes > 2L * 1024 * 1024 * 1024)
            hints.Add("High memory pressure or OutOfMemoryException — inspect large object heap allocations, unclosed streams, or unbounded caches.");
        if (types.Any(t => t.Contains("SocketException") || t.Contains("HttpRequestException") || t.Contains("TimeoutException")))
            hints.Add("Network/timeout failure in exception chain — verify DNS/firewall reachability and wrap calls with exponential backoff retries & timeouts.");
        if (types.Any(t => t.Contains("UnauthorizedAccessException") || t.Contains("SecurityException")))
            hints.Add("Permission denied — verify file/registry ACLs or whether the process requires elevated privileges.");
        if (types.Any(t => t.Contains("DllNotFoundException") || t.Contains("BadImageFormatException")))
            hints.Add("Native library load failure — verify missing DLLs or x86/x64 bitness mismatch (tip: inspect with ToolForge's DLL Detective).");
        if (types.Any(t => t.Contains("FileNotFoundException") || t.Contains("DirectoryNotFoundException")))
            hints.Add("Missing file or directory — check working directory assumptions and ensure deployment assets are copied to output.");
        if (types.Any(t => t.Contains("StackOverflowException")))
            hints.Add("StackOverflowException — check for unbounded recursion or circular property getters.");

        foreach (var drive in sys.Drives)
        {
            if (drive.FreePercent < 5.0 && drive.TotalBytes > 0)
            {
                hints.Add($"Low disk space on '{drive.Name}' ({drive.FreePercent:F1}% free) — low disk space can cause crashes during logging, caching, or SQLite writes.");
            }
        }

        return hints;
    }

    private static void CollectTypes(ExceptionDetail? ex, HashSet<string> acc)
    {
        if (ex is null) return;
        acc.Add(ex.TypeName);
        foreach (var inner in ex.InnerExceptions) CollectTypes(inner, acc);
    }
}
