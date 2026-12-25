using System.Text;
using DllDetective.Models;

namespace DllDetective.Reporters;

public static class ConsoleReporter
{
    public static string Format(
        InspectionReport report,
        bool useColor = true,
        bool missingOnly = false,
        bool unsignedOnly = false)
    {
        string C(string code) => useColor ? code : string.Empty;
        var reset = C("\x1b[0m");
        var bold = C("\x1b[1m");
        var dim = C("\x1b[2m");
        var red = C("\x1b[31m");
        var green = C("\x1b[32m");
        var yellow = C("\x1b[33m");
        var cyan = C("\x1b[36m");
        var magenta = C("\x1b[35m");

        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine($"{cyan}{bold}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}");
        sb.AppendLine($"{bold}  DLL Detective {dim}v{report.Version} ({report.Mode}){reset}");
        sb.AppendLine($"{cyan}{bold}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}");
        sb.AppendLine($"  Target       : {bold}{report.Target}{reset}");
        if (report.ProcessId is not null)
        {
            sb.AppendLine($"  Process PID  : {report.ProcessId}");
        }
        sb.AppendLine($"  Architecture : {report.TargetArchitecture}");
        sb.AppendLine($"  Target Sig   : {FormatSignatureBadge(report.Root.Signature, green, yellow, red, dim, reset)}");
        sb.AppendLine($"  Host         : {dim}{report.HostPlatform}{reset}");
        sb.AppendLine($"  Duration     : {report.DurationMs} ms");
        sb.AppendLine();

        var s = report.Summary;
        sb.AppendLine($"  {bold}Summary:{reset} " +
                      $"Total={s.TotalUniqueModules} | " +
                      $"Resolved={green}{s.ResolvedModules}{reset} | " +
                      $"Missing={(s.MissingModules > 0 ? red : green)}{s.MissingModules}{reset} " +
                      $"{dim}(+{s.DelayLoadMissingModules} delay-load){reset} | " +
                      $"API Sets={dim}{s.VirtualApiSets}{reset} | " +
                      $"Signed={green}{s.SignedModules}{reset} | " +
                      $"Unsigned={(s.UnsignedModules > 0 ? yellow : dim)}{s.UnsignedModules}{reset}");
        sb.AppendLine();

        if (!missingOnly && !unsignedOnly)
        {
            sb.AppendLine($"  {bold}Dependency Tree:{reset}");
            sb.AppendLine($"  {bold}{report.Root.Name}{reset} {dim}[{report.Root.Architecture}]{reset}");
            RenderTree(sb, report.Root.Children, "  ", green, yellow, red, cyan, dim, reset);
            sb.AppendLine();
        }
        else
        {
            var filtered = report.FlatModules.Where(m =>
                (!missingOnly || m.IsMissing) &&
                (!unsignedOnly || (!m.IsMissing && m.Origin != DllOrigin.ApiSetVirtual &&
                                   m.Signature.Status is not SignatureStatus.ValidTrusted and not SignatureStatus.ValidEmbeddedUnverifiedOs))
            ).ToList();

            sb.AppendLine($"  {bold}Filtered Modules ({filtered.Count}):{reset}");
            foreach (var m in filtered)
            {
                sb.AppendLine($"    • {FormatNodeLine(m, green, yellow, red, cyan, dim, reset)}");
            }
            sb.AppendLine();
        }

        if (report.Findings.Count > 0)
        {
            sb.AppendLine($"  {magenta}{bold}Findings & Security Checks ({report.Findings.Count}):{reset}");
            foreach (var f in report.Findings)
            {
                var sevColor = f.Severity switch
                {
                    "critical" => red,
                    "warning" => yellow,
                    _ => cyan
                };
                sb.AppendLine($"    {sevColor}{bold}[{f.Severity.ToUpperInvariant()}]{reset} {bold}{f.ModuleName}{reset} — {f.Message}");
            }
            sb.AppendLine();
        }

        sb.AppendLine($"{cyan}{bold}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}");
        return sb.ToString();
    }

    private static void RenderTree(
        StringBuilder sb,
        IReadOnlyList<DependencyNode> nodes,
        string indent,
        string green,
        string yellow,
        string red,
        string cyan,
        string dim,
        string reset)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            var node = nodes[i];
            bool isLast = i == nodes.Count - 1;
            var branch = isLast ? "└── " : "├── ";
            sb.AppendLine($"{indent}{dim}{branch}{reset}{FormatNodeLine(node, green, yellow, red, cyan, dim, reset)}");

            if (node.Children.Count > 0)
            {
                var childIndent = indent + (isLast ? "    " : $"{dim}│{reset}   ");
                RenderTree(sb, node.Children, childIndent, green, yellow, red, cyan, dim, reset);
            }
        }
    }

    private static string FormatNodeLine(
        DependencyNode n,
        string green,
        string yellow,
        string red,
        string cyan,
        string dim,
        string reset)
    {
        var delayTag = n.IsDelayLoad ? $" {dim}(delay-load){reset}" : string.Empty;
        var cycleTag = n.IsCycleReference ? $" {dim}(cycle){reset}" : string.Empty;

        if (n.IsMissing)
        {
            return $"{red}{n.Name}{reset}{delayTag} {red}[MISSING]{reset}";
        }

        if (n.Origin == DllOrigin.ApiSetVirtual)
        {
            return $"{dim}{n.Name}{reset}{delayTag} {cyan}[API-SET]{reset}";
        }

        var archTag = n.ArchitectureMismatch
            ? $"{red}[{n.Architecture} MISMATCH!]{reset}"
            : $"{dim}[{n.Architecture}]{reset}";

        var originTag = n.Origin switch
        {
            DllOrigin.System32 or DllOrigin.SysWow64 or DllOrigin.WindowsDirectory => $"{cyan}[{n.Origin}]{reset}",
            DllOrigin.AppDirectory => $"{yellow}[AppDir]{reset}",
            _ => $"{dim}[{n.Origin}]{reset}"
        };

        var sigBadge = FormatSignatureBadge(n.Signature, green, yellow, red, dim, reset);
        var hijackTag = n.HijackRiskWarning is not null ? $" {red}[SIDELOAD-RISK]{reset}" : string.Empty;
        var pathHint = n.ResolvedPath is not null ? $" {dim}→ {n.ResolvedPath}{reset}" : string.Empty;

        return $"{n.Name}{delayTag}{cycleTag} {archTag} {originTag} {sigBadge}{hijackTag}{pathHint}";
    }

    private static string FormatSignatureBadge(
        SignatureInfo sig,
        string green,
        string yellow,
        string red,
        string dim,
        string reset) => sig.Status switch
    {
        SignatureStatus.ValidTrusted => $"{green}[SIGNED: {sig.Subject ?? "Trusted"}]{reset}",
        SignatureStatus.ValidEmbeddedUnverifiedOs => $"{green}[SIGNED-EMBEDDED: {sig.Subject ?? "OK"}]{reset}",
        SignatureStatus.Unsigned => $"{yellow}[UNSIGNED]{reset}",
        SignatureStatus.Expired => $"{yellow}[EXPIRED]{reset}",
        SignatureStatus.UntrustedRoot => $"{yellow}[UNTRUSTED-ROOT]{reset}",
        SignatureStatus.InvalidSignature => $"{red}[INVALID-SIG]{reset}",
        _ => $"{dim}[N/A]{reset}"
    };
}
