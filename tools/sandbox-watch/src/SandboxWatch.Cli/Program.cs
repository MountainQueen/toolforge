using SandboxWatch.Core.Export;
using SandboxWatch.Core.Monitors;

namespace SandboxWatch.Cli;

public static class Program
{
    private const string Help = """
    SandboxWatch v1.0.0 (ToolForge — C# / .NET / ETW)
    Monitors process execution, filesystem mutations, dropped executables, and network/ETW
    telemetry inside a sandbox directory and computes a behavioral risk score.

    USAGE:
      sandbox-watch watch --dir <sandbox-dir> [options] -- <command> [args...]
      sandbox-watch --demo [--html report.html] [--json report.json]

    OPTIONS:
      --dir <path>            Sandbox directory to watch (default: temp dir)
      --timeout <ms>          Max run time in ms (default: 30000)
      --html <path>           Write HTML timeline & IOC report
      --json <path>           Write JSON report
      --fail-on-risk <0..100> Exit code 1 if RiskScore >= threshold
      --no-color              Disable ANSI colors
      --demo                  Simulate a full behavioral detonation timeline
      -v, --version           Print version
      -h, --help              Show help
    """;

    public static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0) { Console.WriteLine(Help); return 2; }
            bool demo = false;
            bool watch = false;
            string? watchDir = null;
            int timeoutMs = 30000;
            string? htmlOut = null;
            string? jsonOut = null;
            int? failOnRisk = null;
            bool noColor = false;
            var cmdArgs = new List<string>();

            for (int i = 0; i < args.Length; i++)
            {
                var a = args[i];
                if (a == "--") { for (int j = i + 1; j < args.Length; j++) cmdArgs.Add(args[j]); break; }
                string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"Missing value for {a}");
                switch (a)
                {
                    case "-h": case "--help": Console.WriteLine(Help); return 0;
                    case "-v": case "--version": Console.WriteLine(SandboxMonitor.ToolVersion); return 0;
                    case "--demo": demo = true; break;
                    case "watch": watch = true; break;
                    case "--dir": watchDir = Next(); break;
                    case "--timeout": timeoutMs = int.Parse(Next()); break;
                    case "--html": htmlOut = Next(); break;
                    case "--json": jsonOut = Next(); break;
                    case "--fail-on-risk": failOnRisk = int.Parse(Next()); break;
                    case "--no-color": noColor = true; break;
                    default: throw new ArgumentException($"Unknown argument: {a}");
                }
            }

            var report = demo
                ? SandboxMonitor.BuildDemoReport()
                : watch && cmdArgs.Count > 0
                    ? SandboxMonitor.RunAndWatch(watchDir ?? Path.Combine(Path.GetTempPath(), "sandbox-watch"), cmdArgs[0], cmdArgs.Skip(1).ToList(), timeoutMs)
                    : throw new ArgumentException("Provide `--demo` or `watch -- <command>`.");

            Console.WriteLine(SandboxReporter.FormatConsole(report, !noColor));
            if (jsonOut is not null) Console.Error.WriteLine($"  [sandbox-watch] JSON saved to {SandboxReporter.WriteJson(report, jsonOut)}");
            if (htmlOut is not null) Console.Error.WriteLine($"  [sandbox-watch] HTML saved to {SandboxReporter.WriteHtml(report, htmlOut)}");

            if (failOnRisk is not null && report.RiskScore >= failOnRisk.Value) return 1;
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[sandbox-watch] Error: {ex.Message}");
            return 1;
        }
    }
}
