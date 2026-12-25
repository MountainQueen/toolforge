using CrashLens.Core.Export;
using CrashLens.Core.Hooks;
using CrashLens.Core.Models;
using CrashLens.Core.Watch;

namespace CrashLens.Cli;

public static class Program
{
    private const string HelpText = """
    CrashLens v1.0.0 (ToolForge — C# / .NET)
    Collects post-mortem crash diagnostic bundles: exception chains, call stacks,
    OS event logs, secret-redacted application logs, and system specs.

    USAGE:
      crash-lens watch [options] -- <command> [args...]
      crash-lens analyze <crash-log-file> [options]
      crash-lens collect [options]
      crash-lens --demo [options]

    OPTIONS:
      --app <name>           Application name for the diagnostic report
      --log-file <path>      Include tail of an app log file (repeatable; secrets auto-redacted)
      --zip <path>           Export portable .zip bundle (JSON + HTML + Markdown + logs + events)
      --html <path>          Export standalone dark-mode HTML report
      --json <path>          Export structured JSON report
      --md <path>            Export GitHub-Issue-ready Markdown summary
      --no-events            Skip OS event log collection
      --no-color             Disable ANSI color output
      --demo                 Simulate a realistic multi-layer .NET crash & generate diagnostics
      -v, --version          Print version
      -h, --help             Show this help message

    EXAMPLES:
      crash-lens --demo --zip ./reports/demo-crash.zip --html ./reports/demo-crash.html
      crash-lens watch --app MyWorker --zip ./reports/worker-crash.zip -- dotnet ./MyWorker.dll
      crash-lens analyze ./logs/unhandled.log --md ./reports/issue.md
      crash-lens collect --app BillingApi --log-file ./app.log --zip ./reports/diag.zip
    """;

    public static int Main(string[] args)
    {
        try
        {
            return Run(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[crash-lens] Error: {ex.Message}");
            return 1;
        }
    }

    private static int Run(string[] args)
    {
        if (args.Length == 0)
        {
            Console.WriteLine(HelpText);
            return 2;
        }

        string mode = string.Empty;
        string? analyzeFile = null;
        string? appName = null;
        var logFiles = new List<string>();
        string? zipOut = null;
        string? htmlOut = null;
        string? jsonOut = null;
        string? mdOut = null;
        bool collectEvents = true;
        bool noColor = false;
        bool demo = false;
        var watchCmd = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                for (int j = i + 1; j < args.Length; j++) watchCmd.Add(args[j]);
                break;
            }

            string Next() => i + 1 < args.Length
                ? args[++i]
                : throw new ArgumentException($"Missing value for {arg}");

            switch (arg)
            {
                case "-h":
                case "--help":
                    Console.WriteLine(HelpText);
                    return 0;
                case "-v":
                case "--version":
                    Console.WriteLine(CrashCaptureHook.ToolVersion);
                    return 0;
                case "--demo":
                    demo = true;
                    break;
                case "--app":
                    appName = Next();
                    break;
                case "--log-file":
                    logFiles.Add(Next());
                    break;
                case "--zip":
                    zipOut = Next();
                    break;
                case "--html":
                    htmlOut = Next();
                    break;
                case "--json":
                    jsonOut = Next();
                    break;
                case "--md":
                    mdOut = Next();
                    break;
                case "--no-events":
                    collectEvents = false;
                    break;
                case "--no-color":
                    noColor = true;
                    break;
                case "watch":
                case "analyze":
                case "collect":
                    if (string.IsNullOrEmpty(mode)) mode = arg;
                    else throw new ArgumentException($"Unexpected argument: {arg}");
                    break;
                default:
                    if (mode == "analyze" && analyzeFile is null && !arg.StartsWith('-'))
                    {
                        analyzeFile = arg;
                    }
                    else
                    {
                        throw new ArgumentException($"Unknown argument: {arg}. Run with --help for usage.");
                    }
                    break;
            }
        }

        CrashReport? report;
        int exitCode = 0;

        if (demo)
        {
            report = BuildDemoReport(collectEvents);
        }
        else if (mode == "watch")
        {
            if (watchCmd.Count == 0)
            {
                throw new ArgumentException("Missing command after `--`. Example: crash-lens watch -- dotnet MyApp.dll");
            }
            var res = ProcessCrashWatcher.RunAndWatch(
                watchCmd[0],
                watchCmd.Skip(1).ToList(),
                appName: appName,
                logFiles: logFiles,
                collectOsEvents: collectEvents);

            if (!res.Crashed || res.Report is null)
            {
                Console.Error.WriteLine("[crash-lens] Target process exited cleanly (code 0) — no crash report generated.");
                return 0;
            }
            report = res.Report;
            exitCode = res.ExitCode;
        }
        else if (mode == "analyze")
        {
            if (string.IsNullOrWhiteSpace(analyzeFile) || !File.Exists(analyzeFile))
            {
                throw new FileNotFoundException($"Crash log file not found: {analyzeFile}");
            }
            var text = File.ReadAllText(analyzeFile);
            report = CrashCaptureHook.BuildReport(
                exception: null,
                applicationName: appName ?? Path.GetFileNameWithoutExtension(analyzeFile),
                triggerMode: "log-analyze",
                logFiles: logFiles.Append(analyzeFile),
                collectOsEvents: collectEvents,
                rawCrashText: text);
        }
        else if (mode == "collect")
        {
            report = CrashCaptureHook.BuildReport(
                exception: null,
                applicationName: appName ?? "SystemDiagnostics",
                triggerMode: "manual-collect",
                logFiles: logFiles,
                collectOsEvents: collectEvents);
        }
        else
        {
            Console.WriteLine(HelpText);
            return 2;
        }

        Console.WriteLine(CrashBundleExporter.FormatConsole(report, useColor: !noColor));

        if (zipOut is not null)
        {
            var p = CrashBundleExporter.ExportZipBundle(report, zipOut);
            Console.Error.WriteLine($"  [crash-lens] ZIP diagnostic bundle saved to {p}");
        }
        if (htmlOut is not null)
        {
            var p = CrashBundleExporter.WriteHtml(report, htmlOut);
            Console.Error.WriteLine($"  [crash-lens] HTML report saved to {p}");
        }
        if (jsonOut is not null)
        {
            var p = CrashBundleExporter.WriteJson(report, jsonOut);
            Console.Error.WriteLine($"  [crash-lens] JSON report saved to {p}");
        }
        if (mdOut is not null)
        {
            var p = CrashBundleExporter.WriteMarkdown(report, mdOut);
            Console.Error.WriteLine($"  [crash-lens] Markdown summary saved to {p}");
        }

        return exitCode;
    }

    private static CrashReport BuildDemoReport(bool collectEvents)
    {
        Exception simulated;
        try
        {
            SimulateDeepProductionCrash();
            simulated = new InvalidOperationException("unreachable");
        }
        catch (Exception ex)
        {
            simulated = ex;
        }

        var sampleErr = new[]
        {
            "[2026-12-25T02:45:01Z] INFO  OrderSyncWorker starting batch #4821",
            "[2026-12-25T02:45:02Z] WARN  Connecting to https://payments.internal with Authorization: Bearer super_secret_prod_token_987654",
            "[2026-12-25T02:45:05Z] ERROR Failed DB fallback password=MyProdDbPassword123; api_key=sk-prod1234567890abcdefghijklmnop",
            "[2026-12-25T02:45:05Z] FATAL Unhandled AggregateException in PaymentGatewayClient.ChargeAsync"
        };

        return CrashCaptureHook.BuildReport(
            exception: simulated,
            applicationName: "OrderSyncWorker",
            triggerMode: "demo",
            exitCode: 134,
            collectOsEvents: collectEvents,
            stdErrTail: sampleErr);
    }

    private static void SimulateDeepProductionCrash()
    {
        try
        {
            ConnectToPaymentSocket();
        }
        catch (Exception inner)
        {
            var wrapped = new HttpRequestException(
                "Payment gateway timeout using Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.abc123signature456",
                inner);
            wrapped.Data["BatchId"] = "4821";
            wrapped.Data["Endpoint"] = "https://payments.internal/v2/charge";
            throw new AggregateException("One or more order processing tasks failed.", wrapped);
        }
    }

    private static void ConnectToPaymentSocket()
    {
        throw new System.Net.Sockets.SocketException(110); // Connection timed out
    }
}
