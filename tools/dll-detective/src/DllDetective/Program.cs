using DllDetective.Analysis;
using DllDetective.Models;
using DllDetective.Reporters;

namespace DllDetective;

public static class Program
{
    private const string HelpText = """
    DLL Detective v1.0.0 (ToolForge — C# / WinAPI)
    Inspects which DLLs a program loads, traces where each DLL came from,
    verifies digital signatures (WinVerifyTrust + Authenticode PKCS#7),
    and detects missing dependencies, architecture mismatches, and side-loading risks.

    USAGE:
      dll-detective <path-to-exe-or-dll> [options]
      dll-detective --pid <PID> [options]
      dll-detective --process <name> [options]
      dll-detective --demo [options]

    OPTIONS:
      --pid <id>               Inspect DLLs loaded in a live Windows process (WinAPI)
      --process <name>         Inspect a running Windows process by name (e.g. notepad)
      --depth <n>              Max recursive dependency depth (default: 6)
      --search-dir <path>      Additional DLL search folder (repeatable)
      --sys32 <path>           Override System32 directory (useful for offline analysis)
      --json <path>            Export structured JSON report
      --html <path>            Export interactive HTML report
      --missing-only           Show only missing dependencies
      --unsigned-only          Show only unsigned / invalidly signed DLLs
      --fail-on-missing        Exit with code 1 if required DLLs are missing (CI gate)
      --no-color               Disable ANSI color output
      --demo                   Run against a built-in synthetic PE sandbox
      -v, --version            Show version
      -h, --help               Show this help text

    EXAMPLES:
      dll-detective --demo --html ./reports/dll-demo.html
      dll-detective C:\MyApp\app.exe --fail-on-missing
      dll-detective --process explorer --unsigned-only
      dll-detective --pid 4812 --json ./reports/process-dlls.json
    """;

    public static int Main(string[] args)
    {
        try
        {
            return Run(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[dll-detective] Error: {ex.Message}");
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

        string? targetFile = null;
        int? pid = null;
        string? processName = null;
        int maxDepth = 6;
        var searchDirs = new List<string>();
        string? sys32Override = null;
        string? jsonPath = null;
        string? htmlPath = null;
        bool missingOnly = false;
        bool unsignedOnly = false;
        bool failOnMissing = false;
        bool noColor = false;
        bool demo = false;

        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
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
                    Console.WriteLine(DependencyAnalyzer.ToolVersion);
                    return 0;
                case "--pid":
                    pid = int.Parse(Next());
                    break;
                case "--process":
                    processName = Next();
                    break;
                case "--depth":
                    maxDepth = Math.Clamp(int.Parse(Next()), 1, 20);
                    break;
                case "--search-dir":
                    searchDirs.Add(Next());
                    break;
                case "--sys32":
                    sys32Override = Next();
                    break;
                case "--json":
                    jsonPath = Next();
                    break;
                case "--html":
                    htmlPath = Next();
                    break;
                case "--missing-only":
                    missingOnly = true;
                    break;
                case "--unsigned-only":
                    unsignedOnly = true;
                    break;
                case "--fail-on-missing":
                    failOnMissing = true;
                    break;
                case "--no-color":
                    noColor = true;
                    break;
                case "--demo":
                    demo = true;
                    break;
                default:
                    if (!arg.StartsWith('-') && targetFile is null)
                    {
                        targetFile = arg;
                    }
                    else
                    {
                        throw new ArgumentException($"Unknown argument: {arg}. Run with --help for usage.");
                    }
                    break;
            }
        }

        InspectionReport report;
        string? tempDemoDir = null;

        try
        {
            if (demo)
            {
                var (rootDir, exePath, fakeSys32) = SyntheticPeBuilder.CreateDemoWorkspace();
                tempDemoDir = rootDir;
                var opts = new AnalysisOptions(
                    MaxDepth: maxDepth,
                    CustomSearchDirs: searchDirs,
                    System32Override: fakeSys32);
                report = DependencyAnalyzer.AnalyzePeFile(exePath, opts, mode: "demo");
            }
            else if (pid is not null || processName is not null)
            {
                int targetPid = pid ?? ProcessInspector.ResolveProcessIdByName(processName!);
                var opts = new AnalysisOptions(MaxDepth: maxDepth, CustomSearchDirs: searchDirs);
                report = DependencyAnalyzer.AnalyzeLiveProcess(targetPid, opts);
            }
            else if (targetFile is not null)
            {
                var opts = new AnalysisOptions(
                    MaxDepth: maxDepth,
                    CustomSearchDirs: searchDirs,
                    System32Override: sys32Override);
                report = DependencyAnalyzer.AnalyzePeFile(targetFile, opts, mode: "static-pe");
            }
            else
            {
                Console.Error.WriteLine("Error: provide a PE file path, --pid, --process, or --demo.\n");
                Console.WriteLine(HelpText);
                return 2;
            }

            Console.WriteLine(ConsoleReporter.Format(report, useColor: !noColor, missingOnly: missingOnly, unsignedOnly: unsignedOnly));

            if (jsonPath is not null)
            {
                var saved = JsonReporter.WriteToFile(report, jsonPath);
                Console.Error.WriteLine($"  [dll-detective] JSON report saved to {saved}");
            }

            if (htmlPath is not null)
            {
                var saved = HtmlReporter.WriteToFile(report, htmlPath);
                Console.Error.WriteLine($"  [dll-detective] HTML report saved to {saved}");
            }

            if (failOnMissing && report.Summary.MissingModules > 0)
            {
                return 1;
            }

            return 0;
        }
        finally
        {
            if (tempDemoDir is not null && Directory.Exists(tempDemoDir))
            {
                try { Directory.Delete(tempDemoDir, recursive: true); } catch { }
            }
        }
    }
}
