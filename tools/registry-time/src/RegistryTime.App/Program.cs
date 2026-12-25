using RegistryTime.Core.Demo;
using RegistryTime.Core.Diff;
using RegistryTime.Core.Export;
using RegistryTime.Core.Parsing;

namespace RegistryTime.App;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            return RunCliMode(args);
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }

    private static int RunCliMode(string[] args)
    {
        string? beforePath = null;
        string? afterPath = null;
        string? htmlOut = null;
        string? jsonOut = null;
        string? rollbackOut = null;
        bool demo = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--demo":
                    demo = true;
                    break;
                case "--before" when i + 1 < args.Length:
                    beforePath = args[++i];
                    break;
                case "--after" when i + 1 < args.Length:
                    afterPath = args[++i];
                    break;
                case "--html" when i + 1 < args.Length:
                    htmlOut = args[++i];
                    break;
                case "--json" when i + 1 < args.Length:
                    jsonOut = args[++i];
                    break;
                case "--rollback" when i + 1 < args.Length:
                    rollbackOut = args[++i];
                    break;
            }
        }

        Core.Models.RegistrySnapshot before;
        Core.Models.RegistrySnapshot after;

        if (demo)
        {
            (before, after) = DemoSnapshotFactory.CreateInstallerDemoSnapshots();
        }
        else if (beforePath is not null && afterPath is not null)
        {
            before = LoadAnySnapshot(beforePath);
            after = LoadAnySnapshot(afterPath);
        }
        else
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm());
            return 0;
        }

        var report = SnapshotDiffEngine.Compare(before, after);
        if (htmlOut is not null) HtmlDiffReporter.WriteToFile(report, htmlOut);
        if (jsonOut is not null) JsonSnapshotStore.SaveReport(report, jsonOut);
        if (rollbackOut is not null) RollbackRegGenerator.WriteToFile(report, rollbackOut);

        return 0;
    }

    internal static Core.Models.RegistrySnapshot LoadAnySnapshot(string filePath)
    {
        if (filePath.EndsWith(".reg", StringComparison.OrdinalIgnoreCase))
        {
            return RegFileParser.ParseFile(filePath);
        }
        return JsonSnapshotStore.LoadSnapshot(filePath);
    }
}
