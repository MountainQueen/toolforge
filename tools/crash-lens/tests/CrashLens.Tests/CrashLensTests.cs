using System.IO.Compression;
using CrashLens.Core.Analysis;
using CrashLens.Core.Export;
using CrashLens.Core.Hooks;
using CrashLens.Core.Security;
using CrashLens.Core.Watch;
using Xunit;

namespace CrashLens.Tests;

public sealed class CrashLensTests
{
    [Fact]
    public void SecretScrubber_RedactsBearerJwtPasswordsAndApiKeys()
    {
        const string dirty =
            "Authorization: Bearer abc123XYZ_token password=SuperSecret99 api_key=sk-1234567890abcdefghijklmnop " +
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.sig1234567890";

        var (clean, count) = SecretScrubber.Scrub(dirty);

        Assert.True(count >= 4, $"Expected >= 4 redactions, got {count}");
        Assert.DoesNotContain("abc123XYZ_token", clean);
        Assert.DoesNotContain("SuperSecret99", clean);
        Assert.DoesNotContain("sk-1234567890abcdefghijklmnop", clean);
        Assert.DoesNotContain("sig1234567890", clean);
        Assert.Contains("[REDACTED", clean);
    }

    [Fact]
    public void ExceptionAnalyzer_UnwrapsAggregateException_AndProducesStableFingerprint()
    {
        Exception Capture()
        {
            try
            {
                try { throw new FileNotFoundException("Missing config.json"); }
                catch (Exception inner) { throw new AggregateException("Boot failed", inner); }
            }
            catch (Exception ex) { return ex; }
        }

        var (detail1, _) = ExceptionAnalyzer.FromException(Capture());
        var (detail2, _) = ExceptionAnalyzer.FromException(Capture());

        Assert.Equal("System.AggregateException", detail1.TypeName);
        Assert.Single(detail1.InnerExceptions);
        Assert.Equal("System.IO.FileNotFoundException", detail1.InnerExceptions[0].TypeName);
        Assert.NotEmpty(detail1.Frames);

        var fp1 = ExceptionAnalyzer.ComputeFingerprint(detail1, "TestApp");
        var fp2 = ExceptionAnalyzer.ComputeFingerprint(detail2, "TestApp");
        Assert.Equal(12, fp1.Length);
        Assert.Equal(fp1, fp2);
    }

    [Fact]
    public void ExceptionAnalyzer_ParsesRawStackTraceText()
    {
        const string rawLog = """
            Unhandled exception. System.NullReferenceException: Object reference not set to an instance of an object.
               at MyApp.Orders.InvoiceService.CalculateTotal(Order order) in /src/InvoiceService.cs:line 42
               at System.Threading.Tasks.Task.Execute()
            """;

        var (detail, _) = ExceptionAnalyzer.TryParseFromText(rawLog);
        Assert.NotNull(detail);
        Assert.Equal("System.NullReferenceException", detail.TypeName);
        Assert.Equal(2, detail.Frames.Count);
        Assert.True(detail.Frames[0].IsUserCode);
        Assert.Equal(42, detail.Frames[0].LineNumber);
        Assert.False(detail.Frames[1].IsUserCode);
    }

    [Fact]
    public void ProcessCrashWatcher_CatchesCrashingChildProcess_AndExportsZipBundle()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"cl-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            // Spawn a real child process that prints a .NET-style crash stack to stderr and exits 1
            var shell = OperatingSystem.IsWindows() ? "cmd.exe" : "/bin/sh";
            string[] args = OperatingSystem.IsWindows()
                ? ["/c", "echo System.InvalidOperationException: Boom! 1>&2 & exit /b 42"]
                : ["-c", "echo 'System.InvalidOperationException: Boom with password=topsecret!' >&2; echo '   at Demo.Worker.Run() in /app/Worker.cs:line 19' >&2; exit 42"];

            var result = ProcessCrashWatcher.RunAndWatch(
                shell,
                args,
                appName: "CrashyWorker",
                collectOsEvents: false,
                mirrorOutput: false);

            Assert.True(result.Crashed);
            Assert.Equal(42, result.ExitCode);
            Assert.NotNull(result.Report);
            Assert.NotNull(result.Report.Exception);
            Assert.Equal("System.InvalidOperationException", result.Report.Exception.TypeName);
            Assert.DoesNotContain("topsecret", result.Report.Exception.Message);

            var zipPath = Path.Combine(tmpDir, "bundle.zip");
            CrashBundleExporter.ExportZipBundle(result.Report, zipPath);
            Assert.True(File.Exists(zipPath));

            using var archive = ZipFile.OpenRead(zipPath);
            Assert.NotNull(archive.GetEntry("crash-report.json"));
            Assert.NotNull(archive.GetEntry("crash-report.html"));
            Assert.NotNull(archive.GetEntry("summary.md"));
            Assert.NotNull(archive.GetEntry("logs/stderr.log"));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Fact]
    public void Cli_DemoMode_GeneratesHtmlAndZipCleanly()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"cl-demo-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var zipPath = Path.Combine(tmpDir, "demo.zip");
            var htmlPath = Path.Combine(tmpDir, "demo.html");
            int code = CrashLens.Cli.Program.Main(["--demo", "--no-events", "--no-color", "--zip", zipPath, "--html", htmlPath]);

            Assert.Equal(0, code);
            Assert.True(File.Exists(zipPath));
            Assert.True(File.Exists(htmlPath));
            Assert.Contains("OrderSyncWorker", File.ReadAllText(htmlPath));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }
}
