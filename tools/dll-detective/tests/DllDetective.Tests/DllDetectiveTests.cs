using DllDetective.Analysis;
using DllDetective.Models;
using DllDetective.Reporters;
using Xunit;

namespace DllDetective.Tests;

public sealed class DllDetectiveTests
{
    [Fact]
    public void PeInspector_ParsesPe32Plus_ImportsAndDelayLoads()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"pe-test-{Guid.NewGuid():N}.exe");
        try
        {
            var bytes = SyntheticPeBuilder.BuildMinimalPe(
                PeArchitecture.X64,
                isDll: false,
                standardImports: ["KERNEL32.dll", "USER32.dll"],
                delayLoadImports: ["WINHTTP.dll"]);
            File.WriteAllBytes(tmp, bytes);

            var meta = PeInspector.TryInspect(tmp);
            Assert.NotNull(meta);
            Assert.Equal(PeArchitecture.X64, meta.Architecture);
            Assert.False(meta.IsDll);
            Assert.Equal(64, meta.Sha256.Length);
            Assert.Contains(meta.Imports, i => i.DllName == "KERNEL32.dll" && !i.IsDelayLoad);
            Assert.Contains(meta.Imports, i => i.DllName == "USER32.dll" && !i.IsDelayLoad);
            Assert.Contains(meta.Imports, i => i.DllName == "WINHTTP.dll" && i.IsDelayLoad);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    [Fact]
    public void PeInspector_ParsesPe32_X86Dll()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"pe32-test-{Guid.NewGuid():N}.dll");
        try
        {
            var bytes = SyntheticPeBuilder.BuildMinimalPe(
                PeArchitecture.X86,
                isDll: true,
                standardImports: ["ntdll.dll"]);
            File.WriteAllBytes(tmp, bytes);

            var meta = PeInspector.TryInspect(tmp);
            Assert.NotNull(meta);
            Assert.Equal(PeArchitecture.X86, meta.Architecture);
            Assert.True(meta.IsDll);
            Assert.Single(meta.Imports);
            Assert.Equal("ntdll.dll", meta.Imports[0].DllName);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    [Fact]
    public void DependencyAnalyzer_DetectsMissing_ArchMismatch_ApiSet_AndSideLoadRisk()
    {
        var (rootDir, exePath, fakeSys32) = SyntheticPeBuilder.CreateDemoWorkspace();
        try
        {
            var report = DependencyAnalyzer.AnalyzePeFile(
                exePath,
                new AnalysisOptions(MaxDepth: 5, System32Override: fakeSys32),
                mode: "demo");

            Assert.Equal(PeArchitecture.X64, report.TargetArchitecture);
            Assert.Equal(1, report.Summary.MissingModules);          // missing-crypto.dll
            Assert.Equal(1, report.Summary.DelayLoadMissingModules); // optional-telemetry.dll
            Assert.Equal(1, report.Summary.VirtualApiSets);          // api-ms-win-crt-runtime-l1-1-0.dll
            Assert.Equal(1, report.Summary.ArchitectureMismatches);  // legacy-plugin.dll (x86)
            Assert.Equal(1, report.Summary.HijackRiskCount);         // local unsigned version.dll

            Assert.Contains(report.FlatModules, m => m.Name == "KERNEL32.dll" && m.Origin == DllOrigin.System32);
            Assert.Contains(report.FlatModules, m => m.Name == "core-engine.dll" && m.Origin == DllOrigin.AppDirectory);
            Assert.Contains(report.FlatModules, m => m.Name == "missing-crypto.dll" && m.IsMissing && !m.IsDelayLoad);
            Assert.Contains(report.FlatModules, m => m.Name == "optional-telemetry.dll" && m.IsMissing && m.IsDelayLoad);
            Assert.Contains(report.Findings, f => f.Code == "MISSING_REQUIRED_DLL" && f.ModuleName == "missing-crypto.dll");
            Assert.Contains(report.Findings, f => f.Code == "ARCHITECTURE_MISMATCH" && f.ModuleName == "legacy-plugin.dll");
            Assert.Contains(report.Findings, f => f.Code == "DLL_SIDELOAD_RISK" && f.ModuleName == "version.dll");

            // Reporters produce valid outputs
            var consoleOut = ConsoleReporter.Format(report, useColor: false);
            Assert.Contains("DLL Detective", consoleOut);
            Assert.Contains("missing-crypto.dll", consoleOut);

            var jsonOut = JsonReporter.Serialize(report);
            Assert.Contains("\"missingModules\": 1", jsonOut);

            var htmlOut = HtmlReporter.Render(report);
            Assert.Contains("DLL Detective Report", htmlOut);
            Assert.Contains("missing-crypto.dll", htmlOut);
        }
        finally
        {
            if (Directory.Exists(rootDir)) Directory.Delete(rootDir, recursive: true);
        }
    }

    [Fact]
    public void DependencyAnalyzer_HandlesCyclicDllImportsSafely()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"cycle-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var aPath = Path.Combine(dir, "a.dll");
            var bPath = Path.Combine(dir, "b.dll");

            File.WriteAllBytes(aPath, SyntheticPeBuilder.BuildMinimalPe(PeArchitecture.X64, true, ["b.dll"]));
            File.WriteAllBytes(bPath, SyntheticPeBuilder.BuildMinimalPe(PeArchitecture.X64, true, ["a.dll"]));

            var report = DependencyAnalyzer.AnalyzePeFile(aPath);
            Assert.NotNull(report);
            Assert.Single(report.Root.Children);
            Assert.Equal("b.dll", report.Root.Children[0].Name);
            Assert.Single(report.Root.Children[0].Children);
            Assert.True(report.Root.Children[0].Children[0].IsCycleReference);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Cli_DemoWithFailOnMissing_ReturnsExitCode1()
    {
        int code = Program.Main(["--demo", "--no-color", "--fail-on-missing"]);
        Assert.Equal(1, code);
    }
}
