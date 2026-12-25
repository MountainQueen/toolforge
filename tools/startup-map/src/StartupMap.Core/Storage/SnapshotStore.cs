using System.Text.Json;
using System.Text.Json.Serialization;
using StartupMap.Core.Models;

namespace StartupMap.Core.Storage;

public static class SnapshotStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string DefaultBaselinePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ToolForge",
        "StartupMap",
        "last-snapshot.json");

    public static void SaveSnapshot(StartupSnapshot snapshot, string? path = null)
    {
        var target = Path.GetFullPath(path ?? DefaultBaselinePath);
        var dir = Path.GetDirectoryName(target);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(target, JsonSerializer.Serialize(snapshot, Options));
    }

    public static StartupSnapshot? TryLoadSnapshot(string? path = null)
    {
        var target = Path.GetFullPath(path ?? DefaultBaselinePath);
        if (!File.Exists(target)) return null;
        try
        {
            return JsonSerializer.Deserialize<StartupSnapshot>(File.ReadAllText(target), Options);
        }
        catch
        {
            return null;
        }
    }

    public static string SaveReportJson(StartupDiffReport report, string path)
    {
        var abs = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(abs);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(abs, JsonSerializer.Serialize(report, Options));
        return abs;
    }
}
