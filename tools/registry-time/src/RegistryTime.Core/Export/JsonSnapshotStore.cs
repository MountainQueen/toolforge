using System.Text.Json;
using System.Text.Json.Serialization;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Export;

public static class JsonSnapshotStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static void SaveSnapshot(RegistrySnapshot snapshot, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        EnsureParentDir(abs);
        File.WriteAllText(abs, JsonSerializer.Serialize(snapshot, Options));
    }

    public static RegistrySnapshot LoadSnapshot(string filePath)
    {
        var json = File.ReadAllText(filePath);
        return JsonSerializer.Deserialize<RegistrySnapshot>(json, Options)
               ?? throw new InvalidDataException($"Invalid RegistryTime snapshot file: {filePath}");
    }

    public static string SerializeReport(RegistryDiffReport report) =>
        JsonSerializer.Serialize(report, Options);

    public static string SaveReport(RegistryDiffReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        EnsureParentDir(abs);
        File.WriteAllText(abs, SerializeReport(report));
        return abs;
    }

    private static void EnsureParentDir(string absPath)
    {
        var dir = Path.GetDirectoryName(absPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    }
}
