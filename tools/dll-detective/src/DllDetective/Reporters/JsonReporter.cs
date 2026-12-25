using System.Text.Json;
using System.Text.Json.Serialization;
using DllDetective.Models;

namespace DllDetective.Reporters;

public static class JsonReporter
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string Serialize(InspectionReport report) =>
        JsonSerializer.Serialize(report, Options);

    public static string WriteToFile(InspectionReport report, string filePath)
    {
        var absPath = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(absPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
        File.WriteAllText(absPath, Serialize(report));
        return absPath;
    }
}
