namespace RegistryTime.Core.Capture;

public sealed record RegistryBranchPreset(string Id, string DisplayName, string Path, bool DefaultChecked, string Category);

public static class RegistryPresets
{
    public static readonly IReadOnlyList<RegistryBranchPreset> CommonInstallBranches =
    [
        new("hkcu-run", "User Startup (Run)", @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run", true, "Autostart"),
        new("hklm-run", "Machine Startup (Run)", @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true, "Autostart"),
        new("hkcu-uninstall", "User Uninstall Entries", @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall", true, "Installer"),
        new("hklm-uninstall", "Machine Uninstall Entries", @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", true, "Installer"),
        new("hkcu-software", "Current User Software", @"HKEY_CURRENT_USER\Software", false, "Software"),
        new("hklm-software", "Local Machine Software", @"HKEY_LOCAL_MACHINE\SOFTWARE", false, "Software"),
        new("hklm-wow64", "32-bit Software (WOW6432Node)", @"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node", false, "Software"),
        new("hklm-services", "Windows Services", @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services", false, "System")
    ];

    public static string NormalizeHivePrefix(string path)
    {
        var trimmed = path.Trim().TrimEnd('\\');
        if (trimmed.StartsWith(@"HKCU\", StringComparison.OrdinalIgnoreCase))
            return @"HKEY_CURRENT_USER\" + trimmed[5..];
        if (trimmed.Equals("HKCU", StringComparison.OrdinalIgnoreCase))
            return "HKEY_CURRENT_USER";
        if (trimmed.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase))
            return @"HKEY_LOCAL_MACHINE\" + trimmed[5..];
        if (trimmed.Equals("HKLM", StringComparison.OrdinalIgnoreCase))
            return "HKEY_LOCAL_MACHINE";
        if (trimmed.StartsWith(@"HKCR\", StringComparison.OrdinalIgnoreCase))
            return @"HKEY_CLASSES_ROOT\" + trimmed[5..];
        if (trimmed.Equals("HKCR", StringComparison.OrdinalIgnoreCase))
            return "HKEY_CLASSES_ROOT";
        if (trimmed.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase))
            return @"HKEY_USERS\" + trimmed[4..];
        if (trimmed.Equals("HKU", StringComparison.OrdinalIgnoreCase))
            return "HKEY_USERS";
        if (trimmed.StartsWith(@"HKCC\", StringComparison.OrdinalIgnoreCase))
            return @"HKEY_CURRENT_CONFIG\" + trimmed[5..];
        return trimmed;
    }
}
