using StartupMap.Core.Analysis;
using StartupMap.Core.Collectors;
using StartupMap.Core.Models;

namespace StartupMap.Core.Demo;

public static class StartupDemoFactory
{
    public static (StartupSnapshot Previous, StartupSnapshot Current) CreateDemoSnapshots()
    {
        StartupEntry Make(string id, StartupMechanism mech, StartupScope scope, string name, string cmd, string loc, string detail)
        {
            var (risk, reason) = StartupRiskAnalyzer.Evaluate(cmd, mech);
            return new StartupEntry(id, mech, scope, name, cmd, loc, true, detail, risk, reason);
        }

        var prevEntries = new List<StartupEntry>
        {
            Make("REG::HKCU\\Run::OneDrive", StartupMechanism.RegistryRun, StartupScope.CurrentUser, "OneDrive",
                @"""C:\Users\Dev\AppData\Local\Microsoft\OneDrive\OneDrive.exe"" /background",
                @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Registry Run key"),
            Make("REG::HKLM\\Run::SecurityHealth", StartupMechanism.RegistryRun, StartupScope.LocalMachine, "SecurityHealth",
                @"%windir%\system32\SecurityHealthSystray.exe",
                @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Registry Run key"),
            Make("FOLDER::CurrentUser::Slack.lnk", StartupMechanism.StartupFolder, StartupScope.CurrentUser, "Slack.lnk",
                @"C:\Users\Dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Slack.lnk",
                @"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup", "User Startup Folder"),
            Make("TASK::\\GoogleUpdateTask", StartupMechanism.ScheduledTask, StartupScope.LocalMachine, "GoogleUpdateTask",
                @"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe /c",
                @"Task Scheduler (\GoogleUpdateTask)", "Trigger: At logon (Ready)"),
            Make("SVC::DockerDesktopService", StartupMechanism.WindowsService, StartupScope.LocalMachine, "com.docker.service",
                @"""C:\Program Files\Docker\Docker\com.docker.service""",
                @"HKLM\SYSTEM\CurrentControlSet\Services\com.docker.service", "Docker Desktop Service (Automatic)"),
            Make("REG::HKCU\\Run::OldUpdater", StartupMechanism.RegistryRun, StartupScope.CurrentUser, "OldUpdater",
                @"C:\Program Files\OldApp\updater.exe",
                @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Removed in latest scan")
        };

        var currEntries = new List<StartupEntry>
        {
            prevEntries[0],
            prevEntries[1],
            // Modified command!
            Make("FOLDER::CurrentUser::Slack.lnk", StartupMechanism.StartupFolder, StartupScope.CurrentUser, "Slack.lnk",
                @"C:\Users\Dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Slack.lnk --minimized",
                @"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup", "User Startup Folder"),
            prevEntries[3],
            prevEntries[4],
            // Added normal service
            Make("SVC::Tailscale", StartupMechanism.WindowsService, StartupScope.LocalMachine, "Tailscale",
                @"""C:\Program Files\Tailscale\tailscaled.exe"" --win-service",
                @"HKLM\SYSTEM\CurrentControlSet\Services\Tailscale", "Tailscale Mesh VPN (Automatic)"),
            // Added suspicious scheduled task!
            Make("TASK::\\TempHealthCheck", StartupMechanism.ScheduledTask, StartupScope.CurrentUser, "TempHealthCheck",
                @"powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
                @"Task Scheduler (\TempHealthCheck)", "Trigger: At logon (Ready)"),
            // Added RunOnce watch entry
            Make("REG::HKCU\\RunOnce::PostSetupCleanup", StartupMechanism.RegistryRunOnce, StartupScope.CurrentUser, "PostSetupCleanup",
                @"cmd.exe /c del /q C:\ProgramData\Acme\setup.tmp",
                @"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", "Registry RunOnce key")
        };

        var prev = new StartupSnapshot(
            WindowsStartupCollector.ToolName,
            WindowsStartupCollector.ToolVersion,
            "Previous Boot Baseline",
            DateTimeOffset.UtcNow.AddHours(-6),
            "WIN11-WORKSTATION",
            prevEntries);

        var curr = new StartupSnapshot(
            WindowsStartupCollector.ToolName,
            WindowsStartupCollector.ToolVersion,
            "Current Boot Scan",
            DateTimeOffset.UtcNow,
            "WIN11-WORKSTATION",
            currEntries);

        return (prev, curr);
    }
}
