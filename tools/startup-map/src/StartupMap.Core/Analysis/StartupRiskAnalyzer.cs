using System.Text.RegularExpressions;
using StartupMap.Core.Models;

namespace StartupMap.Core.Analysis;

/// <summary>
/// Evaluates startup commands for common suspicious persistence patterns
/// (encoded PowerShell, Temp/Downloads execution, LOLBins like mshta/wscript/rundll32).
/// </summary>
public static partial class StartupRiskAnalyzer
{
    [GeneratedRegex(@"(?i)(powershell|pwsh).*(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{16,}|downloadstring|iex\s)", RegexOptions.Compiled)]
    private static partial Regex EncodedPowerShellRegex();

    [GeneratedRegex(@"(?i)(\\temp\\|\\tmp\\|\\downloads\\|\\appdata\\local\\temp\\|%temp%|\\users\\public\\)", RegexOptions.Compiled)]
    private static partial Regex SuspiciousPathRegex();

    [GeneratedRegex(@"(?i)\b(mshta\.exe|mshta|wscript\.exe|cscript\.exe|regsvr32\.exe|certutil\.exe)\b", RegexOptions.Compiled)]
    private static partial Regex LolBinRegex();

    [GeneratedRegex(@"(?i)\b(cmd\.exe|cmd)\s+/[ck]\b", RegexOptions.Compiled)]
    private static partial Regex ShellCommandRegex();

    public static (RiskLevel Level, string? Reason) Evaluate(string command, StartupMechanism mechanism)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return (RiskLevel.Normal, null);
        }

        if (EncodedPowerShellRegex().IsMatch(command))
        {
            return (RiskLevel.Suspicious, "Encoded or download-execute PowerShell invocation in startup entry.");
        }

        if (LolBinRegex().IsMatch(command))
        {
            return (RiskLevel.Suspicious, "Uses script host or living-off-the-land binary (mshta/wscript/cscript/regsvr32/certutil).");
        }

        if (SuspiciousPathRegex().IsMatch(command))
        {
            return (RiskLevel.Suspicious, "Executes from temporary, Public, or Downloads directory.");
        }

        if (ShellCommandRegex().IsMatch(command))
        {
            return (RiskLevel.Watch, "Launches via cmd.exe shell command wrapper — verify legitimacy.");
        }

        if (mechanism == StartupMechanism.RegistryRunOnce)
        {
            return (RiskLevel.Watch, "RunOnce key executes automatically on next logon.");
        }

        return (RiskLevel.Normal, null);
    }
}
