using System.Text;
using StartupMap.Core.Analysis;
using StartupMap.Core.Models;

namespace StartupMap.Core.Collectors;

/// <summary>
/// Parses CSV output from `schtasks /query /fo CSV /v` into StartupEntry records.
/// </summary>
public static class SchtasksCsvParser
{
    public static List<StartupEntry> Parse(string csvText)
    {
        var results = new List<StartupEntry>();
        if (string.IsNullOrWhiteSpace(csvText)) return results;

        var rows = ParseCsvRows(csvText);
        if (rows.Count < 2) return results;

        var header = rows[0];
        int idxTaskName = FindColumn(header, "TaskName");
        int idxStatus = FindColumn(header, "Status");
        int idxTaskToRun = FindColumn(header, "Task To Run");
        int idxSchedule = FindColumn(header, "Schedule Type");
        int idxAuthor = FindColumn(header, "Author");

        if (idxTaskName < 0 || idxTaskToRun < 0) return results;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 1; i < rows.Count; i++)
        {
            var row = rows[i];
            if (row.Count <= Math.Max(idxTaskName, idxTaskToRun)) continue;

            var name = row[idxTaskName].Trim();
            var cmd = row[idxTaskToRun].Trim();
            if (string.IsNullOrWhiteSpace(name) ||
                name.Equals("TaskName", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(cmd) ||
                cmd.Equals("COM handler", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var status = idxStatus >= 0 && idxStatus < row.Count ? row[idxStatus].Trim() : "Ready";
            var schedule = idxSchedule >= 0 && idxSchedule < row.Count ? row[idxSchedule].Trim() : string.Empty;
            var author = idxAuthor >= 0 && idxAuthor < row.Count ? row[idxAuthor].Trim() : string.Empty;

            bool isStartupTrigger =
                schedule.Contains("Logon", StringComparison.OrdinalIgnoreCase) ||
                schedule.Contains("Startup", StringComparison.OrdinalIgnoreCase) ||
                schedule.Contains("Boot", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrEmpty(schedule);

            if (!isStartupTrigger) continue;

            var id = $"TASK::{name}";
            if (!seen.Add(id)) continue;

            bool enabled = !status.Equals("Disabled", StringComparison.OrdinalIgnoreCase);
            var (risk, reason) = StartupRiskAnalyzer.Evaluate(cmd, StartupMechanism.ScheduledTask);
            var detail = string.IsNullOrWhiteSpace(author)
                ? $"Trigger: {schedule} ({status})"
                : $"Trigger: {schedule} | Author: {author} ({status})";

            results.Add(new StartupEntry(
                Id: id,
                Mechanism: StartupMechanism.ScheduledTask,
                Scope: name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)
                    ? StartupScope.LocalMachine
                    : StartupScope.CurrentUser,
                Name: name.TrimStart('\\'),
                Command: cmd,
                Location: $"Task Scheduler ({name})",
                Enabled: enabled,
                Detail: detail,
                Risk: risk,
                RiskReason: reason
            ));
        }

        return results;
    }

    private static int FindColumn(List<string> headers, string expected)
    {
        for (int i = 0; i < headers.Count; i++)
        {
            if (headers[i].Trim().Equals(expected, StringComparison.OrdinalIgnoreCase))
                return i;
        }
        return -1;
    }

    private static List<List<string>> ParseCsvRows(string text)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        field.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    field.Append(c);
                }
            }
            else
            {
                if (c == '"')
                {
                    inQuotes = true;
                }
                else if (c == ',')
                {
                    row.Add(field.ToString());
                    field.Clear();
                }
                else if (c == '\r')
                {
                    // skip CR
                }
                else if (c == '\n')
                {
                    row.Add(field.ToString());
                    field.Clear();
                    if (row.Count > 1 || !string.IsNullOrWhiteSpace(row[0]))
                    {
                        rows.Add(row);
                    }
                    row = [];
                }
                else
                {
                    field.Append(c);
                }
            }
        }

        if (field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString());
            rows.Add(row);
        }

        return rows;
    }
}
