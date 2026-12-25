using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using DllDetective.Models;
using DllDetective.Native;

namespace DllDetective.Analysis;

public sealed record LiveModuleEntry(string ModuleName, string FullPath, uint SizeBytes);

/// <summary>
/// Inspects DLLs actually loaded into a running Windows process using WinAPI
/// (CreateToolhelp32Snapshot + Module32FirstW/Module32NextW with EnumProcessModulesEx fallback).
/// </summary>
public static class ProcessInspector
{
    public static int ResolveProcessIdByName(string processName)
    {
        var clean = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? processName[..^4]
            : processName;

        var matches = Process.GetProcessesByName(clean);
        if (matches.Length == 0)
        {
            throw new InvalidOperationException($"No running process found matching '{processName}'.");
        }

        return matches[0].Id;
    }

    public static IReadOnlyList<LiveModuleEntry> EnumerateLoadedModules(int pid)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Live process DLL enumeration via WinAPI (CreateToolhelp32Snapshot / EnumProcessModulesEx) requires Windows. " +
                "On Linux/macOS, pass a PE file path (e.g. `dll-detective ./app.exe`) or run `--demo` for static PE inspection."
            );
        }

        var modules = EnumerateViaToolhelp32(pid);
        if (modules.Count > 0) return modules;

        return EnumerateViaPsapi(pid);
    }

    [SupportedOSPlatform("windows")]
    private static List<LiveModuleEntry> EnumerateViaToolhelp32(int pid)
    {
        var list = new List<LiveModuleEntry>();
        IntPtr snapshot = WinApi.CreateToolhelp32Snapshot(
            WinApi.TH32CS_SNAPMODULE | WinApi.TH32CS_SNAPMODULE32,
            (uint)pid);

        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
        {
            return list;
        }

        try
        {
            var entry = new WinApi.MODULEENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<WinApi.MODULEENTRY32W>()
            };

            if (WinApi.Module32FirstW(snapshot, ref entry))
            {
                do
                {
                    if (!string.IsNullOrWhiteSpace(entry.szExePath))
                    {
                        list.Add(new LiveModuleEntry(entry.szModule, entry.szExePath, entry.modBaseSize));
                    }
                } while (WinApi.Module32NextW(snapshot, ref entry));
            }
        }
        finally
        {
            WinApi.CloseHandle(snapshot);
        }

        return list;
    }

    [SupportedOSPlatform("windows")]
    private static List<LiveModuleEntry> EnumerateViaPsapi(int pid)
    {
        var list = new List<LiveModuleEntry>();
        IntPtr hProc = WinApi.OpenProcess(
            WinApi.PROCESS_QUERY_INFORMATION | WinApi.PROCESS_VM_READ,
            false,
            (uint)pid);

        if (hProc == IntPtr.Zero)
        {
            throw new UnauthorizedAccessException(
                $"Unable to open process PID {pid} via OpenProcess (Win32 error {Marshal.GetLastWin32Error()}). Try running as Administrator."
            );
        }

        try
        {
            var handles = new IntPtr[1024];
            if (WinApi.EnumProcessModulesEx(hProc, handles, (uint)(handles.Length * IntPtr.Size), out uint needed, WinApi.LIST_MODULES_ALL))
            {
                int count = (int)Math.Min(handles.Length, needed / IntPtr.Size);
                var sb = new StringBuilder(WinApi.MAX_PATH * 2);
                for (int i = 0; i < count; i++)
                {
                    sb.Clear();
                    if (WinApi.GetModuleFileNameExW(hProc, handles[i], sb, (uint)sb.Capacity) > 0)
                    {
                        var path = sb.ToString();
                        list.Add(new LiveModuleEntry(Path.GetFileName(path), path, 0));
                    }
                }
            }
        }
        finally
        {
            WinApi.CloseHandle(hProc);
        }

        return list;
    }
}
