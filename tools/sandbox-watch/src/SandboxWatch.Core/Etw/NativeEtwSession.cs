using System.Diagnostics.Tracing;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SandboxWatch.Core.Models;

namespace SandboxWatch.Core.Etw;

/// <summary>
/// WinAPI ETW (Event Tracing for Windows) provider definitions & advapi32.dll P/Invoke hooks
/// for kernel Process, File, and Network trace sessions on elevated Windows hosts.
/// </summary>
[SupportedOSPlatform("windows")]
public static class NativeEtwApi
{
    public static readonly Guid MicrosoftWindowsKernelProcess = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    public static readonly Guid MicrosoftWindowsKernelFile = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    public static readonly Guid MicrosoftWindowsKernelNetwork = new("7DD42A49-5329-4832-8DFD-43D979153A88");

    public const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
    public const uint EVENT_TRACE_CONTROL_STOP = 1;
    public const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
    public const byte TRACE_LEVEL_INFORMATION = 4;

    [StructLayout(LayoutKind.Sequential)]
    public struct WNODE_HEADER
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct EVENT_TRACE_PROPERTIES
    {
        public WNODE_HEADER Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint StartTraceW(
        out ulong traceHandle,
        string instanceName,
        IntPtr properties);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint ControlTraceW(
        ulong traceHandle,
        string? instanceName,
        IntPtr properties,
        uint controlCode);

    [DllImport("advapi32.dll")]
    public static extern uint EnableTraceEx2(
        ulong traceHandle,
        ref Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        IntPtr enableParameters);

    /// <summary>
    /// Attempts to start a real-time ETW trace session on Windows (requires Administrator privileges).
    /// Returns the session handle if active, or 0 if running unprivileged.
    /// </summary>
    public static ulong TryStartKernelSession(string sessionName)
    {
        int structSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>();
        int nameBytes = (sessionName.Length + 1) * 2;
        int totalSize = structSize + nameBytes + 64;
        IntPtr buf = Marshal.AllocHGlobal(totalSize);
        try
        {
            for (int i = 0; i < totalSize; i++) Marshal.WriteByte(buf, i, 0);
            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER
                {
                    BufferSize = (uint)totalSize,
                    Flags = 0x00020000, // WNODE_FLAG_TRACED_GUID
                    ClientContext = 1
                },
                LogFileMode = EVENT_TRACE_REAL_TIME_MODE,
                LoggerNameOffset = (uint)structSize
            };
            Marshal.StructureToPtr(props, buf, false);

            uint status = StartTraceW(out ulong handle, sessionName, buf);
            if (status != 0) return 0;

            Guid procGuid = MicrosoftWindowsKernelProcess;
            _ = EnableTraceEx2(handle, ref procGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0x10, 0, 0, IntPtr.Zero);
            return handle;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    public static void StopSession(ulong handle, string sessionName)
    {
        if (handle == 0) return;
        int structSize = Marshal.SizeOf<EVENT_TRACE_PROPERTIES>();
        int totalSize = structSize + (sessionName.Length + 1) * 2 + 64;
        IntPtr buf = Marshal.AllocHGlobal(totalSize);
        try
        {
            for (int i = 0; i < totalSize; i++) Marshal.WriteByte(buf, i, 0);
            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER { BufferSize = (uint)totalSize, Flags = 0x00020000 },
                LoggerNameOffset = (uint)structSize
            };
            Marshal.StructureToPtr(props, buf, false);
            _ = ControlTraceW(handle, sessionName, buf, EVENT_TRACE_CONTROL_STOP);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }
}

/// <summary>
/// Cross-platform .NET EventSource / ETW EventListener capturing runtime HTTP/Socket/DNS events.
/// </summary>
public sealed class RuntimeEtwListener : EventListener
{
    private readonly Action<TelemetryEvent> _sink;

    public RuntimeEtwListener(Action<TelemetryEvent> sink)
    {
        _sink = sink;
    }

    protected override void OnEventSourceCreated(EventSource eventSource)
    {
        if (eventSource.Name is "System.Net.Sockets" or "System.Net.NameResolution" or "System.Net.Http")
        {
            EnableEvents(eventSource, EventLevel.Informational);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs eventData)
    {
        var payload = eventData.Payload is not null ? string.Join(", ", eventData.Payload) : string.Empty;
        _sink(new TelemetryEvent(
            DateTimeOffset.UtcNow,
            TelemetryEventKind.EtwProviderEvent,
            eventData.EventSource.Name,
            eventData.EventName ?? "Event",
            payload));
    }
}
