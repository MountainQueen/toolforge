using System.Text;
using DllDetective.Models;

namespace DllDetective.Analysis;

/// <summary>
/// Builds minimal, spec-compliant Windows PE32 / PE32+ binaries with real Import & Delay-Load tables.
/// Used for both the built-in `--demo` walkthrough and automated verification tests.
/// </summary>
public static class SyntheticPeBuilder
{
    public static byte[] BuildMinimalPe(
        PeArchitecture arch,
        bool isDll,
        IReadOnlyList<string>? standardImports = null,
        IReadOnlyList<string>? delayLoadImports = null)
    {
        bool is64 = arch is PeArchitecture.X64 or PeArchitecture.Arm64;
        ushort machine = arch switch
        {
            PeArchitecture.X86 => 0x014C,
            PeArchitecture.X64 => 0x8664,
            PeArchitecture.Arm64 => 0xAA64,
            _ => 0x8664
        };

        var stdList = standardImports ?? [];
        var delayList = delayLoadImports ?? [];

        const uint sectionRva = 0x2000;
        const uint sectionRawOffset = 0x0200;

        // Build .rdata section containing Import Descriptors, Delay-Load Descriptors, and ASCII DLL names
        using var secMs = new MemoryStream();
        using var secBw = new BinaryWriter(secMs, Encoding.ASCII, leaveOpen: true);

        uint importDirRva = 0;
        uint importDirSize = 0;
        uint delayDirRva = 0;
        uint delayDirSize = 0;

        // Reserve descriptor tables first, then strings + dummy thunks
        int stdDescBytes = stdList.Count > 0 ? (stdList.Count + 1) * 20 : 0;
        int delayDescBytes = delayList.Count > 0 ? (delayList.Count + 1) * 32 : 0;

        int stringsStart = stdDescBytes + delayDescBytes;
        var stdNameRvas = new List<uint>();
        var delayNameRvas = new List<uint>();
        var stringBytes = new List<byte>();

        uint currentStringRva = sectionRva + (uint)stringsStart;
        foreach (var dll in stdList)
        {
            stdNameRvas.Add(currentStringRva);
            var encoded = Encoding.ASCII.GetBytes(dll + "\0");
            stringBytes.AddRange(encoded);
            currentStringRva += (uint)encoded.Length;
        }

        foreach (var dll in delayList)
        {
            delayNameRvas.Add(currentStringRva);
            var encoded = Encoding.ASCII.GetBytes(dll + "\0");
            stringBytes.AddRange(encoded);
            currentStringRva += (uint)encoded.Length;
        }

        // Write standard import descriptors
        if (stdList.Count > 0)
        {
            importDirRva = sectionRva;
            importDirSize = (uint)stdDescBytes;
            for (int i = 0; i < stdList.Count; i++)
            {
                secBw.Write(0u);              // OriginalFirstThunk
                secBw.Write(0u);              // TimeDateStamp
                secBw.Write(0u);              // ForwarderChain
                secBw.Write(stdNameRvas[i]);  // Name RVA
                secBw.Write(0u);              // FirstThunk
            }
            secBw.Write(new byte[20]);        // Null terminator descriptor
        }

        // Write delay-load import descriptors (grAttrs = 1 => RVAs)
        if (delayList.Count > 0)
        {
            delayDirRva = sectionRva + (uint)stdDescBytes;
            delayDirSize = (uint)delayDescBytes;
            for (int i = 0; i < delayList.Count; i++)
            {
                secBw.Write(1u);                // grAttrs (1 = RVA-based)
                secBw.Write(delayNameRvas[i]);  // szName RVA
                secBw.Write(0u);                // phmod
                secBw.Write(0u);                // pIAT
                secBw.Write(0u);                // pINT
                secBw.Write(0u);                // pBoundIAT
                secBw.Write(0u);                // pUnloadIAT
                secBw.Write(0u);                // dwTimeStamp
            }
            secBw.Write(new byte[32]);          // Null terminator descriptor
        }

        secBw.Write(stringBytes.ToArray());
        // Pad section to 512-byte file alignment
        int rawSecSize = Math.Max(512, (((int)secMs.Length + 511) / 512) * 512);
        var sectionData = new byte[rawSecSize];
        Buffer.BlockCopy(secMs.ToArray(), 0, sectionData, 0, (int)secMs.Length);

        // Assemble PE headers (0x000..0x200)
        var header = new byte[sectionRawOffset];
        using var hdrMs = new MemoryStream(header);
        using var bw = new BinaryWriter(hdrMs, Encoding.ASCII, leaveOpen: true);

        // DOS Header
        bw.Write((ushort)0x5A4D); // "MZ"
        hdrMs.Position = 0x3C;
        bw.Write(0x80u);          // e_lfanew = 0x80

        // PE Signature
        hdrMs.Position = 0x80;
        bw.Write(0x00004550u);    // "PE\0\0"

        // COFF Header (20 bytes)
        ushort optSize = (ushort)(is64 ? 240 : 224);
        ushort characteristics = (ushort)(isDll ? 0x2022 : 0x0022);
        bw.Write(machine);
        bw.Write((ushort)1);       // NumberOfSections
        bw.Write(0u);              // TimeDateStamp
        bw.Write(0u);              // PointerToSymbolTable
        bw.Write(0u);              // NumberOfSymbols
        bw.Write(optSize);         // SizeOfOptionalHeader
        bw.Write(characteristics);

        long optStart = hdrMs.Position;
        bw.Write((ushort)(is64 ? 0x020B : 0x010B)); // Magic

        // ImageBase
        if (is64)
        {
            hdrMs.Position = optStart + 24;
            bw.Write(0x0000000140000000UL);
            hdrMs.Position = optStart + 108;
            bw.Write(16u); // NumberOfRvaAndSizes
        }
        else
        {
            hdrMs.Position = optStart + 28;
            bw.Write(0x00400000u);
            hdrMs.Position = optStart + 92;
            bw.Write(16u); // NumberOfRvaAndSizes
        }

        // Data Directories
        long dirStart = optStart + (is64 ? 112 : 96);
        // [1] Import Table
        hdrMs.Position = dirStart + 1 * 8;
        bw.Write(importDirRva);
        bw.Write(importDirSize);

        // [13] Delay Import Descriptor
        hdrMs.Position = dirStart + 13 * 8;
        bw.Write(delayDirRva);
        bw.Write(delayDirSize);

        // Section Header (40 bytes) right after Optional Header
        hdrMs.Position = optStart + optSize;
        bw.Write(Encoding.ASCII.GetBytes(".rdata\0\0"));
        bw.Write((uint)secMs.Length);   // VirtualSize
        bw.Write(sectionRva);           // VirtualAddress
        bw.Write((uint)rawSecSize);     // SizeOfRawData
        bw.Write(sectionRawOffset);     // PointerToRawData
        bw.Write(0u);
        bw.Write(0u);
        bw.Write((ushort)0);
        bw.Write((ushort)0);
        bw.Write(0x40000040u);          // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

        var full = new byte[header.Length + sectionData.Length];
        Buffer.BlockCopy(header, 0, full, 0, header.Length);
        Buffer.BlockCopy(sectionData, 0, full, header.Length, sectionData.Length);
        return full;
    }

    public static (string RootDir, string TargetExePath, string FakeSystem32Dir) CreateDemoWorkspace()
    {
        var root = Path.Combine(Path.GetTempPath(), $"dll-detective-demo-{Guid.NewGuid():N}");
        var appDir = Path.Combine(root, "app");
        var sys32Dir = Path.Combine(root, "System32");
        Directory.CreateDirectory(appDir);
        Directory.CreateDirectory(sys32Dir);

        // System32 DLLs
        File.WriteAllBytes(
            Path.Combine(sys32Dir, "KERNEL32.dll"),
            BuildMinimalPe(PeArchitecture.X64, isDll: true, standardImports: ["ntdll.dll"]));
        File.WriteAllBytes(
            Path.Combine(sys32Dir, "ntdll.dll"),
            BuildMinimalPe(PeArchitecture.X64, isDll: true));

        // App-local DLLs:
        // 1. Valid x64 app library importing KERNEL32.dll + missing-crypto.dll
        File.WriteAllBytes(
            Path.Combine(appDir, "core-engine.dll"),
            BuildMinimalPe(PeArchitecture.X64, isDll: true, standardImports: ["KERNEL32.dll", "missing-crypto.dll"]));

        // 2. Architecture mismatch: 32-bit DLL imported by 64-bit EXE!
        File.WriteAllBytes(
            Path.Combine(appDir, "legacy-plugin.dll"),
            BuildMinimalPe(PeArchitecture.X86, isDll: true));

        // 3. Unsigned local shadow copy of system DLL "version.dll" (side-loading / hijack risk!)
        File.WriteAllBytes(
            Path.Combine(appDir, "version.dll"),
            BuildMinimalPe(PeArchitecture.X64, isDll: true));

        // Main x64 Target EXE
        var exePath = Path.Combine(appDir, "DemoApp.exe");
        File.WriteAllBytes(
            exePath,
            BuildMinimalPe(
                PeArchitecture.X64,
                isDll: false,
                standardImports:
                [
                    "KERNEL32.dll",
                    "core-engine.dll",
                    "legacy-plugin.dll",
                    "version.dll",
                    "api-ms-win-crt-runtime-l1-1-0.dll"
                ],
                delayLoadImports:
                [
                    "optional-telemetry.dll"
                ]));

        return (root, exePath, sys32Dir);
    }
}
