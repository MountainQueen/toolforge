using System.Security.Cryptography;
using System.Text;
using DllDetective.Models;

namespace DllDetective.Analysis;

/// <summary>
/// Pure-C# binary parser for Windows PE32 / PE32+ executables and DLLs.
/// Extracts architecture, import table, delay-load import table, embedded Authenticode PKCS#7 blob, and SHA-256.
/// </summary>
public static class PeInspector
{
    private readonly record struct SectionHeader(uint VirtualAddress, uint VirtualSize, uint RawDataOffset, uint RawDataSize);

    public static PeMetadata? TryInspect(string filePath)
    {
        if (!File.Exists(filePath)) return null;

        byte[] data;
        try
        {
            data = File.ReadAllBytes(filePath);
        }
        catch
        {
            return null;
        }

        var sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var fileName = Path.GetFileName(filePath);

        if (data.Length < 64 || ReadU16(data, 0) != 0x5A4D) // "MZ"
        {
            return null;
        }

        var peOffset = (int)ReadU32(data, 0x3C);
        if (peOffset < 0 || peOffset + 24 > data.Length || ReadU32(data, peOffset) != 0x00004550) // "PE\0\0"
        {
            return null;
        }

        var coffOffset = peOffset + 4;
        var machine = ReadU16(data, coffOffset);
        var numSections = ReadU16(data, coffOffset + 2);
        var sizeOfOptionalHeader = ReadU16(data, coffOffset + 16);
        var characteristics = ReadU16(data, coffOffset + 18);

        var arch = machine switch
        {
            0x014C => PeArchitecture.X86,
            0x8664 => PeArchitecture.X64,
            0x01C0 or 0x01C4 => PeArchitecture.Arm,
            0xAA64 => PeArchitecture.Arm64,
            0x0200 => PeArchitecture.Itanium,
            _ => PeArchitecture.Unknown
        };
        var isDll = (characteristics & 0x2000) != 0;

        var optionalOffset = coffOffset + 20;
        if (optionalOffset + 2 > data.Length || sizeOfOptionalHeader < 2)
        {
            return new PeMetadata(filePath, fileName, arch, isDll, data.Length, sha256, [], false, null);
        }

        var optMagic = ReadU16(data, optionalOffset);
        var isPe32Plus = optMagic == 0x020B;
        if (optMagic != 0x010B && !isPe32Plus)
        {
            return new PeMetadata(filePath, fileName, arch, isDll, data.Length, sha256, [], false, null);
        }

        ulong imageBase = isPe32Plus
            ? (optionalOffset + 32 <= data.Length ? ReadU64(data, optionalOffset + 24) : 0)
            : (optionalOffset + 32 <= data.Length ? ReadU32(data, optionalOffset + 28) : 0);

        var dataDirStart = optionalOffset + (isPe32Plus ? 112 : 96);
        var numRvaOffset = optionalOffset + (isPe32Plus ? 108 : 92);
        var numDataDirs = numRvaOffset + 4 <= data.Length ? Math.Min(16, (int)ReadU32(data, numRvaOffset)) : 0;

        // Parse Section Headers
        var sections = new List<SectionHeader>(numSections);
        var sectionTableOffset = optionalOffset + sizeOfOptionalHeader;
        for (int i = 0; i < numSections; i++)
        {
            var off = sectionTableOffset + i * 40;
            if (off + 40 > data.Length) break;
            var virtualSize = ReadU32(data, off + 8);
            var virtualAddr = ReadU32(data, off + 12);
            var rawSize = ReadU32(data, off + 16);
            var rawPtr = ReadU32(data, off + 20);
            sections.Add(new SectionHeader(virtualAddr, virtualSize, rawPtr, rawSize));
        }

        var imports = new List<ImportEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Standard Import Directory (index 1)
        if (numDataDirs > 1 && dataDirStart + 16 <= data.Length)
        {
            var importRva = ReadU32(data, dataDirStart + 8);
            var importSize = ReadU32(data, dataDirStart + 12);
            if (importRva != 0 && importSize != 0)
            {
                ParseImportDirectory(data, sections, importRva, isPe32Plus, imports, seen);
            }
        }

        // 2. Delay-Load Import Directory (index 13)
        if (numDataDirs > 13 && dataDirStart + 14 * 8 <= data.Length)
        {
            var delayRva = ReadU32(data, dataDirStart + 13 * 8);
            var delaySize = ReadU32(data, dataDirStart + 13 * 8 + 4);
            if (delayRva != 0 && delaySize != 0)
            {
                ParseDelayImportDirectory(data, sections, delayRva, isPe32Plus, imageBase, imports, seen);
            }
        }

        // 3. Embedded Security / Authenticode Directory (index 4 - uses raw file offset per PE spec)
        bool hasSecDir = false;
        byte[]? authenticodeBlob = null;
        if (numDataDirs > 4 && dataDirStart + 5 * 8 <= data.Length)
        {
            var secFileOffset = (int)ReadU32(data, dataDirStart + 4 * 8);
            var secSize = (int)ReadU32(data, dataDirStart + 4 * 8 + 4);
            if (secFileOffset > 0 && secSize > 8 && secFileOffset + secSize <= data.Length)
            {
                hasSecDir = true;
                authenticodeBlob = ExtractPkcs7FromSecurityDirectory(data, secFileOffset, secSize);
            }
        }

        return new PeMetadata(
            filePath,
            fileName,
            arch,
            isDll,
            data.Length,
            sha256,
            imports,
            hasSecDir,
            authenticodeBlob
        );
    }

    private static void ParseImportDirectory(
        byte[] data,
        List<SectionHeader> sections,
        uint importRva,
        bool isPe32Plus,
        List<ImportEntry> imports,
        HashSet<string> seen)
    {
        var tableOff = RvaToOffset(sections, importRva);
        if (tableOff < 0) return;

        for (int off = tableOff; off + 20 <= data.Length; off += 20)
        {
            var origFirstThunk = ReadU32(data, off);
            var nameRva = ReadU32(data, off + 12);
            var firstThunk = ReadU32(data, off + 16);

            if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;
            if (nameRva == 0) continue;

            var nameOff = RvaToOffset(sections, nameRva);
            if (nameOff < 0) continue;

            var dllName = ReadAsciiZ(data, nameOff);
            if (string.IsNullOrWhiteSpace(dllName)) continue;

            var thunkRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
            var fnCount = CountThunks(data, sections, thunkRva, isPe32Plus);

            var key = $"std::{dllName}";
            if (seen.Add(key))
            {
                imports.Add(new ImportEntry(dllName, IsDelayLoad: false, FunctionCount: fnCount));
            }
        }
    }

    private static void ParseDelayImportDirectory(
        byte[] data,
        List<SectionHeader> sections,
        uint delayRva,
        bool isPe32Plus,
        ulong imageBase,
        List<ImportEntry> imports,
        HashSet<string> seen)
    {
        var tableOff = RvaToOffset(sections, delayRva);
        if (tableOff < 0) return;

        for (int off = tableOff; off + 32 <= data.Length; off += 32)
        {
            var attrs = ReadU32(data, off);
            var rawNamePtr = ReadU32(data, off + 4);
            var rawIntPtr = ReadU32(data, off + 16);
            if (rawNamePtr == 0 && rawIntPtr == 0) break;
            if (rawNamePtr == 0) continue;

            // attrs bit 0 == 1 means RVAs; bit 0 == 0 means legacy VAs (subtract ImageBase)
            uint nameRva = (attrs & 1) != 0 ? rawNamePtr : (uint)Math.Max(0, (long)rawNamePtr - (long)imageBase);
            uint intRva = (attrs & 1) != 0 ? rawIntPtr : (uint)Math.Max(0, (long)rawIntPtr - (long)imageBase);

            var nameOff = RvaToOffset(sections, nameRva);
            if (nameOff < 0) continue;

            var dllName = ReadAsciiZ(data, nameOff);
            if (string.IsNullOrWhiteSpace(dllName)) continue;

            var fnCount = CountThunks(data, sections, intRva, isPe32Plus);
            var key = $"delay::{dllName}";
            if (seen.Add(key))
            {
                imports.Add(new ImportEntry(dllName, IsDelayLoad: true, FunctionCount: fnCount));
            }
        }
    }

    private static int CountThunks(byte[] data, List<SectionHeader> sections, uint thunkRva, bool isPe32Plus)
    {
        if (thunkRva == 0) return 0;
        var off = RvaToOffset(sections, thunkRva);
        if (off < 0) return 0;

        int stride = isPe32Plus ? 8 : 4;
        int count = 0;
        const int maxSafety = 16384;
        while (off + stride <= data.Length && count < maxSafety)
        {
            ulong entry = isPe32Plus ? ReadU64(data, off) : ReadU32(data, off);
            if (entry == 0) break;
            count++;
            off += stride;
        }
        return count;
    }

    private static byte[]? ExtractPkcs7FromSecurityDirectory(byte[] data, int offset, int totalSize)
    {
        int cursor = offset;
        int end = offset + totalSize;
        while (cursor + 8 <= end)
        {
            var dwLength = (int)ReadU32(data, cursor);
            var wCertType = ReadU16(data, cursor + 6);
            if (dwLength <= 8 || cursor + dwLength > end) break;

            // WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
            if (wCertType == 0x0002)
            {
                int blobLen = dwLength - 8;
                var blob = new byte[blobLen];
                Buffer.BlockCopy(data, cursor + 8, blob, 0, blobLen);
                return blob;
            }

            // 8-byte aligned next WIN_CERTIFICATE entry
            int aligned = (dwLength + 7) & ~7;
            cursor += aligned;
        }
        return null;
    }

    private static int RvaToOffset(List<SectionHeader> sections, uint rva)
    {
        foreach (var sec in sections)
        {
            uint span = Math.Max(sec.VirtualSize, sec.RawDataSize);
            if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + span)
            {
                return (int)(sec.RawDataOffset + (rva - sec.VirtualAddress));
            }
        }
        return -1;
    }

    private static string ReadAsciiZ(byte[] data, int offset, int maxLen = 260)
    {
        if (offset < 0 || offset >= data.Length) return string.Empty;
        int end = offset;
        int limit = Math.Min(data.Length, offset + maxLen);
        while (end < limit && data[end] != 0) end++;
        return Encoding.ASCII.GetString(data, offset, end - offset);
    }

    private static ushort ReadU16(byte[] data, int offset) =>
        (ushort)(data[offset] | (data[offset + 1] << 8));

    private static uint ReadU32(byte[] data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));

    private static ulong ReadU64(byte[] data, int offset) =>
        ReadU32(data, offset) | ((ulong)ReadU32(data, offset + 4) << 32);
}
