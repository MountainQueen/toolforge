using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using DllDetective.Models;
using DllDetective.Native;

namespace DllDetective.Analysis;

/// <summary>
/// Verifies PE digital signatures using WinAPI WinVerifyTrust on Windows, plus
/// embedded Authenticode PKCS#7 certificate extraction via SignedCms cross-platform.
/// </summary>
public static class SignatureVerifier
{
    public static SignatureInfo NotApplicable(string reason = "Not applicable") =>
        new(SignatureStatus.NotApplicable, reason, null, null, null, null, null, false, null);

    public static SignatureInfo Verify(string filePath, PeMetadata? metadata = null)
    {
        if (!File.Exists(filePath))
        {
            return NotApplicable("File missing");
        }

        metadata ??= PeInspector.TryInspect(filePath);

        string? subject = null;
        string? issuer = null;
        string? thumbprint = null;
        DateTimeOffset? notBefore = null;
        DateTimeOffset? notAfter = null;
        bool cmsParsed = false;
        bool cmsCryptoValid = false;

        if (metadata?.RawAuthenticodeBlob is { Length: > 0 } blob)
        {
            try
            {
                var cms = new SignedCms();
                cms.Decode(blob);
                cmsParsed = true;

                var cert = cms.SignerInfos.Count > 0 ? cms.SignerInfos[0].Certificate : null;
                cert ??= cms.Certificates.Count > 0 ? cms.Certificates[0] : null;

                if (cert is not null)
                {
                    subject = ExtractCommonName(cert.Subject);
                    issuer = ExtractCommonName(cert.Issuer);
                    thumbprint = cert.Thumbprint;
                    notBefore = cert.NotBefore.ToUniversalTime();
                    notAfter = cert.NotAfter.ToUniversalTime();
                }

                try
                {
                    cms.CheckSignature(verifySignatureOnly: true);
                    cmsCryptoValid = true;
                }
                catch
                {
                    cmsCryptoValid = false;
                }
            }
            catch
            {
                cmsParsed = false;
            }
        }

        // On Windows: perform authoritative OS-level trust check (supports both embedded AND catalog-signed Windows DLLs!)
        if (OperatingSystem.IsWindows())
        {
            return VerifyWithWinTrust(filePath, subject, issuer, thumbprint, notBefore, notAfter);
        }

        // Non-Windows static Authenticode analysis from PE Security Directory
        if (!cmsParsed)
        {
            return new SignatureInfo(
                SignatureStatus.Unsigned,
                "No embedded Authenticode signature",
                null,
                null,
                null,
                null,
                null,
                VerifiedWithWinApi: false,
                WinVerifyTrustCode: null
            );
        }

        if (!cmsCryptoValid)
        {
            return new SignatureInfo(
                SignatureStatus.InvalidSignature,
                "Embedded PKCS#7 signature failed cryptographic check",
                subject,
                issuer,
                thumbprint,
                notBefore,
                notAfter,
                VerifiedWithWinApi: false,
                WinVerifyTrustCode: null
            );
        }

        if (notAfter.HasValue && notAfter.Value < DateTimeOffset.UtcNow)
        {
            return new SignatureInfo(
                SignatureStatus.Expired,
                $"Embedded signature expired ({notAfter.Value:yyyy-MM-dd})",
                subject,
                issuer,
                thumbprint,
                notBefore,
                notAfter,
                VerifiedWithWinApi: false,
                WinVerifyTrustCode: null
            );
        }

        return new SignatureInfo(
            SignatureStatus.ValidEmbeddedUnverifiedOs,
            $"Embedded Authenticode present ({subject ?? "Unknown signer"}; run on Windows for full WinVerifyTrust chain check)",
            subject,
            issuer,
            thumbprint,
            notBefore,
            notAfter,
            VerifiedWithWinApi: false,
            WinVerifyTrustCode: null
        );
    }

    [SupportedOSPlatform("windows")]
    private static SignatureInfo VerifyWithWinTrust(
        string filePath,
        string? subject,
        string? issuer,
        string? thumbprint,
        DateTimeOffset? notBefore,
        DateTimeOffset? notAfter)
    {
        var fileInfo = new WinApi.WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WinApi.WINTRUST_FILE_INFO>(),
            pcwszFilePath = filePath,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };

        var fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinApi.WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = new WinApi.WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WinApi.WINTRUST_DATA>(),
                dwUIChoice = WinApi.WTD_UI_NONE,
                fdwRevocationChecks = WinApi.WTD_REVOKE_NONE,
                dwUnionChoice = WinApi.WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WinApi.WTD_STATEACTION_VERIFY,
                dwProvFlags = WinApi.WTD_SAFER_FLAG
            };

            uint result = WinApi.WinVerifyTrust(IntPtr.Zero, WinApi.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

            // Always close state handle to avoid memory leak
            data.dwStateAction = WinApi.WTD_STATEACTION_CLOSE;
            _ = WinApi.WinVerifyTrust(IntPtr.Zero, WinApi.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

            // Try to enrich signer info from X509Certificate2.CreateFromSignedFile if PKCS#7 wasn't embedded
            if (subject is null && result == 0)
            {
                try
                {
#pragma warning disable SYSLIB0057
                    using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
#pragma warning restore SYSLIB0057
                    subject = ExtractCommonName(cert.Subject);
                    issuer = ExtractCommonName(cert.Issuer);
                    thumbprint = cert.Thumbprint;
                    notBefore = cert.NotBefore.ToUniversalTime();
                    notAfter = cert.NotAfter.ToUniversalTime();
                }
                catch
                {
                    // Catalog-signed Windows binary without embedded cert
                }
            }

            var (status, summary) = result switch
            {
                0 => (SignatureStatus.ValidTrusted,
                    subject is not null ? $"Trusted Authenticode ({subject})" : "Trusted (WinVerifyTrust / Windows Catalog)"),
                WinApi.TRUST_E_NOSIGNATURE => (SignatureStatus.Unsigned, "Unsigned (no Authenticode or catalog signature)"),
                WinApi.CERT_E_EXPIRED => (SignatureStatus.Expired, "Certificate expired"),
                WinApi.CERT_E_UNTRUSTEDROOT => (SignatureStatus.UntrustedRoot, "Signed, but root certificate is untrusted"),
                WinApi.TRUST_E_BAD_DIGEST => (SignatureStatus.InvalidSignature, "INVALID — file digest mismatch (possibly tampered)"),
                WinApi.TRUST_E_EXPLICIT_DISTRUST or WinApi.TRUST_E_SUBJECT_NOT_TRUSTED =>
                    (SignatureStatus.InvalidSignature, "Signature explicitly distrusted"),
                _ => (SignatureStatus.InvalidSignature, $"WinVerifyTrust failed (0x{result:X8})")
            };

            return new SignatureInfo(
                status,
                summary,
                subject,
                issuer,
                thumbprint,
                notBefore,
                notAfter,
                VerifiedWithWinApi: true,
                WinVerifyTrustCode: result
            );
        }
        finally
        {
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    private static string ExtractCommonName(string distinguishedName)
    {
        foreach (var part in distinguishedName.Split(',', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return part[3..].Trim('"');
            }
        }
        return distinguishedName;
    }
}
