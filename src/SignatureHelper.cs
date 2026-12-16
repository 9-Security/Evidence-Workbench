using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect
{
    public static class SignatureHelper
    {
        public static string GetSignatureStatus(string filePath, out string signer)
        {
            signer = "";
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return "Missing";

            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(filePath);
                if (cert != null)
                {
                    X509Certificate2 cert2 = new X509Certificate2(cert);
                    signer = cert2.Subject;
                }
            }
            catch
            {
                return "Unsigned";
            }

            if (string.IsNullOrEmpty(signer)) return "Unsigned";

            WinVerifyTrustResult result = WinVerifyTrust(filePath, WTD_REVOKE_NONE, EvidenceSignatureFlags(false));
            if (result == WinVerifyTrustResult.Success) return "Signed-Trusted";

            return "Signed-Untrusted(0x" + ((uint)result).ToString("X") + ")";
        }

        internal static string GetModuleSignatureStatus(string path, SafeFileHandle handle, out string signer)
        {
            signer = "";
            if (handle == null || handle.IsInvalid || handle.IsClosed) return "Unreadable";
            List<X509Certificate2> chain;
            uint result = VerifyWithChain(path, handle, WTD_REVOKE_NONE, EvidenceSignatureFlags(true), out chain, true);
            try { if (chain.Count > 0) signer = chain[0].Subject; }
            finally { foreach (var cert in chain) cert.Reset(); }
            return ModuleSignatureStatus(result);
        }

        internal static string ModuleSignatureStatus(uint result)
        {
            return result == 0 ? "Signed-Trusted" : (result == 0x800B0100 || result == 0x800B0003) ? "Unsigned" : "Signed-Untrusted(0x" + result.ToString("X") + ")";
        }

        internal static uint EvidenceSignatureFlags(bool moduleOnly) { return WTD_REVOCATION_CHECK_NONE | (moduleOnly ? WTD_CACHE_ONLY_URL_RETRIEVAL : 0); }

        // WinVerifyTrust revocation settings used only when deciding whether to load code.
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_REVOKE_WHOLECHAIN = 1;
        private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
        private const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

        // Revocation outcomes. Revoked is a hard failure; the others mean "status unknown".
        internal const uint CRYPT_E_REVOKED = 0x80092010;
        internal const uint CRYPT_E_NO_REVOCATION_CHECK = 0x80092012;
        internal const uint CRYPT_E_REVOCATION_OFFLINE = 0x80092013;
        internal const uint CERT_E_REVOCATION_FAILURE = 0x800B010E;

        /// <summary>Outcome of <see cref="VerifyForCodeLoad"/>.</summary>
        internal sealed class CodeLoadSignature
        {
            internal bool Trusted;
            /// <summary>True when the chain is trusted but revocation could not be determined from cached data.</summary>
            internal bool RevocationUnknown;
            /// <summary>Certificates of the chain WinVerifyTrust validated: [0] is the signer, the last is the root.</summary>
            internal List<X509Certificate2> Chain = new List<X509Certificate2>();
            internal string Detail = "";

            internal X509Certificate2 Signer { get { return Chain.Count > 0 ? Chain[0] : null; } }
            internal X509Certificate2 Root { get { return Chain.Count > 0 ? Chain[Chain.Count - 1] : null; } }
        }

        /// <summary>
        /// Authenticode check for a module the process is about to load. Unlike <see cref="GetSignatureStatus"/>
        /// (used for evidence, where it must not cause network traffic on the examined host), this checks
        /// revocation for the whole chain except the root, using cached CRL/OCSP data only: no network.
        /// A revoked certificate fails. When the cached data cannot settle revocation, the signature is accepted
        /// if it is otherwise valid, with <see cref="CodeLoadSignature.RevocationUnknown"/> set (soft-fail).
        /// The signer certificate and chain are read from the same WinVerifyTrust run that validated them, and
        /// when <paramref name="heldHandle"/> is given the signature is verified through that handle. This ties the
        /// signature check to the locked file; the caller still loads the module by path.
        /// </summary>
        internal static CodeLoadSignature VerifyForCodeLoad(string filePath, SafeFileHandle heldHandle = null)
        {
            var outcome = new CodeLoadSignature();
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                outcome.Detail = "missing";
                return outcome;
            }
            List<X509Certificate2> chain;
            uint withRevocation = VerifyWithChain(filePath, heldHandle, WTD_REVOKE_WHOLECHAIN,
                WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL, out chain);
            if (withRevocation == 0)
                return Accept(outcome, chain, false, "");
            if (!IsRevocationUnknown(withRevocation))
            {
                outcome.Detail = withRevocation == CRYPT_E_REVOKED
                    ? "signing certificate is revoked"
                    : "signature not trusted (0x" + withRevocation.ToString("X") + ")";
                return outcome;
            }
            // Soft-fail: revocation status unknown from cache. Accept only if the signature is otherwise valid.
            uint withoutRevocation = VerifyWithChain(filePath, heldHandle, WTD_REVOKE_NONE,
                WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL, out chain);
            if (withoutRevocation == 0)
                return Accept(outcome, chain, true,
                    "revocation status unknown from cached data (0x" + withRevocation.ToString("X") + ")");
            outcome.Detail = "signature not trusted (0x" + withoutRevocation.ToString("X") + ")";
            return outcome;
        }

        private static CodeLoadSignature Accept(CodeLoadSignature outcome, List<X509Certificate2> chain, bool revocationUnknown, string detail)
        {
            if (chain == null || chain.Count == 0)
            {
                outcome.Detail = "signature trusted but the signer chain could not be read";
                return outcome;
            }
            outcome.Trusted = true;
            outcome.RevocationUnknown = revocationUnknown;
            outcome.Chain = chain;
            outcome.Detail = detail;
            return outcome;
        }

        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;

        /// <summary>Runs WinVerifyTrust and, on success, copies the signer chain out of the provider state.</summary>
        private static uint VerifyWithChain(string filePath, SafeFileHandle heldHandle, uint revocationChecks, uint provFlags,
            out List<X509Certificate2> chain, bool includeUntrusted = false)
        {
            chain = new List<X509Certificate2>();
            bool handleRefAdded = false;
            try
            {
                if (heldHandle != null && !heldHandle.IsInvalid && !heldHandle.IsClosed)
                    heldHandle.DangerousAddRef(ref handleRefAdded);
                return VerifyWithChainCore(filePath, handleRefAdded ? heldHandle.DangerousGetHandle() : IntPtr.Zero,
                    revocationChecks, provFlags, out chain, includeUntrusted);
            }
            finally
            {
                if (handleRefAdded) heldHandle.DangerousRelease();
            }
        }

        private static uint VerifyWithChainCore(string filePath, IntPtr hFile, uint revocationChecks, uint provFlags,
            out List<X509Certificate2> chain, bool includeUntrusted = false)
        {
            chain = new List<X509Certificate2>();
            var fileInfo = new WINTRUST_FILE_INFO_NATIVE
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO_NATIVE)),
                pcwszFilePath = filePath,
                hFile = hFile,
                pgKnownSubject = IntPtr.Zero
            };
            IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO_NATIVE)));
            Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            var data = new WINTRUST_DATA_NATIVE
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA_NATIVE)),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = revocationChecks,
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = provFlags
            };
            bool fileInfoMarshaled = false;
            try
            {
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
                fileInfoMarshaled = true;
                data.pFile = fileInfoPtr;
                uint result = WinVerifyTrustNative(IntPtr.Zero, ref action, ref data);
                try
                {
                    if (result == 0 || includeUntrusted)
                        chain = ReadSignerChain(data.hWVTStateData);
                }
                finally
                {
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrustNative(IntPtr.Zero, ref action, ref data);
                }
                return result;
            }
            finally
            {
                if (fileInfoMarshaled) Marshal.DestroyStructure(fileInfoPtr, typeof(WINTRUST_FILE_INFO_NATIVE));
                Marshal.FreeHGlobal(fileInfoPtr);
            }
        }

        private static List<X509Certificate2> ReadSignerChain(IntPtr stateData)
        {
            var chain = new List<X509Certificate2>();
            if (stateData == IntPtr.Zero) return chain;
            IntPtr provData = WTHelperProvDataFromStateData(stateData);
            if (provData == IntPtr.Zero) return chain;
            IntPtr signer = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (signer == IntPtr.Zero) return chain;
            // CRYPT_PROVIDER_SGNR: DWORD cbStruct; FILETIME sftVerifyAsOf; DWORD csCertChain; ...
            uint count = (uint)Marshal.ReadInt32(signer, 12);
            for (uint i = 0; i < count && i < 16; i++)
            {
                IntPtr provCert = WTHelperGetProvCertFromChain(signer, i);
                if (provCert == IntPtr.Zero) break;
                // CRYPT_PROVIDER_CERT: DWORD cbStruct; PCCERT_CONTEXT pCert; ... (pointer aligned to its size)
                IntPtr certContext = Marshal.ReadIntPtr(provCert, IntPtr.Size);
                if (certContext == IntPtr.Zero) break;
                chain.Add(new X509Certificate2(certContext)); // duplicates the context; safe after CLOSE
            }
            return chain;
        }

        [DllImport("wintrust.dll", EntryPoint = "WinVerifyTrust", SetLastError = true)]
        private static extern uint WinVerifyTrustNative(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA_NATIVE pWVTData);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner,
            [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner, uint idxCounterSigner);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO_NATIVE
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        /// <summary>WINTRUST_DATA through dwUIContext, exactly as declared in wintrust.h (no extra fields).</summary>
        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA_NATIVE
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }

        /// <summary>True for WinVerifyTrust results that mean revocation could not be determined (not "revoked").</summary>
        internal static bool IsRevocationUnknown(uint result)
        {
            return result == CRYPT_E_NO_REVOCATION_CHECK
                || result == CRYPT_E_REVOCATION_OFFLINE
                || result == CERT_E_REVOCATION_FAILURE;
        }

        private static WinVerifyTrustResult WinVerifyTrust(string fileName)
        {
            return WinVerifyTrust(fileName, WTD_REVOKE_NONE, WTD_REVOCATION_CHECK_NONE);
        }

        private static WinVerifyTrustResult WinVerifyTrust(string fileName, uint revocationChecks, uint provFlags)
        {
            Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO(fileName);
            WINTRUST_DATA data = new WINTRUST_DATA(fileInfo);
            data.fdwRevocationChecks = revocationChecks;
            data.dwProvFlags = provFlags;

            WinVerifyTrustResult result = WinVerifyTrust(IntPtr.Zero, action, data);
            data.Dispose();
            return result;
        }

        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern WinVerifyTrustResult WinVerifyTrust(
            IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
            WINTRUST_DATA pWVTData);

        private enum WinVerifyTrustResult : uint
        {
            Success = 0,
            SubjectNotTrusted = 0x800B0004,
            SubjectNotSigned = 0x800B0100,
            BadDigest = 0x80096010,
            UnknownProvider = 0x800B0001,
            ActionUnknown = 0x800B0002
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private class WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;

            public WINTRUST_FILE_INFO(string filePath)
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                pcwszFilePath = filePath;
                hFile = IntPtr.Zero;
                pgKnownSubject = IntPtr.Zero;
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private class WINTRUST_DATA : IDisposable
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;

            private IntPtr fileInfoPtr;

            public WINTRUST_DATA(WINTRUST_FILE_INFO fileInfo)
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                pPolicyCallbackData = IntPtr.Zero;
                pSIPClientData = IntPtr.Zero;
                dwUIChoice = 2; // WTD_UI_NONE
                fdwRevocationChecks = 0; // WTD_REVOKE_NONE
                dwUnionChoice = 1; // WTD_CHOICE_FILE
                dwStateAction = 0; // WTD_STATEACTION_IGNORE
                hWVTStateData = IntPtr.Zero;
                pwszURLReference = null;
                dwProvFlags = 0x00000010; // WTD_REVOCATION_CHECK_NONE
                dwUIContext = 0;

                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
                pFile = fileInfoPtr;
            }

            public void Dispose()
            {
                if (fileInfoPtr != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(fileInfoPtr);
                    fileInfoPtr = IntPtr.Zero;
                }
            }
        }
    }
}
