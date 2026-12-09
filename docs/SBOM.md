# 9SEC Evidence Workbench — Software Bill of Materials (SBOM) & Dependency Governance

This document declares everything 9SEC Evidence Workbench is built from and depends on at runtime, for
dependency governance and court-admissibility. It is maintained by hand; the authoritative
build-input list is [`build_common.rsp`](../build_common.rsp).

## Tool identity

- **Name:** 9SEC Evidence Workbench
- **Version:** single source of truth = `AssemblyVersion` in [`src/AssemblyInfo.cs`](../src/AssemblyInfo.cs),
  read at runtime by `IR_Collect.BuildInfo` and printed by `9SEC_EvidW.exe -version`.
- **Version surfacing:** stamped as `tool_name` + `tool_version` into every machine-readable
  output (`summary_v3`, `diff_v1`, `correlation_v1`, `graph_v1`, `full_log_v3`).

## Build

- **Output:** a single portable `9SEC_EvidW.exe` (WinForms, `winexe`).
- **Target:** .NET Framework 4.5 / C# 5.
- **Compiler (pinned):** `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` (the in-box
  .NET Framework compiler). Invoked from [`build.bat`](../build.bat) / [`build_release.bat`](../build_release.bat).
- **Build-input manifest (lockfile):** [`build_common.rsp`](../build_common.rsp) — an explicit,
  ordered list of every source file and every framework reference. **No NuGet, no MSBuild, no `.csproj`.**
- **Reproducibility limitation (disclosed):** the pinned `v4.0.30319` compiler is pre-Roslyn and
  rejects `/deterministic`; it embeds a fresh MVID + timestamp per build, so byte-identical
  reproducible builds are not achievable with this toolchain. The source + `build_common.rsp` fully
  determine the build inputs; only the PE-level identifiers vary.

## Runtime dependencies

| Component | Origin | How loaded | Governance |
|---|---|---|---|
| **.NET Framework 4.5 BCL** | OS | static reference (`/r:` in `build_common.rsp`: System, System.Core, System.Management, System.Windows.Forms, System.Drawing, System.Runtime.Serialization, System.Data, System.IO.Compression[.FileSystem], System.Security) | shipped with Windows (`System.Security` used for DPAPI-wrapped API keys in `config.ini`) |
| **esent.dll** | Windows system DLL | P/Invoke (`src/Utils/EseReader.cs`) | system-provided ESE engine; reads SRUM `SRUDB.dat`. Replaced the former ACE/Jet OLE DB dependency — no external Access engine is needed. |
| **wintrust.dll** | Windows system DLL | P/Invoke (`src/SignatureHelper.cs`) | Authenticode verification (`WinVerifyTrust`) |
| **System.Data.SQLite.dll** | optional, external | `Assembly.LoadFrom` only when Authenticode-trusted with cached-only revocation checking, signed by the official signer (O starts with `Mistachkin Systems`, EV registration `364617-96`, Oregon, US) through a chain ending at a pinned DigiCert root (Trusted Root G4 or High Assurance EV Root CA), and assembly version ≥ 1.0.118.0; an adjacent `SQLite.Interop.dll` (if present) must pass the same signer and revocation checks and have FileVersion ≥ 1.0.118.0; validation holds `FileShare.Read` until load | anti-DLL-planting gate; absence degrades SQLite features gracefully. |

## Not linked / not bundled

- **Eric Zimmerman (EZ) tools** under `tools/EZ/` — used only for offline **differential validation**
  of our parsers (`scripts/DiffValidate.ps1`); they are **not** invoked at runtime and are **not**
  committed (the `tools/` directory is gitignored). To set them up, download Eric Zimmerman's
  `Get-ZimmermanTools.ps1` from https://ericzimmerman.github.io and run it with `-Dest tools\EZ`
  (the default .NET 9 builds land in `tools\EZ\net9`, which is what `DiffValidate.ps1` expects).
- **Evidence samples** under `samples/` are local test evidence and are gitignored.

## Integrity & chain-of-custody features

- **Collection:** the output ZIP is SHA-256 hashed into a `<evidenceId>.zip.sha256` sidecar
  (`Collector.cs`), and `file_integrity.csv` records SHA-256 + Authenticode status of critical OS binaries.
- **Analysis (folder intake):** every input file is SHA-256 hashed at load time *before* any
  derivation; `summary_v3` carries the full per-file `evidence[]` manifest + a rollup `evidence_digest`,
  and `correlation_v1` / `graph_v1` carry a per-host `evidence_digest` + `evidence_file_count`. This
  cryptographically ties an analysis report to exactly the evidence it consumed.

## Code signing

- Local builds are signed by [`scripts/SignLocalBuild.ps1`](../scripts/SignLocalBuild.ps1) with a
  **self-signed** code-signing certificate (locally untrusted). Existing certificates are reused only
  when the code-signing EKU is present and the RSA private key can actually be opened; broken provider
  registrations are ignored. A production CA / EV certificate is outstanding; until then SmartScreen
  will warn on first run. Runtime Authenticode status is checked via `src/SignatureHelper.cs`.
