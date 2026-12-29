# 9SEC Evidence Workbench — User manual

**English** | [繁體中文](USER_MANUAL.zh-TW.md)

This manual is for operators and incident analysts. It explains **how** to collect, import, review, and export with the tool—not build or release engineering. For a short field playbook see **[FIELD_SOP.md](FIELD_SOP.md)** (English) or **[FIELD_SOP.zh-TW.md](FIELD_SOP.zh-TW.md)** (Traditional Chinese). Specification and version history: `SPEC.md`. Changes: `CHANGELOG.md`. Doc index: `README.md`. This manual is aligned with `v0.32.0`. When reading another tag or binary, use its `-version`, release notes, and same-tag documents.

## 1. What the tool is

`9SEC Evidence Workbench` is a portable Windows incident-response and evidence-analysis tool that supports:

- Windows on-host evidence collection
- Import of Windows case bundles and UAC Linux/macOS folders or archives
- GUI and CLI operation
- Multi-host case management
- Fact Store, entity search, timeline, and Investigation Graph analysis
- Summary JSON, full LOG JSON, and HTML report export
- Optional external memory acquisition and external memory analysis handoff

Its Local Collect path is **live response**. Folder/archive analysis is offline and keeps the evidence
root read-only, but the tool is not a full disk-imaging forensics platform.

## 2. Before you start

### 2.1 Recommended environment

- Windows 7 through Windows 11
- Run **elevated (Administrator)** for richer Event Log, Registry, Prefetch, MFT, and related data.
- Prefer running from **removable media** and writing output to removable media.
- The output folder, ZIP and `.sha256` get a private DACL. After an elevated collection only an elevated administrator or SYSTEM can open them (Explorer asks for elevation; copy them off from an elevated prompt); a collection that is not elevated also allows the collecting account. The output is protected only on local NTFS: on FAT/exFAT it is not access-protected and on a network share it cannot be confirmed, and `collection_coverage.json` says so (`output_access_protection`). Use a folder only administrators can change (not a folder under `C:\` that inherits `Authenticated Users: Modify`); otherwise the status is `replaceable_parent` and the GUI asks before it starts. With UAC off or on the built-in Administrator account every process of that user is already a full administrator, so this protection does not separate them. An output path that passes through a link, junction, mount point or subst drive is refused; run the tool from a real folder path.

### 2.2 On-scene considerations

- The tool reads system state but **writes new files** under the output directory.
- Running the executable may leave traces (e.g. Prefetch, paging).
- Writing output to the examined system disk increases on-scene change.
- In high-rigor forensic settings, consider memory capture **before** follow-on collection/analysis.

### 2.3 Sensitive configuration

`config.ini` may contain:

- `AiApiKey` / `UploadApiKey` (stored with a `dpapi:` prefix after save — Windows DPAPI, current user only; copy `config.ini` to another user or machine and you must **re-enter** keys in **Advanced → Settings**; if decryption fails the field shows a placeholder and **Save** keeps the stored ciphertext unless you type a new key or use **Clear**)
- Legacy plaintext keys (and the retired `VirusTotalApiKey`) are **not** rewritten when the tool starts, because the tool may be running on the host under investigation and DPAPI would bind the keys to that host. The GUI shows a notice and `logs/9SEC_EvidW.log` records which keys are still plaintext; open **Advanced → Settings** and **Save** on your own machine to encrypt them
- **Export settings** writes a fresh `config.ini` with keys still protected (`dpapi:`), never a verbatim copy of legacy plaintext from the live file
- External memory acquire/analyze tool paths must be **fully qualified** Windows paths: a drive path `X:\...` or UNC `\\server\share\...` (drive-relative `G:tool.exe`, root-relative `\tool.exe`, relative names, quoted paths, and `\\?\` / `\\.\` device-namespace paths are rejected at collection time; apostrophes in folder or file names are allowed)
- Upload / AI endpoints (**https** required; **http** allowed only for loopback: `localhost`, `127.0.0.0/8`, any `IPAddress.IsLoopback` literal including compressed/expanded IPv6 `::1`; IPv4-mapped IPv6 such as `http://[::ffff:127.0.0.1]` is **not** treated as loopback)
- `AiEndpointAllowlist` / `UploadEndpointAllowlist` (pipe-separated URL prefixes; empty list blocks outbound for that path)
- `CollectionModeProfile` (`Standard` / `TriageFast` / `ForensicStrict`; controlled in **Advanced → Settings** alongside other options—do not rely on undocumented `config.ini`-only toggles)
- `AiExportRedactionProfile` (`None` / `Basic` / `Strict`; affects **AI Analyze** POST body only)
- Event Log window and limits
- Whether temp output is deleted after ZIP

Recommendations:

- Keep `config.ini` in a location readable/writable only by the current operator.
- Do not place `config.ini` in a world-writable shared folder.
- Do not point AI / Upload endpoints at untrusted services.
- Configure **Advanced → Settings** allowlists: each outbound channel (AI vs Upload) must list allowed `https://host:port/path-prefix` entries (or `http://` only for loopback hosts as above). An **empty** allowlist **blocks** POSTs for that channel until you add at least one prefix that matches your configured endpoint.
- **AI Analyze** applies the selected **redaction profile** to the JSON being posted. **Export Summary JSON** and **ZIP upload** are not rewritten by the profile (upload is allow/deny only).
- **Collection mode profile** is recorded in `collection_coverage.json` and analyst exports (`summary.json`, `full_log_v3` host summaries, Summary/HTML/parser notes when present). **TriageFast** is mainly labeling plus an informational pre-collect reminder. **ForensicStrict** classifies the planned output target, strongly warns for system-disk output, requires explicit risk acknowledgement and, by default, a second confirmation. It skips enabled external memory acquisition/analysis handoff by default and blocks manual **Deep Scan**, **AI Analyze**, and automatic **ZIP upload**. Restrictions and profile skips remain visible in coverage and exports. It does **not** claim zero-footprint, forensic disk imaging, or a complete low-touch forensic program by itself.

## 3. Five-minute quick start

### 3.1 GUI

1. Run `9SEC_EvidW.exe`
2. Accept UAC; prefer **Run as administrator**
3. Click `Local Collect` in the header bar
4. Enter an `Evidence ID`
5. Wait for collection to finish
6. The tool auto-loads the new ZIP
7. Open `Summary` first
8. Then `Timeline Analysis`, `Facts`, `Event Logs`
9. For handoff export `Summary JSON`, `HTML`, or `Export full LOG JSON`

### 3.2 CLI

```cmd
9SEC_EvidW.exe -c
9SEC_EvidW.exe -c Case001
9SEC_EvidW.exe --help
```

Notes:

- `-c` with no argument auto-generates an Evidence ID
- `-c <ID>` uses your ID
- Under `ForensicStrict`, enter `YES` at the risk prompt and, by default, `FORENSIC-STRICT` at the second prompt. Any rejection exits with code `3` before the collector creates its output directory.
- After collection you get a ZIP and matching `.sha256`

## 4. GUI tour

### 4.1 Main window

- Left **Hosts List**: loaded hosts / cases
- Right: host-specific tabs

With no case loaded, the right side is mostly Dashboard and entry points.

### 4.2 Local Collect

Use for:

- Collection on the current machine
- On-scene first response

Steps:

1. Click `Local Collect`
2. Enter `Evidence ID`
3. Wait for collection and packaging
4. The tool imports the new ZIP automatically

Typical outputs:

- `<EvidenceId>.zip`
- `<EvidenceId>.zip.sha256`
- If `DeleteOutputDirAfterZip=1`, intermediate output may be deleted

### 4.3 Import Case

Use to:

- Import a previously collected ZIP
- Import an extracted case folder
- Import multiple hosts for cross-host review

Entry points: the header **Import Case(s)** button, **File → Open Case...** (Ctrl+O), **File → Open Folder (triage)...** (Ctrl+Shift+O) for a folder of already-collected artifacts, or drag-and-drop onto the window.

After import (defaults):

- Case extracted to a temp area
- Fact Store built automatically
- Host appears in Hosts List

If `Auto Build Fact Store when case is loaded` is off, Fact Store is not built automatically.

For UAC evidence, supported executable and running-process checksum lists are shown as
`uac_file_hashes.csv` and `UacFileHash` facts. Treat these as untimed path/digest observations:
they support IOC and cross-host pivots but do not prove execution or maliciousness.

### 4.4 Dashboard highlights

Cross-host actions are in the menu opened by the **Correlation** icon button:

- `Find Common Artifacts`
- `Find Shared Entities`
- `Back To Last Shared Pivot`
- `Find Related Entities`
- `Build Investigation Graph`
- `Find Time-Window Entity Correlation`
- `Find Timeline Correlation`

The menu labels carry a short Chinese suffix (for example `Find Shared Entities（跨主機實體）`). `Export full LOG JSON` is a separate icon button; hover it to see the tooltip.

Import every host you need **before** running cross-host workflows from the Dashboard.

### 4.5 Summary

Review **Summary** first for each host, in order:

1. Artifact counts and `Collection Coverage`
2. `Memory acquisition` / `Memory analysis handoff`
3. `Fact Store Cache` and freshness
4. `Analyst Workflow`
5. `Guided Hunt` (when enabled in Settings)
6. `Event Log Highlights`
7. `Parser Notes`

Load warnings are not a Summary section: they appear in a **Load Warnings** dialog when the case loads, and in the HTML report and `summary.json`.

You can:

- See whether collection is complete
- Find `partial`, `failed`, or `missing` steps
- See parser fallback impact
- Edit analyst workflow sidecar
- Export `Summary JSON`
- Export `HTML Report`
- Open AI analysis entry points (if configured). Before posting, the tool shows the target endpoint and redaction profile; posting is refused if the endpoint is not on the **AI allowlist**.

### 4.6 Timeline Analysis

Use to:

- Merge multiple sources into one timeline
- Filter by source, time window, time type / confidence
- Export CSV / JSON

Key integrated sources include:

- Process, MFT, Event Log, USN, BAM / DAM, BITS, Amcache, ShimCache entries, SRUM network/app, Activity Timeline, **ShellBags** (when `Registry\shellbags.csv` exists)

ShellBags timeline rows use **ObservedTime** at **low** confidence when a CSV time is present: that timestamp is the **UTC last-write time of the source `ShellBags_*.reg` export file**, not the original registry key last modified time (registry exports do not embed per-key timestamps).

If opened via Investigation Graph `Open Timeline`:

- Entity and trail from the graph edge are applied
- Default focus uses **minute-level** windowing
- `Show full timeline` restores the full view

### 4.7 Facts

**Facts** are normalized observations—not tool verdicts. Use them to:

- Scan structured events on one host
- Check whether an entity appears across sources
- Inspect provenance and parser notes

Each fact may include:

- Time, Time Type / Confidence, Source, Action, Entities, Details
- CollectionStep / CollectionStatus / CollectionPrivilege
- ParseLevel / FallbackUsed / ParserNote
- SourceFile / RawRef

### 4.8 Diff

Load at least two cases and wait until both Fact Stores are ready. On the target host's **Diff** tab:

1. Select the other case as **Baseline**
2. Click **Compare**; `Export JSON`, `Open Facts`, and `Open Timeline` stay disabled until a comparison has run
3. Select `All`, `Process`, `Persistence`, `File`, `Identity`, `Network`, or `Fact`
4. Filter by `All`, `Added`, `Modified`, `Removed`, and optional source text (filters re-filter the current result; they do not re-run the comparison)
5. Double-click a row or use `Open Facts`; use `Open Timeline` to check timing
6. Use `Export JSON` to write a `diff_v1` report

`Added` and `Modified` navigate to the target case. `Removed` navigates to the baseline case. Each
change retains fact references and provenance from both sides where available.

Treat these as observed-state differences. A missing fact may reflect different collection coverage,
parser support, collection time, or retention—not proof that an artifact was absent.

### 4.9 Event Logs

View:

- Raw `.evtx`
- `*_filtered.csv` from collection or offline rebuild

Detail panes:

- `Description`, `Parsed fields`, `Raw XML`

If only `.evtx` exists, the tool tries to rebuild analysis CSVs on import.

### 4.10 Investigation Graph

Good for:

- Lateral movement, account abuse, shared paths/hashes/users/remote IPs, co-temporal anomalies

Common controls:

- `Expand From Selected Edge`, `Back`, `Forward`, `Reset To Original Seed`, `Pin Edge`, `Open Facts`, `Open Timeline`

Suggested flow:

1. `Find Shared Entities` for shared anchors
2. Build from suspicious entities
3. Expand stepwise with `Expand From Selected Edge`
4. Use `Open Timeline` to validate timing

### 4.11 Rebuild Selected Host Event Logs / Fact Store

Commands:

- `Rebuild Selected Host Event Logs`: rebuilds that host's `*_filtered.csv`
- `Rebuild Selected Host Fact Store (full)`: reruns every normalizer
- `Rebuild Selected Host Fact Store (changed artifacts only)`: uses the persistent cache; exact matches are reused and filtered Event Log-only changes are rebuilt incrementally

After choosing or rebuilding each event CSV, loading a case adds missing key events from EVTX, including events older than the window. The load warning reports older coverage, additions and logs that could not be checked. Change EventLogDays in Advanced → Settings to change the window. The collected CSV is preserved. Guided Hunt shows stronger hidden-autorun signals first and up to five suspicious modules per Prefetch evidence line; these remain investigation leads.

When:

- Old bundle import
- Changed `EventLogDays` / `EventLogMaxEvents`
- Summary shows stale `fact_store.db`
- You want one host refreshed without clearing all cases

Changed-artifacts-only requires **Persist Fact Store cache in Local AppData** in Settings. A changed
non-EventLog input, incompatible cache, or unreadable cache automatically falls back to a full
rebuild and shows the reason. This fallback preserves correctness; it is not a partial-success state.

### 4.12 Clear all hosts

`File -> Clear all hosts`:

- Removes all loaded hosts
- Deletes temp extraction
- Clears associated Fact Stores

This removes **all** loaded data, not just “analysis cache.”

## 5. CLI

### 5.1 Commands

```cmd
9SEC_EvidW.exe -c
9SEC_EvidW.exe -c Case001
9SEC_EvidW.exe -analyze <folder-or-archive> [out.json]
9SEC_EvidW.exe -diff <baseline> <target> [out.json]
9SEC_EvidW.exe -correlate <out.json> <pathA> <pathB> [...]
9SEC_EvidW.exe -graph <seedType> <seedValue> <maxDepth> <out.json> <path...>
9SEC_EvidW.exe -version
9SEC_EvidW.exe --help
```

`--collect` is an alias for `-c`; `--version` is an alias for `-version`; `-h` is an alias for
`--help`. `-analyze -` reads the evidence path from stdin. `-graph` accepts only a positive
integer `maxDepth`; any other value is a usage error (exit code `2`).

If `out.json` is omitted, `-analyze` writes `ir_analysis.json` into the case's separate analysis workspace; `-diff`, `-correlate`, and `-graph` write `ir_diff.json`, `ir_correlation.json`, and `ir_graph.json` in the current directory.

Headless modes delete their temporary extraction and analysis workspace when they finish, including failures, except when `-analyze` omits `out.json` (the workspace and default `ir_analysis.json` report are kept and the path is printed), or `EVIDW_KEEP_WORKSPACE=1` (temporary folders are kept and their paths printed).

Use a private TEMP folder on NTFS or ReFS. Workbench verifies that only the current user, SYSTEM and Administrators can access temporary extraction, analysis, registry hive and ESE folders. If other accounts may be able to replace TEMP or an ancestor, Workbench warns and continues. This is a known limitation. For full protection, set TEMP to a private folder such as the default per-user TEMP. It also warns if the volume cannot retain permissions (FAT/exFAT), leaving copies unprotected.

Exit codes:

| Command | Code | Meaning |
|---|---|---|
| `-c` | `0` | Collection finished without errors or coverage gaps |
| `-c` | `1` | Internal error (no result) |
| `-c` | `2` | One or more collection steps reported errors |
| `-c` | `3` | Cancelled at the ForensicStrict confirmation, before output is created |
| `-c` | `4` | Finished, but coverage has gaps |
| `-analyze` / `-diff` / `-correlate` / `-graph` | `0` | Report written |
| `-analyze` / `-diff` / `-correlate` / `-graph` | `2` | Usage error; for `-correlate` / `-graph`, also fewer loadable inputs than required |
| `-analyze` / `-diff` / `-correlate` / `-graph` | `1` | Evidence could not be loaded (`-analyze`, `-diff`) or the report could not be written |
| unknown argument | `1` | Usage is printed by `--help` |

### 5.2 Typical uses

- Quick collection after RDP to a host
- Batch invocation from another toolchain
- Collect-only on scene without immediate GUI review
- Read-only folder/archive analysis and baseline comparison without opening the GUI

For `-diff`, baseline and target may each be a folder, ZIP, TAR, TAR.GZ, or TGZ. If the output path is
omitted, the report is atomically published as `ir_diff.json` in the current directory.

Analysis commands print the Fact Store build mode (`Full`, `Incremental`, or `Reused`) and the
fallback/reuse detail. Persistent reuse occurs only when the cache option is enabled for the current
user; the default remains a full in-memory build.

For `-c` under `ForensicStrict`, the CLI prints the output target class and restricted steps before
collection. Type `YES`, then `FORENSIC-STRICT` when the second confirmation setting is enabled.
Cancellation returns exit code `3` before collection output is created.

### 5.3 Outputs

Expect at least:

- `Case001.zip`
- `Case001.zip.sha256`

Partial failures:

- Collection does not abort entirely on one submodule failure
- Read the console summary and `logs/9SEC_EvidW.log`
- Later inspect `collection_coverage` in GUI Summary

## 6. Outputs and files

### 6.1 Core collection artifacts

- `*.zip` case bundle
- `*.zip.sha256`
- `collection_coverage.json` (step coverage plus profile, risk acknowledgement, restrictions, profile skips, and output target class)
- `logs/9SEC_EvidW.log`: operator log beside the EXE (not inside the output folder or ZIP)

### 6.2 Common artifact filenames

- `system_info_full.txt`, `process_list.csv`, `services.csv`
- `loaded_modules.csv` (modules loaded by each process; also in the `Loaded Modules` tab), `network_connections.txt`
- `autoruns_registry.csv`, `scheduled_tasks.xml`
- `EventLogs\*.evtx`, `EventLogs\*_filtered.csv`
- `MFT_Dump.bin`, `mft_preview.csv`, `usn_journal.csv`
- `recent_files.csv`, `filesystem_7days.csv`, `jump_lists.csv`, `file_integrity.csv`
- `Registry\ShellBags_*.reg`, `Registry\shellbags.csv` (parsed rows for UI / Fact Store; regenerated on import when `.reg` is newer)
- `bam_dam.csv`, `bits_jobs.csv`, `wmi_persistence.csv`
- `amcache_programs.csv`, `amcache_files.csv`, `shimcache.csv`, `shimcache_entries.csv`
- `srum_network_usage.csv`, `srum_app_usage.csv`

For imported UAC evidence, the analysis workspace may additionally contain:

- `uac_evidence_index.csv`; archive input also produces `uac_archive_entries.csv`
- `analysis_workspace_v1.json` (source digest, tool identity, and derived-output SHA-256 manifest)
- `uac_auth_events.csv`, `uac_audit_events.csv`, `uac_system_log_events.csv`, `uac_web_server_events.csv`
- `uac_network_connections.csv`, `uac_accounts.csv`, `uac_packages.csv`, `uac_shell_history.csv`
- `uac_persistence.csv`, `uac_journal_files.csv`, `uac_boot_sessions.csv`, `uac_login_events.csv`
- `uac_file_hashes.csv` for supported executable/running-process MD5, SHA-1, and SHA-256 lists

These are parser-derived files outside the read-only evidence root. Unsupported inputs remain visible
through `uac_evidence_index.csv` as `indexed-raw`.

### 6.3 Analysis / export artifacts

Often created **after** import or from GUI export—may not exist in the original ZIP:

- `summary.json`, full `full_log_v3` JSON export, HTML report
- `fact_store.db`, `analyst_workflow.json`, `<case>.zip.analyst.json`

### 6.4 Memory-related artifacts

If external acquisition is enabled:

- `Memory\*.raw`, `Memory\*.dmp`, `memory_acquisition.json`

If analysis handoff is enabled:

- `MemoryAnalysis\*`, `memory_analysis.json`

Remember:

- Sidecars describe orchestration/metadata
- External tool `complete` ≠ guaranteed dump/output on disk
- Trust `collection_coverage` **Coverage** for what actually landed

## 7. Reading `collection_coverage`

Per major step:

- `complete`: expected artifacts present
- `partial`: something collected but incomplete
- `failed`: step failed
- `skipped`: skipped or disabled
- `missing`: expected artifact not found

Workflow:

1. `overall_status`
2. `collection_mode_profile`, `output_target_class`, and `operator_acknowledged_risks`
3. `restricted_steps` and `skipped_by_profile`
4. Any step not `complete`
5. `artifacts_missing`, `detail`, and `logs/9SEC_EvidW.log`

**Do not** equate `missing` with “activity never occurred.”
An enabled step in `skipped_by_profile` deliberately makes overall coverage `partial`; it is not a
collector failure, but it is still an evidence-coverage limitation.

## 8. Suggested investigation flows

### 8.1 Single-host triage

1. `Local Collect` → `Summary` → `Timeline Analysis` → `Facts` → `Event Logs`
2. Export Summary JSON / HTML as needed

### 8.2 Lateral movement

1. Import all hosts
2. `Find Shared Entities`
3. Focus users, RemoteIP, share, service, task
4. `Build Investigation Graph` → `Open Timeline`
5. Export full LOG JSON for handoff

**Without key Event Logs** (for example, no Security or TerminalServices exports), pivot on non-log facts: **Entity search** / `Source` filter on **JumpList** (`jump_lists.csv` facts: Path, User, AppId, derived UNC fields), **BITS** (ShareName / Workstation / RemoteIP from job `RemoteName`), and **SRUM** (RemoteIP, AppId, Path). These are observations from artifacts only—no built-in malicious verdict.

### 8.3 Suspicious execution

1. `Basic Info → Processes`, `Timeline Analysis` (path/hash/user)
2. `File Activity → Prefetch (Dump)`, Jump Lists, Recent Files
3. Amcache, ShimCache entries
4. `Logs & Artifacts → MFT View` / `USN Journal` if needed

### 8.4 Persistence

1. Autoruns, Scheduled Tasks, Services
2. BAM / DAM, WMI Persistence
3. Return to `Facts` for correlation

## 9. Advanced features

### 9.1 Auto Build Fact Store

Default **on**: faster path to Facts, entity search, and full LOG JSON export.

**Off**: faster import, less correlation until you rebuild.

### 9.2 Write Fact Store to SQLite when building

Writes `fact_store.db` under each host's separate analysis workspace without modifying the evidence root. A database already present in imported evidence is retained as raw evidence and rebuilt from source artifacts before use.

Requires the official **signed-trusted** `System.Data.SQLite.dll` beside the EXE (assembly version **≥ 1.0.118.0**). If a separate native `SQLite.Interop.dll` is present next to the managed DLL or under `x86\` / `x64\`, it must also be **Signed-Trusted** with file version **≥ 1.0.118.0**. Both must be signed by the official System.Data.SQLite signer (organisation starting with `Mistachkin Systems`, EV registration `364617-96`) through a chain ending at DigiCert Trusted Root G4 or DigiCert High Assurance EV Root CA; builds re-signed by anyone else, or certificates issued by another root (including one added to the local machine), are refused. Certificate revocation is checked from cached data only, so no network request is made: a revoked certificate found in the cache is refused, and an unknown revocation status (the usual case) is logged and accepted. An interop file that appears after validation is refused before anything is loaded. The tool **refuses** SQLite when any of the following is present: `System.Data.SQLite.dll.config`, `No_PreLoadSQLite`, or any `PreLoadSQLite_*` environment variable that could override native preload. After the first connection opens, any loaded `SQLite.Interop.dll` must match the verified interop path for this process architecture (mixed-mode deployments with no separate interop module are accepted). Refusal reasons are written to `logs/9SEC_EvidW.log` (`Logger.Warning`) and may surface as Fact Store load/build warnings in Summary or the case workspace. Without a trusted module, SQLite writes are skipped and the GUI still works (in-memory Fact Store path only).

Native DLLs that are loaded by name are searched in `System32` only (see `docs/SECURITY.md`), so a VC runtime or other native dependency placed next to the EXE is not picked up. Use a System.Data.SQLite build whose native part is statically linked to the VC runtime, or install the matching VC++ runtime system-wide. If the interop preload fails, `logs/9SEC_EvidW.log` records the Windows error code (`126` means a dependency was not found). Run the tool from a folder that only administrators can write to; this is the main defence against DLLs planted next to the EXE, which no setting inside the tool can fully block.

### 9.3 Persist Fact Store cache in Local AppData

Default **off**. When enabled, normalized facts and their input fingerprint manifest are stored under:

```text
%LOCALAPPDATA%\9SEC Evidence Workbench\FactStoreCache\
```

Build behavior:

- `Reused`: all input SHA-256 fingerprints match
- `Incremental`: only filtered Event Log CSV inputs changed
- `Full`: no cache, forced rebuild, other input changes, incompatible metadata, or unreadable cache

The cache is atomically published and its ACL is restricted to the current user on a best-effort
basis. It can contain account names, paths, command lines, network endpoints, and other normalized
evidence. Use **Clear persistent Fact Store cache** when the cache is no longer needed or before
handoff. Clearing it does not delete source evidence, analysis workspaces, or `fact_store.db`.

Current limitation: source-level partial rebuild is implemented only for filtered Event Log CSVs.
Any other changed source deliberately triggers a full rebuild.

### 9.4 ForensicStrict safeguards

All five options are visible in **Advanced → Settings** and persist through `ConfigManager`:

- `Warn when output workspace is on the Windows system disk`
- `Require acknowledgment when output is not removable media`
- `Skip external memory acquisition and analysis handoff`
- `Block manual Deep Scan of local System32`
- `Require a second explicit confirmation before Local Collect`

Output target classes are `system_disk`, `removable`, `network`, and `unknown`. A normal local
non-system fixed drive remains `unknown`; the tool does not assume it is trusted removable media.
The collector recomputes policy from the actual output path and refuses an unacknowledged strict run
before creating the output directory. These controls reduce avoidable activity but do not make live
response zero-footprint.

### 9.5 Memory acquisition

Calls **your** external acquisition tool; records timing, paths, exit codes, hashes, privilege context. **No** built-in dumper or dump parser; may need large disk.

**Settings**: use **Arguments preset** for common layouts (quoted output path only, WinPMEM-style `-o "{OutputPath}"`, WinPMEM raw `--format raw -o "{OutputPath}"`, or a fully **Custom** template). **Output validation** is `Exists only` or `Minimum size + exists`. For **non-Custom** presets, `MemoryAcquireToolArgs` is **appended after** the preset core (extra switches only, or placeholders if needed). **Coverage** rows in `collection_coverage.json` reconcile disk artifacts against `memory_acquisition.json`; if they disagree, the detail includes `[Coverage]`. Before saving the sidecar, the collector may append `[Reconciled]` if the dump path had no file at finalize. Summary / HTML / `summary.json` / `full_log_v3` share one note explaining `[Coverage]` vs `[Reconciled]`. Under the default `ForensicStrict` policy, an enabled acquisition writes a `skipped` sidecar without launching the external tool and is reported in `skipped_by_profile`.

### 9.6 Memory analysis handoff

Feeds dumps to **your** external analyzer and ingests outputs. Tool **orchestrates only**—do not treat sidecar status alone as a forensic conclusion.

**Settings**: **Arguments preset** chooses dual-quoted `"{InputPath}" "{OutputDir}"` (default), input/output flags `-i "{InputPath}" -o "{OutputDir}"`, Volatility3-style `-f "{InputPath}" --output-dir "{OutputDir}"`, or a **Custom** template (placeholders `{InputPath}`, `{InputDir}`, `{OutputDir}`, `{CaseDir}`). **Output validation** is `Any output files` or `Required file patterns` (one glob per line or separated by `|`). **Coverage** reconciles listed outputs against disk; sidecar may be downgraded with `[Reconciled]` if listed files are missing at finalize even though accounting claimed success. The default `ForensicStrict` policy likewise writes a `skipped` sidecar without launching the analyzer.

### 9.7 Other options

- `Enable Guided Hunt Pack overlay` (`GuidedHuntEnabled`, default on): shows ATT&CK-mapped hunt leads in Summary and adds `guided_hunt` to `-analyze` output. When off, no rule matches are produced.
- `Show "Collection Complete" message when Local Collect finishes` (default on).
- **Event log message formatting budget per log** (`EventLogMessageFormatBudgetSeconds`, default `90`, `0` = always format): past the budget every event is still kept with its structured fields; only the display text falls back to cheaper values.
- **Recent-file (7-day) scan time budget** (`RecentFileScanMaxSeconds`, default `120`, `0` = unlimited): bounds the `filesystem_7days.csv` scan; a truncated scan writes a `[TRUNCATED: …]` row.
- **Collection ZIP compression** (`CollectionZipCompression`): `Fastest` (default, quicker packaging), `Optimal` (smallest ZIP), or `NoCompression`.

## 10. Troubleshooting

### 10.1 Empty MFT View tab

Causes: no `MFT_Dump.bin` / `mft_preview.csv`, MFT step failed, not elevated, AV/locks blocking `$MFT`.

Try: rerun elevated, check `logs/9SEC_EvidW.log` and Summary coverage.

### 10.2 Incomplete Event Logs

Causes: `.evtx` without `*_filtered.csv`, export failure, tight `EventLogDays` / `EventLogMaxEvents`.

Try: Summary coverage/detail, `Rebuild Selected Host Event Logs`, log file.

### 10.3 Facts / entity search unavailable

Usually: Fact Store not built, stale, or incomplete host data.

Try: confirm Auto Build setting, `Rebuild Selected Host Fact Store (full)` (Advanced menu), Summary freshness warnings.

### 10.4 Memory sidecar “complete” but no dump

External tool reported success without real output.

Use Summary / `collection_coverage` **Coverage** (authoritative for disk); check **Sidecar** for tool-reported fields. Details may include `[Coverage]` (coverage builder) or `[Reconciled]` (pre-save disk check). Verify tool paths, elevation (`MemoryAcquireSkipIfNotElevated`), timeouts, and output-folder permissions; read `memory_acquisition.json` / `memory_analysis.json`.

### 10.5 Slow import or high memory

Large cases, first open of heavy tabs, auto Fact Store build.

Stagger tab opens; consider SQLite persistence for huge hosts.

### 10.6 ShellBags hard to read

On import the tool parses `Registry\ShellBags_<SID>.reg` into `Registry\shellbags.csv`. Use the **Logs & Artifacts → ShellBags (parsed)** tab and the Timeline (ObservedTime, low confidence; see §4.6). For full path and per-key time interpretation, use an external viewer such as Eric Zimmerman's ShellBags Explorer on the `.reg` export.

## 11. Operating habits

- Prefer Administrator + removable output media.
- **Summary before** deep Event Log dives.
- Ground conclusions in `collection_coverage`.
- Document parser fallback uncertainty.
- Before multi-host work, ensure each host’s Fact Store is built and not stale.
- Handoff: Summary JSON, HTML, and full LOG JSON as appropriate.

## 12. Related documentation

- `README.md` — doc index and version summary
- `ARTIFACTS.md` — artifact inventory (full tree, if available)
- `SMOKE_RUN.md`, `REGRESSION_RUN.md`, `SECURITY.md` — full tree
- `SPEC.md` — output formats and development specification
