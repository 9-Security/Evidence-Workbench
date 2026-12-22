# 9SEC Evidence Workbench 證據項目與可行性評估 (Artifact Feasibility Map)

**最後更新**: 2026-12-19

**對齊版本**: v0.31.1

Load-time key-event supplements use the existing `EventLogs/*_filtered.csv` schema in the analysis workspace. Added rows have UTC `Z` timestamps and precede unchanged original rows; collected files remain intact. The registered derivative follows the normal EventLog normalizer, Fact Store, timeline and full LOG JSON export pipeline. No new collection artifact or export schema is introduced.

以下是本專案目前已實作能力、部分能力與明確範圍外項目的對照；Windows live collection 與 UAC Linux/macOS evidence intake 都納入本表。
符號說明：
- [v] **已實作 (Implemented)**: 現行程式與案卷／分析管線已支援。
- [!] **部分實作/有挑戰 (Partial)**: 需考量權限、檔案大小或被防毒軟體攔截的風險。
- [x] **暫不實作 (Out of Scope)**: 因檔案過大或技術複雜度過高，不符合輕量級工具定位。

## 一、基本系統與環境資訊 (Baseline)
- [v] **主機名稱**: Hostname.
- [v] **使用者帳號**: 目前登入 User.
- [v] **作業系統版本**: OS Version, Build, Patch Level（`systeminfo` → `system_info_full.txt`；另以 `Environment.OSVersion` 寫 `system_info.txt`）.
- [v] **系統時間**: Timezone, Current Time.
- [v] **開機時間**: Uptime.
- [!] **硬體資訊**: CPU、RAM 由 `systeminfo` 取得；目前不收集磁碟總量／剩餘空間.
- [v] **網路介面設定**: IP, MAC, Gateway, DNS（`ipconfig /all` → `network_config.txt`）.

## 二、使用者與帳號活動 (User Activity)
- [!] **本機/網域帳號清單**: Windows 收集端不列舉帳號與群組，只保留原始 `SAM` hive（`Registry\`）供離線分析；UAC（Linux/macOS）案卷另有 `uac_accounts.csv`.
- [!] **最近登入紀錄**: 需解析 Event Log 4624/4625 (實作上只抓最近 N 筆).
- [!] **特權帳號**: 不直接列舉 Administrators 群組成員；需由原始 `SAM` hive 離線分析.
- [!] **RDP/SMB/VPN**: Event Log 仍是重要來源，但已另外補入 `logon_sessions.csv`、`network_resources.csv`、`server_connections.csv`、`stored_credentials.txt` (`cmdkey /list`) 與 `kerberos_tickets.txt` (`klist`) 等非 Event-Log 線索，可在弱日誌情境下保留部分身分與橫向移動可觀測性。
- [v] **ShellBags (資料夾檢視/路徑跡證)**: 匯出 `Registry\ShellBags_<SID>.reg`（BagMRU/Bags）；平台另自動產生 `Registry\shellbags.csv`（第一階段路徑片段／MRU／parser notes；Fact Store／Timeline／UI）。完整細節還原仍可用 Eric Zimmerman ShellBags Explorer 等外部工具。
- [!] **Jump List 目的地還原**: `.automaticDestinations-ms` 會經 bounded OLE-CFB FAT／DIFAT／miniFAT 與 regular/mini stream 重組後解析 MS-SHLLINK；非 CFB／損壞資料另走 bounded A-Z／UNC／HTTP(S)／known-folder fallback。結果寫入 `jump_lists.csv` 並串接 Fact Store／Timeline，`Details` 與 Fact provenance 會揭露 parser/fallback。每檔最多 4,096 個去重目的地，文字掃描最多檢查 65,536 個位置，超過時在 `Details` 註明；本機對 JLECmd 差異驗證 path recall 為 162/172（94.2%）。完整 shell-item／Target IDList 尚未涵蓋，raw `.automaticDestinations-ms` / `.customDestinations-ms` 必須保留供深度分析。

## 三、行程與記憶體 (Process & Memory)
- [v] **執行中行程**: PID, Parent PID, Path, CommandLine (WMI/ManagementObjectSearcher).
- [v] **行程啟動時間**.
- [v] **雜湊值 (Hash)**: 計算執行檔 Hash (大於 50MB 略過).
- [v] **簽章驗證 (Signature)**: Process/Integrity CSV 加入簽章狀態與簽署者.
- [v] **行程擁有者 (User)**: process_list.csv 的 User 欄位已由 WMI Win32_Process.GetOwner 補齊（Domain\\User）；另含 PPID/SessionId/ThreadCount/WorkingSetSize。
- [!] **開啟的 Handles**: 需呼叫底層 API (NtQuerySystemInformation)，實作較複雜.
- [!] **記憶體映像 (Memory Dump) — 外部工具編排**: 本工具**不**內建採集驅動；可於 **Settings** 啟用後由 `MemoryAcquisitionCollector` 呼叫使用者指定之**外部**擷取程式，產出預設 `Memory\*.raw` / `*.dmp` 與根目錄 `memory_acquisition.json`（時戳、exit code、stdout/stderr 尾段、輸出檔大小與 SHA256、權限脈絡等）。若再啟用 **Memory analysis handoff**，`MemoryAnalysisCollector` 會把既有 dump 交給外部分析器，寫出 `memory_analysis.json` 與 `MemoryAnalysis\*` 工具輸出。兩者都只記錄 orchestration / sidecar / output accounting，**不**解析映像內容、**不**做惡意判決。映像仍可能為 GB 級，需自行評估時間與儲存空間。
- [x] **注入行為/隱藏行程**: 涉及 Rootkit 偵測，C# 實作困難且易被誤判為病毒.

## 四、檔案系統 (File System)
- [v] **MFT (Master File Table)**: 已實作 Raw Copy、run list、MACB／路徑／大小，並會追蹤 resident `$ATTRIBUTE_LIST` 的 `$FILE_NAME` extension record 回收 Win32 長檔名。Non-resident attribute list 仍需保留 raw MFT 並以 MFTECmd 等外部工具交叉驗證。
- [v] **檔案雜湊**: `file_integrity.csv` 涵蓋 15 個指定 System32 檔案、`hosts` 與使用者／All Users Startup 資料夾；`filesystem_7days.csv` 對最近 7 天新增／修改且小於 50MB 的檔案計算 SHA256.
- [v] **MACB 時間**: 透過 MFT 解析取得.
- [!] **已刪除檔案**: MFT 標記為 Deleted 的紀錄可讀取，但無法救援內容.
- [v] **特殊目錄清單**: `filesystem_7days.csv` 掃描 `C:\Users`（含 Downloads）、`%SystemRoot%\Temp` 與 `ProgramData` 最近 7 天的變更；Startup 列於 `file_integrity.csv`；`Prefetch\*.pf` 原始複製並由 `PrefetchNormalizer` 產生 `Executed` facts；`recent_files.csv` 與 `LnkFiles\` 涵蓋各使用者 Recent 與 Desktop.

- [v] **Registry hives 與使用者活動**: `Registry\` 以 `reg save` 匯出 SYSTEM / SOFTWARE / SAM / SECURITY 與每位使用者的 `NTUSER_<SID>.dat`、`UsrClass_<SID>.dat`；UserAssist / RunMRU / RecentDocs 與 Jump Lists、Prefetch、Recent Files、Process 一併彙整為 `activity_timeline.csv`.

## 五、啟動與持久化機制 (Persistence)
- [v] **Registry Run/RunOnce**: `HKCU`, `HKLM` Run keys.
- [v] **Services**: 服務列表與設定 (WMI).
- [v] **Scheduled Tasks**: 計劃任務 (解析 XML 或 schtasks 輸出).
- [v] **Startup Folder**: 資料夾檔案列表.
- [!] **WMI Event Subscription**: 需 WMI 查詢 (較進階).
- [!] **Driver/Kernel**: 目前不收集驅動程式列表；僅能由原始 `SYSTEM` hive 離線分析.

## 六、系統與安全事件紀錄 (Event Logs)
- [v] **關鍵 Event Logs**: 預設同時匯出 Security, System, Application, PowerShell, TaskScheduler 等 log 的完整 `.evtx` 與分析用 filtered CSV；filtered CSV 另含 `Computer / UserId / TaskDisplayName / EventData` 結構化欄位。若匯入的是僅含 `.evtx` 的舊案卷，平台會離線重建對應 `*_filtered.csv`，避免 Facts / Timeline / Export 掉功能。
- [v] **事件重點摘要**: Summary 顯示常見 IR Event ID 統計與代表樣本（取樣）；樣本優先使用結構化欄位而非只看 message 文字。

## 七、網路與通訊行為 (Network)
- [v] **目前連線**: `netstat -ano` → `network_connections.txt`（TCP/UDP IP:Port、State、PID）；非 UAC Windows 案卷由 `NetworkConnectionNormalizer` 以 UTF-8（無效位元組以替換字元處理而非拒絕，遇到 UTF-16 BOM 略過並記錄診斷、上限 5 MiB 與 50,000 筆連線，超限時產生截斷診斷與 `ParserNote`，不依賴語系標題）正規化為無時間戳 `NetworkConnection` facts（`Network` provenance、`RawArtifactDerived`，不輸出 `PID` entity 以避免跨主機 PID 誤關聯，PID 置於 `NetworkConnection_<lineNumber>_pid<PID>` 識別碼與 `Details` 的 `pid=<n>`），納入 Fact Store、Diff、`full_log_v3` 與 `GH-NET-PRIVPORT-001`（由 `process_list.csv` 原始列對應 PID／簽章，雙側皆具磁碟機代號完整路徑 `X:\...` 時比對正規化路徑，任一側缺少磁碟機代號路徑（含 NT volume、UNC、根相對路徑或無路徑之程序列；無副檔名之 `Name` 以 `Name + ".exe"` 比較，含副檔名者依原樣比較）時退回檔名關聯 Prefetch 側載跡證；所有 High 列共用單一 High 層級並依 `RawRef` 數值行號排序）。
- [v] **ARP Table**: `arp -a` → `arp_table.txt`（不收集 routing table）.
- [v] **DNS Cache**: `ipconfig /displaydns` 輸出.
- [x] **歷史連線/HTTPS紀錄**: 除非有流量錄製設備，否則主機端難以回溯歷史封包，僅能看 Log.

## 八、瀏覽器與使用者行為 (Browser)
- [v] **瀏覽器歷史/下載**: 複製 Chrome、Edge、Brave、Opera、Opera GX 的 `History` 與 Firefox 的 `places.sqlite`，連同 `-wal` / `-shm` / `-journal` sidecar（需處理檔案鎖定問題）.
- [!] **Cookie/Session**: 涉及隱私與加密 (DPAPI)，通常僅複製檔案不解密.

## 九、應用程式與第三方工具 (Applications)
- [v] **已安裝軟體**: Registry Uninstall Keys.
- [v] **最近安裝**: 依據 Timestamp 排序.

## 十、橫向移動與關聯證據 (Lateral Movement)
- [v] **SMB Sessions**: WMI `Win32_ServerConnection`（`server_connections.csv`）與 `Win32_NetworkConnection`（`network_resources.csv`）；平台會正規化 `network_resources.csv` 與 `server_connections.csv` 進入 Fact Store / Timeline，供後續跨主機 pivot。
- [v] **相同 Hash/IP 關聯**: 這是本專案 GUI 分析端的**核心功能** (Correlation Engine).
- [v] **時間軸關聯**: 主頁手動觸發 process/autoruns/tasks/MFT/event logs 時間窗關聯.
- [!] **Credential Dump 跡象**: 檢查 LSASS Process 是否有異常 Handle (難度高).

## 十一、證據完整性與鑑識紀錄 (Integrity)
- [v] **收集時間戳**.
- [v] **工具版本號**.
- [v] **雜湊驗證**: 打包 Zip 後計算 SHA256；ZIP 與 sidecar 以同目錄 temporary file 完成後發布，相同 Evidence ID 的既有 output/ZIP/SHA 不覆寫。
- [v] **執行紀錄**: `collection_timing.txt`（各步驟耗時，含於 ZIP）；操作 log `logs/9SEC_EvidW.log` 位於 EXE 旁，不含於 ZIP.
- [v] **收集覆蓋率報告**: `collection_coverage.json` 會記錄 major artifact groups 的 `complete / partial / failed / skipped / missing` 狀態、缺失項、`collector_user / collector_privilege_state / backup_privilege_status` runtime context，以及 `collection_mode_profile`、`operator_acknowledged_risks`、`restricted_steps`、`skipped_by_profile`、`output_target_class`，供 Summary / HTML / JSON 匯出使用。Event Logs 需逐 log 對上 `.evtx` 與 `*_filtered.csv` 才算 `complete`；若存在 `missing` 或 enabled step 因 profile 略過，overall 會降為 `partial`。`ForensicStrict` 預設略過已啟用的外部 memory acquisition / analysis handoff，阻擋 Deep Scan，並留下可稽核的 profile skip，而不是把略過誤記為成功收集。

## 十二、分析與事實層 (Analysis & Facts)
- [v] **Execution / Persistence Extensions**: `bam_dam.csv`、`bits_jobs.csv`、`wmi_persistence.csv`、`shimcache.csv`、`amcache_programs.csv`、`amcache_files.csv`、`shimcache_entries.csv`、`srum_network_usage.csv`、`srum_app_usage.csv` 會進入案卷；`ExecutionArtifacts\` 會保留 raw `Amcache.hve`、`SRUDB.dat`、`SRUDB.log`、`SRUDB.jrs` 等檔案，供後續離線深挖與交叉驗證。
- [v] **Fact Store / Entity Search / Investigation Workspace**: 以正規化後的 Fact 與 Entity 索引支援分析師查詢與交叉比對，不在工具內直接產生 heuristic/rule 結論；每筆 Fact 另保留 `TimeKind` / `TimeConfidence`，以及 `CollectionStep / CollectionStatus / CollectionPrivilege / ParseLevel / FallbackUsed / SourceFile / RawRef / ParserNote` provenance 欄位。除 Event Log 既有欄位外，亦納入 **Phase 3 lateral movement / identity** 相關結構化實體與 actions（Security/Credential/SMB/RDP 等 EventID，`SubjectUser` / `TargetUser` / `ShareName` / `RemoteIP` / Kerberos 票證欄位補註等，仍 facts-only），以及 `LogonSession`、`NetworkResource`、`ServerConnection`、`NetworkConnection`、`StoredCredential`、`KerberosTicketCache`、`Amcache`、`ShimCache`、`SRUM Network`、`SRUM App` 等來源。parser notes 不再只限於 Amcache，USN / ShimCache / Process / Event Log fallback 也會在 Summary/HTML/`summary.json`/`full_log_v3` 以 dedicated 摘要保留。平台另提供可關閉的 Guided Hunt overlay，以 ATT&CK-mapped、可解釋規則與 hypothesis templates 消費上述 facts，但不改寫 Fact Store。跨主機關聯含 investigation workspace（trail、pinned、selected edge、host scope、篩選快照）與 `Open Timeline` graph 脈絡交接；graph 開 Timeline 會先用 structured entity 聚焦，再在缺乏 entity ref 時退回文字比對，不新增非 facts 之判定欄位。
- [v] **USN Journal 分析路徑**: `usn_journal.csv` 不再只停留在獨立分頁，現在也會進入 Fact Store 與 Timeline；若原始輸出沒有完整路徑，仍可能只能以 `FileName` 層級關聯。
- [v] **Fact Store 快取新鮮度**: Evidence root 內預置的 `fact_store.db` 只列為 raw evidence，標示 `untrusted_source` 並由 source artifacts 重建；只有本次 analysis workspace 產生的 SQLite 參與 freshness 檢查。
- [v] **Fact Store 增量建置快取**: 可在 **Advanced → Settings** 選擇把 normalized facts 持久化於目前使用者的 Local Application Data（預設關閉）。Fact Store build 前重驗整體 evidence digest，並重新計算每個 normalizer input 的相對路徑、大小、mtime、SHA-256 與 normalizer 名稱；完全相符時 `Reused`，只有 filtered Event Log CSV 變更時 `Incremental`，其餘輸入變更、版本／設定不相容或快取損毀均明確回退 `Full`。此 gzip JSON 是可清除的內部效能快取，**不是證據 artifact、不是 source of truth，也不寫回證據根目錄**；可能含敏感 normalized facts。CSV 超過 100 MiB、500,000 列或讀取中斷會進入 Load warnings／export。`summary_v3` / `full_log_v3` host metadata 會保留 build mode、時間、原因與 input manifest。
- [v] **Case Diff / Baseline Diff**: 以兩案已正規化 Fact Store 的 category + primary entity 比較觀察狀態，輸出 Added / Modified / Removed 與雙側 fact references/provenance；case references 另帶 collection coverage 與 Fact Store freshness。GUI 可依類別、變更型態與來源篩選並跳回 Facts / Timeline；CLI `-diff <baseline> <target> [out.json]` 原子寫出 `diff_v1` JSON，最多 50,000 筆並以 `changes_truncated` 標示截斷。Added/Removed 只代表某一側未觀察到相同狀態；收集覆蓋差異仍須由分析師核對。
- [v] **AI Entry**: Summary JSON 與完整 LOG JSON 匯出供 AI 分析（不外送原始資料）；Summary JSON 另帶 `export_schema=summary_v3`、`analysis_mode=facts_only`、`parser_notes`、`collection_coverage`、`fact_store_freshness_status/detail`、`analyst_workflow`、Fact source/entity type 統計與含 provenance 欄位的 fact samples。完整 LOG JSON 則為 `full_log_v3` envelope，含 host 摘要、workflow、load warnings、parser notes、collection coverage / fact store freshness 摘要與完整 facts。

- [v] **Archive intake safety**: 預設 hard cap 為 200,000 entries、單檔 300 GiB、總展開 750 GiB；展開量達 1 GiB 後壓縮比上限 1000:1，且保留至少 1 GiB 可用空間。ZIP 依 central directory 預掃，TAR.GZ 於串流 header 階段逐 entry 守門。解壓只寫同磁碟 `.partial-*` staging，完整成功才發布；失敗、取消、截斷與超限皆清理 staging。Canonical CSV、離線 Event Log CSV、SQLite、workflow、workspace manifest 與 CLI JSON 亦採同目錄 temporary file 原子發布，避免半成品被後續 normalizer 或分析師誤用。
- [v] **UAC evidence intake**: Folder、ZIP、TAR、TAR.GZ/TGZ 皆可由 GUI 與分析 CLI 直接收容。Archive intake 計算原始封裝 SHA-256、拒絕 path traversal，並以 `uac_archive_entries.csv` 保存原始 entry 到 Windows-safe 路徑的映射及 symlink/hardlink metadata。Folder/archive 的 evidence root 在分析期間維持唯讀；canonical、重建 Event Log、ShellBags、Fact Store 與預設分析報告寫入獨立 workspace，`analysis_workspace_v1.json` 保存 source digest、tool version 及衍生檔 SHA-256。UAC 來源中預置的 canonical 同名檔只作 raw evidence，不會壓過本次重新解析的結果。逐檔 SHA-256、分類與解析狀態寫入 workspace 的 `uac_evidence_index.csv`；所有索引列進入 `UacEvidence` facts。可解析來源另衍生 `system_info.txt`、`process_list.csv`、`activity_timeline.csv`、`uac_auth_events.csv`（含 `TimeUtc` / `TimeParseStatus` 與 journal 專用 `Origin` / `JournalUid` / `JournalComm` / `JournalExe` / `JournalTransport` / `JournalEntryIndex` / `JournalPath`；journal auth 列一律寫入並標記 verified/unverified，可與文字 auth.log 重複）、`uac_network_connections.csv`、`uac_accounts.csv`、`uac_packages.csv`、`uac_web_server_events.csv`、`uac_file_hashes.csv`、`uac_shell_history.csv`、`uac_persistence.csv`、`uac_journal_files.csv`、`uac_journal_events.csv`、`uac_boot_sessions.csv`、`uac_login_events.csv`、`uac_audit_events.csv`、`uac_system_log_events.csv`。Web server events 支援 plain/gzip Apache/nginx Common/Combined access 與預設 error envelope，保存 remote、HTTP request/response context、severity/PID 及來源行號；access numeric offset 可形成 event time，預設 error local time不虛構 UTC。每案最多 50,000 列、每檔最多解碼 268,435,456 字元、每行上限 1,048,576 字元；canonical 截斷保留 marker。Remote/header 值可能受 proxy/client 控制，status 不等於惡意 verdict；自訂 JSON、ModSecurity/Tomcat 等不支援格式保留 raw。Package inventory 支援 dpkg、RPM query/queryformat、DNF/YUM、pacman、apk、Flatpak、Snap 與 macOS Homebrew command outputs，保存 state/scope/publisher 及原始來源行號；RPM epoch 可形成 install metadata time，其他來源只在 UAC log 含可靠 offset 時以 acquisition reference time 形成低信心 observation，並非 row-level command time。每案最多 50,000 列、來源檔上限 64 MiB、行上限 65,536 字元；canonical 欄位截斷會留下 marker，原始檔不改寫。套件存在不證明近期安裝、執行或惡意。File-hash intake 支援 UAC `hash_executables` 與 `hash_running_processes` 的 MD5/SHA-1/SHA-256 checksum-path / named-digest 輸出，最多 250,000 列、64 個來源檔、單檔 512 MiB、單行 65,536 字元；來源路徑、演算法與 hash 進入 Fact Store 供 IOC／跨主機 pivot，沒有可靠 row timestamp，且 hash observation 不證明執行或惡意。System log events 支援 plain/gzip RFC 3164、RFC 5424 與 ISO timestamp，每案最多 50,000 列、每檔最多解碼 268,435,456 個字元、canonical message 最多 4,096 個字元；原始證據不被改寫。缺少年份或 numeric offset 時只保留 raw time，不虛構 UTC；每列只代表 message observed，不宣稱成功或惡意。`auth.log` / `secure` 僅交由 auth parser，避免重複 facts。Audit events 支援 `/var/log/audit/audit.log*` plain/gzip，依 `audit(epoch:serial)` 合併 compound records，保留 raw syscall、來源路徑/行號及 grouping boundary，不宣稱 audit/AVC record 本身為惡意。Login events 支援 UAC `last` / `lastb` / `lastlog` / `utmpdump` 文字輸出，以及錨定 canonical 路徑下未壓縮 binary `wtmp` / `btmp` / `utmp`（種類獨立預算、輪替由新到舊、檔內保留最新紀錄）；僅在目前 `wtmp`/`btmp` 或對應 binary／utmpdump 配對檔完整解析時抑制重複文字來源；binary 時間為 `epoch-utc` 或 `epoch-utc-implausible`，文字 UTC 僅在含可靠 numeric offset 時填入。Persistence 支援 cron/anacron、systemd service/timer、`rc.local`、`ld.so.preload`、SSH `authorized_keys` 與 XML/binary launchd plist；完整 SSH public key 不複製到 canonical CSV，只保存 SHA-256 fingerprint。Native journal header metadata 進 `uac_journal_files.csv`（`metadata-source`）；allowlisted / high-priority journal entry 進 `uac_journal_events.csv`（對應檔案 `normalized-source`）。Boot range 來自 `journalctl --list-boots`。損壞/不支援 plist、browser DB、未解析 journal 等仍完整保留並標示 `indexed-raw`；加密 ZIP 不支援。

- [v] **UAC file-hash facts**: `uac_file_hashes.csv` 正規化 UAC `hash_executables.{md5,sha1,sha256}` 與 `hash_running_processes.{md5,sha1,sha256}`，欄位為 `Algorithm / Hash / Path / SourceKind / SourcePath / LineNumber / InputFormat`。支援 checksum-path 與 named-digest envelope，最多 250,000 列、64 個來源檔、單檔 512 MiB、單行 65,536 字元；不合格式或超限資料仍保留 raw 並在 load warnings 顯示。`UacFileHash` facts 使用 `Hash / Path / HashAlgorithm` entities，時間維持 unknown/low confidence，不宣稱執行或惡意性。
- [v] **UAC process-link & hidden-PID facts**: `uac_process_links.csv` 與 `uac_hidden_processes.csv` 正規化 UAC `live_response/process/` 下的 `running_processes_full_paths.txt`（及 `ls_-l_proc_pid_exe.txt`）、`ls_-l_proc_pid_cwd.txt` 與 `hidden_pids_for_ps_command.txt`，每檔上限 50,000 行、單行 4,096 字元並線性解析。`UacProcessLink`（`ProcessExeLink` / `ProcessCwdLink`）與 `UacHiddenProcess`（`HiddenProcessObserved`，附帶已知 exe 目標與 deleted 狀態）皆維持 untimed/low confidence，對不可信文字做控制字元清理與 Details %-escaping，供 Basic Info 分頁、Fact Store、Diff、Correlation 與 Guided Hunt（`GH-UNIX-PROC-002`、`GH-UNIX-PROC-003`、`GH-UNIX-ROOTKIT-001`）消費。

## 文件維護狀態 (Document Maintenance)
- 本表對齊 `v0.31.1` 的 collector、UAC intake、ArtifactNames、CaseManager discovery、Fact Store 與輸出 schema；歷史版本差異見 `CHANGELOG.md`。
- 新增 collected artifact 時，必須同步 platform intake、案卷 discovery、適用的 UI/file-list 與 normalizer/export 管線；無法同次完成時需在規格 backlog 明列，不得留下孤兒產物。
- 表中 `[v]` 只代表程式已實作，不代表每次收集都完整成功；實案仍須以 `collection_coverage.json`、load warnings、parser notes 與原始證據核對。


### CSV text fields (v0.28.0)
Columns are unchanged. A line break inside a field is written as `\n` or `\r`, so one row is always one line. In the Details of audit facts, `;` and `%` inside a value are written as `%3B` and `%25`, and `arguments_incomplete=1` marks a command with missing arguments. `services.csv` comes from WMI `Win32_Service` with quoted text fields. CSV files from older versions are not rewritten.

### Unix artifact compatibility (v0.27.0)
Existing UAC process-link, hidden-process, persistence and journal artifacts continue through case discovery, Fact Store, UI tables and full LOG JSON export. Additive CSV fields are documented in [SPEC.md](SPEC.md): process conflict/truncation flags; the preferred suspicious periodic-cron `CommandLine` with `body_line`/`body_category` provenance and scan/debian-name flags; and journal `_EXE`/`_COMM` as `JournalExe`/`JournalComm`. No separate export or new artifact is introduced. Link intake is collection-scoped, row/target/byte bounded, and conflicting PIDs retain facts and produce Medium integrity leads for risky candidates (otherwise Low); independently hidden PIDs with exe candidates retain High rootkit leads. Persistence Details values use percent escaping with one decode by consumers.

`uac_process_links.csv` also carries `ExeConflict`/`CwdConflict` to `uac_process_links.csv`, preserving aggregate `LinkConflict` compatibility. Normalized Details retain separate conflict flags through Fact Store and LOG export. Periodic Details add `body_binary_like=1` and `body_scan_limits`; incomplete scans without persistence matches produce GH-UNIX-PERSIST-002. No new artifact or intake path is introduced.

Unix persistence intake: `authorized_keys` and `authorized_keys2` are accepted in standard homes and absolute homes listed in `[root]/etc/passwd` (read once, at most 4,096 lines, existing 20 MiB file bound; empty paths, `..` segments and shared scratch homes such as `/tmp` rejected; case-insensitive matching). `/var/root/Library/LaunchAgents/<file>.plist` is also accepted. These sources retain the existing `uac_persistence.csv` schema and normalized evidence-index status.

### Loaded modules

`loaded_modules.csv` lists the modules loaded by each running process: PID, ProcessName, ProcessPath, ModulePath, ModuleName, SHA256, SignatureStatus, Signer, FileVersion, CompanyName. FileVersion and CompanyName are empty for modules. System-folder modules are listed without hash or signature. See SPEC "Loaded modules" for limits, status values and coverage notes. The Loaded Modules tab and LoadedModule facts keep the source row; facts have no PID entity or invented timestamp.

**Process images on network paths.** `process_list.csv` preserves remote paths but leaves SHA256 and Signer empty with SignatureStatus `Remote-NotRead`. UNC, WebDAV, mapped network drives are classified before file access or cache lookup. Redirected remote Startup folders and integrity files are likewise recorded as `Remote-NotRead` without enumeration or hashing.

Process image and integrity hashes/signatures use the guarded local module handle path. Remote and unsafe redirected targets are not read; failures retain Missing/Unreadable status. Files over 256 MiB have empty hashes but still receive held-handle signature verification; their signature status is retained. Startup folder lookup does not verify redirected locations; empty folders emit no row.

Profile and fallback paths are classified before access; special folders use DoNotVerify. Remote profiles produce bounded warnings. Memory acquisition paths require classification and containment before existence checks. QueryDosDevice precedes DriveType; local disk/CD targets are accepted, local subst mappings are resolved, and Ramdisk or unresolved devices are Redirected-NotRead. GH-SECPRODUCT-001 retains unverified remote/redirected images. Known limit: browser, Jump List and Recent file collection under a local profile still follow file symlinks to a share.

Process image statuses, drive eligibility and process/integrity size behavior: see [SPEC](SPEC.md#process-image-read-status).

Folder validation preserves Missing and Unreadable failures during the reparse walk; classifier rejection is Remote-NotRead and ambiguous Win32 segments or rejected reparse/final devices are Redirected-NotRead. Recursive activity scans emit at most 20 folder rejection warnings per root scan, followed by one suppressed-count summary (also on timeout). Missing folders remain silent.

Drive classification resolves subst mappings textually for at most eight hops. Drive targets are cached per letter for the process lifetime under a lock. Mup, LanmanRedirector, WebDav and UNC targets are Remote-NotRead; unresolved, cyclic, Ramdisk and other device targets are Redirected-NotRead. Local disk/CD targets also require an accepted DriveType. Redirected module leads retain their GuidedHunt tier and are not verified.

Memory acquisition keeps metadata path classification and containment checks. File symlinks planted inside the operator-chosen output folder are out of scope; dump and JSON files there receive no file-level validation.

Integrity coverage is incomplete for Unreadable files and Missing or Redirected-NotRead critical System32 files. Missing Startup folders remain silent. Browser profile and activity directory walks skip reparse directories; file symlinks remain a known limitation.

Files on non-standard local volumes (VeraCrypt, ImDisk, RAM disks) are not read (`Redirected-NotRead`). Skipped unsafe or unreadable folders are counted in collection coverage.

Windows tree intake (including third-party ZIPs) reads profile Recent and Desktop LNK files as RecentFiles facts, capped at 5,000 files and 1 MiB per file with load warnings. Structured target, volume, network and string metadata remain untrusted evidence. Shortcut times use matching loaded $MFT entries or tree filesystem metadata; ID lists are bounded and skipped, not decoded.

Tree and ZIP intake reads AutomaticDestinations and CustomDestinations under each profile's AppData/Roaming/Microsoft/Windows/Recent. JumpListDestinationObserved records the application ID, profile, embedded shortcut fields and available DestList metadata. The shortcut target takes precedence over a differing DestListPath. Automatic files without usable records may yield flagged fallback paths, recovered by a byte scan; it is not verified that the application listed them. Links in a custom file without the version 2 header and final footer are flagged the same way. Listing does not establish execution.

Tree and ZIP intake reads the scheduled task files under `Windows/System32/Tasks/` (any depth, including Velociraptor's escaped names). Each `Exec` action becomes a `ScheduledTask` / `Scheduled` fact with the same `Path`, `TaskName`, `User` and `Details` as live `scheduled_tasks.xml`, so `GH-TASK-001` applies, plus `TaskAuthor`, `TaskRegistered`, `TaskHidden`, `TaskEnabled`, `WorkingDirectory`, `TaskFile` and `TaskUriMismatch` (the URI does not match the file's path) when present. The fact time is the task file's modification time (unique in-use `$MFT` file record, else the file system), as `MetadataTime` with `Unknown` confidence; `RegistrationInfo/Date` is kept as text only. A task definition shows configured persistence, not that the task ran. Tasks with only COM handler or other non-Exec actions give no fact and are counted in a load warning.

Tree and ZIP intake also reads offline `SOFTWARE`, `SYSTEM`, `NTUSER.DAT` (under `Users/<profile>/` and `Windows/ServiceProfiles/<profile>/`) and `UsrClass.dat` (under `Users/<profile>/AppData/Local/Microsoft/Windows/`, separate 256-hive cap, ignored under `Windows.old` or elsewhere) hives through a built-in, read-only managed `regf` reader without administrator rights or `reg load`, registering chosen `SYSTEM` and `SOFTWARE` hives in `CaseData.Artifacts`. `SYSTEM` is loaded first, then `SOFTWARE`, then `NTUSER.DAT` hives (opened once each for Run keys, UserAssist and ShellBags), then `UsrClass.dat` hives (opened once each for ShellBags); user hives share half of the 20,000-fact and 16 MiB text budgets with per-user-hive caps of 2,048 UserAssist facts and 4,096 ShellBags facts (tree Autorun/UserAssist/ShellPath values cut to 8,192 chars and tree `RegistryKey`/`ServiceName` entities cut to 1,024 chars). Run, RunOnce, Policies\Explorer\Run, Wow6432Node Run/RunOnce and Winlogon values become `Autorun` / `Persist` facts (with `User` for `NTUSER.DAT`), Win32 services under `<CurrentControlSet>\Services` become `Service` / `ServiceConfigurationObserved` facts (with `ServiceDll` and `ObjectName` when present), matching the live schema so `GH-AUTORUN-001`, `GH-AUTORUN-002`, `GH-SVC-001` and `GH-SECPRODUCT-001` apply. `UserAssist\{GUID}\Count` entries in `NTUSER.DAT` (scanning up to 256 subkeys and accepting up to 64 braced `{GUID}` subkeys; ROT13-decoded, Windows 7+ 72-byte and Windows XP 16-byte payloads, 1980–2100 UTC FILETIMEs, known-folder GUID expansion using the tree drive and profile) become `UserAssist` / `Run` facts with UTC last-run time (`MetadataTime` / `Medium`). `BagMRU` trees in `UsrClass.dat` (`Local Settings\Software\Microsoft\Windows\Shell\BagMRU`) and `NTUSER.DAT` (`Software\Microsoft\Windows\Shell\BagMRU` and `ShellNoRoam\BagMRU`, walked iteratively up to 64 levels and 16,384 values per hive, skipping non-numeric child subkeys cheaply via hints and checking visited key offsets before reading child metadata) decode shell items through a bounded non-recursive decoder covering `0x1F` root folders, `0x2E` GUID root folders and volume items (class `0x20`), file entries (class `0x30`, with `0xBEEF0004` v3–v6/+0x14 and v7/v8/v9 long names and local FAT times), network locations (class `0x40`, including `0xC3`), URIs (class `0x60`), control panel categories (`0x01`) and mapped items (`0x71`/class `0x70`), `0x74` `CFSF` delegate items, `0x00` known-folder/library (`0x23FEBBEE`) and `1SPS` property-view items, and context-detected ZIP contents; they become `ShellBags` / `FolderBrowsed` facts (`ObservedTime` / `Low`) using the holding BagMRU key's last write time, `MruPosition` from bounded `MRUListEx` (noting position 0 vs parent-folder key time in `ParserNote`), and `ChildKeyWritten` (UTC) when an unvisited child key exists, emitting a `Path` entity only for clean drive (`X:\`) or UNC (`\\server\share`) paths whose later segments are all decoded, not `.`/`..`, free of `\`, `/` and control characters, and not inside a ZIP file (all other paths remain in `Details` `ShellPath=` only, with attacker text sanitized and `;` replaced with `,` in `Details`). Autorun and Service fact timestamps use each key's last write time as `MetadataTime` with `Medium` confidence (noted in `ParserNote` as key time, not value time). Dirty hives (including `UsrClass.dat`) are completed in memory from their beside-hive new-format transaction logs (`.LOG1`/`.LOG2`, Windows 8.1+ `HvLE` entries validated with Marvin32, equal base-block sequences, consecutive wrap-aware sequence chaining, non-zero page counts, and growth pages that the growing entry must supply itself) without modifying evidence files, emitting a neutral load notice naming up to five readable hive paths when fully completed; old-format logs (`DIRT` / type 1–2) are not replayed, and any dirty hive that cannot be fully completed (including partial replays that stop early on a bad entry, gap, or invalid growth) is reported in the dirty-hive warning with the reason. Tree fact-loader load warnings and notices (registry, scheduled tasks, Jump Lists, LNK and USN) are preserved across Fact Store incremental cache hits (`windows_rules=13`), and beside-hive `.LOG1`/`.LOG2` candidates (including for `UsrClass.dat`, oversized, invalid and unreadable ones, without hashing oversized files) and chosen `$J` / `$MFT` files are included in the Fact Store input fingerprint; while any log cannot be read the cache is not reused.

Tree and ZIP intake also reads the raw NTFS USN change journal (`$Extend/$J`, `$Extend/$UsnJrnl/$J`, and collector-encoded `$UsnJrnl:$J` / `$UsnJrnl%3A$J` / `$UsnJrnl_$J` names) for the chosen Windows installation volume only (secondary artifact; journals on other volumes emit a load warning), opening read-only (`FileShare.Read`, regular non-reparse file), skipping sparse zero 4,096-byte pages within at most the last 1 GiB, parsing `USN_RECORD_V2`/`V3` while skipping `V4` range records and resyncing past corrupt headers, and retaining the newest 50,000 valid records (outside the 20,000 registry fact budget) emitted oldest to newest as `USN` facts with the same schema, actions, entities and `Details` layout as live `usn_journal.csv` (which is unchanged). When the same volume's `$MFT` is present, parent FRNs are resolved by random access with `MftParser` fixup and Win32 `$FILE_NAME` selection, verifying sequence numbers, in-use/directory flags and loop/depth bounds up to root record 5 (capped at 65,536 cached directories and 1,000,000 MFT record reads); failed parent resolution omits `Path` and records `ParentPath=<unknown>` in `Details`, and missing `$MFT` emits `FileName` only.

Tree and ZIP intake reads `Windows/System32/sru/SRUDB.dat` read-only with recovery off first; if ESE attach fails with typed `JET_err -550` (dirty shutdown) and beside-database `SRU` logs (`SRU.chk`, `SRU.log`, `SRUnnnnn.log`, `SRUtmp.log`, `SRUres*.jrs`, `SRUDB.jfm`) are present, regular non-reparse same-volume files are copied read-only (`FileShare.ReadWrite`, capped at 64 log/jrs files, 1 GiB database and 2 GiB total) into a temporary private folder under the analysis workspace and soft-recovered with system `esentutl /r SRU` (120 s timeout, never touching or passing evidence paths), after which the private folder is removed. Successful recovery writes the existing `srum_network_usage.csv` and `srum_app_usage.csv` schemas, tags fact `ParserNote` values as read after private-copy log recovery, and records one load notice (`SRUDB.dat was dirty; transaction logs were replayed on a private copy (evidence unchanged).`); failure or timeout preserves the existing `-550` warning with a bounded, sanitized reason. Beside-database SRU logs are included in the Fact Store cache input fingerprint (`windows_rules=14`, without hashing files over 256 MiB); live collection and live SRUM CSV parsing are unchanged.

Tree shortcut parsing bounds each single-handle read to 1 MiB + 1 bytes and rejects files exceeding 1 MiB. MFT paths are indexed once for shortcut timestamp lookup. Unicode strings are preferred; ANSI-only strings retain ASCII and replace non-ASCII bytes with `?`, preserving those strings in the `RawBytesHex` entity (byte offset followed by hex) and noting "ANSI path, source code page unknown". Malformed, oversized and unreadable shortcuts produce one aggregate load warning with a count and up to five source names.

Archive intake moves a file aside only when Windows cannot hold its staging path. A hive whose transaction logs have longer names can, in rare cases at that limit, be placed apart from them; the hive is then read without its logs.

Amcache transaction sidecars `Amcache.hve.LOG1` and `Amcache.hve.LOG2` are retained beside the hive when present and included in imported case artifact lists. No `.blf` or `.regtrans-ms` files are collected by this acquisition path.

Amcache raw NTFS copying supports fragmented unnamed DATA through resident or non-resident `$ATTRIBUTE_LIST`, including incremental MFT extent resolution. Lists are capped at 256 KiB / 4,096 entries, extension records at 512, and merged runs at 65,536. Invalid references, duplicate entries, VCN gaps/overlaps, split or uninitialized lists, compressed/encrypted data, and MFT extension records unreachable through already resolved runs are refused. It reflects on-disk state; the hive and transaction logs are copied at slightly different moments, not as an atomic snapshot.

Amcache structured export keeps the rows it parsed and prints every parser note, but reports the step as failed when the hive could not be loaded, the parse stopped on an exception, or a transaction log was skipped.

ShimCache formats: structured Windows 7 / Server 2008 R2 and Vista / Server 2008 (x86/x64), plus the existing Win8/Win10 entry format. Legacy layouts require every path to validate against the complete table (maximum 4,096 entries and 2,048 path characters); malformed layouts fall back to heuristic recovery without timestamps. Native path prefixes are removed for display, including UNC paths. EntryIndex preserves cache order (most recent first); the Win7 executed insertion flag is a parser note, not a verdict. Windows XP remains heuristic-only.

Legacy ShimCache layout validation requires zero x64 padding and x86 path offsets after the table. Ambiguous layouts and zero-entry headers fall back with parser notes; blank structured paths are skipped, with heuristic fallback if no rows remain.
