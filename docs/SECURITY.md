# 9SEC Evidence Workbench 潛在安全性風險檢測報告

**文件版本**: 1.7
**檢測日期**: 2026-11-13（v1.7：F1–F5 安全強化 — 系統工具路徑、TLS／端點治理、Registry SID、SQLite 信任門、DPAPI 金鑰）
**範圍**: 專案所有功能（收集、匯入、CLI、設定、檔案/登錄處理、Fact Store、匯出、Entity Search、規則引擎等）

---

## 1. 摘要

本報告針對 9SEC Evidence Workbench（程式 namespace 仍為 `IR_Collect`）進行潛在安全性風險檢測，涵蓋輸入驗證、路徑遍歷、權限與特權、敏感資料處理、設定檔與 CLI、命令/URL 注入、UI 與匯出、以及鑑識完整性等面向。**多數高風險項目已有緩解（如 archive path traversal、路徑驗證、參數化 SQL、HTML 跳脫）。**

**v1.1 已實作修正**：VirusTotal hash 僅允許 32/64 字元十六進位；MFT 磁碟代號強制單一 A–Z；設定匯出禁止寫入系統目錄；規則引擎 Regex 逾時（2 秒）防 ReDoS；README 補充 config.ini 放置建議。

---

## 2. 輸入與路徑安全

### 2.1 已緩解

| 項目 | 說明 |
|------|------|
| **Archive path traversal** | ZIP/TAR/TAR.GZ/TGZ entry 會正規化為 Windows-safe 相對路徑並驗證仍落在 staging root；拒絕 absolute、`..` traversal 與越界目標。Symlink/hardlink metadata 只記錄於 entry mapping，不作為任意檔案系統連結展開。 |
| **Archive 資源上限** | Intake 受 entry count、單檔大小、總展開量、壓縮比、可用空間與 staging publish 邊界限制；失敗、取消、截斷或超限不發布半成品案件。 |
| **UAC hash parser 資源上限** | `hash_executables` / `hash_running_processes` 以串流逐行解析，限制 64 個來源檔、單檔 512 MiB、單行 65,536 字元與總計 250,000 列；非 MD5/SHA-1/SHA-256、演算法長度不符、畸形 envelope 或超限列不進 canonical，原始 evidence 仍保留且產生 warning。 |
| **案卷路徑** | Folder/archive evidence root 維持唯讀；canonical、EventLog rebuild、ShellBags、Fact Store 與 `-analyze` 預設報告寫入獨立 analysis workspace（`-diff`／`-correlate`／`-graph` 預設寫到目前目錄）。Artifacts 掃描與衍生輸出都以 full-path containment 檢查限制於各自 root。 |
| **原子輸出** | Canonical CSV、離線 EventLog CSV、SQLite、workflow、workspace manifest 與 CLI JSON 先寫同目錄 temporary file，writer 完整關閉後才發布。 |
| **Evidence ID (CLI)** | `Program.Main` 的 `-c [EvidenceID]` 經 `Collector.NormalizeEvidenceId` 處理：先以 `SanitizeFileName` 替換 `Path.GetInvalidFileNameChars()`，再截斷為 64 字元，並把英數字、`-`、`_` 以外的字元一律換成 `_`，避免目錄/檔名注入。 |
| **CommandHelper** | 外部工具限 allow-list 並以 `%SystemRoot%\System32` 絕對路徑執行。`RegistryCollector` 以 `RunProcessDirect` 直接執行 `reg.exe`（不經 `cmd.exe`），SID 須符合 SID 格式；`UsnCollector` 先驗證磁碟代號為單一 A–Z 再組 `fsutil` 參數；`netstat`、`arp`、`ipconfig`、`systeminfo`、`cmdkey`、`klist`、`schtasks`、`wmic` 只使用固定字面參數。參數來源皆為程式建構，非直接使用者輸入。`EscapeArgForCmd` 目前只由自測使用。 |

### 2.2 已實作與殘留建議

| 項目 | 狀態 | 說明 |
|------|------|------|
| **MFT 磁碟代號** | 已實作 | `MftDumper.NormalizeDriveLetter` 與 `RawDiskReader` 建構子強制驗證單一 A–Z，避免路徑遍歷。 |
| **設定匯入路徑** | 已實作 | `path` 來自 GUI `OpenFileDialog`；`ConfigManager.Import` 要求副檔名為 `.ini`，並以 `IsPathSafeForExport` 拒絕系統目錄下的檔案；讀取後僅寫回 defaultConfigPath。 |
| **設定匯出路徑** | 已實作 | `ConfigManager.Export` 經 `IsPathSafeForExport` 拒絕寫入 SystemDirectory、Windows、ProgramFiles；回傳 `false` 並由 UI 提示。 |

---

## 3. 敏感資料與設定

### 3.1 已緩解

- **config.ini**：`AiApiKey` / `UploadApiKey` 以 DPAPI（`dpapi:` 前綴、`ProtectedData.CurrentUser`）儲存；另以 best-effort NTFS ACL 限制為目前使用者。舊版明文金鑰仍可讀取，下次在 Settings 明確儲存時才加密；啟動時刻意不自動遷移（工具可能在受調查主機上執行，DPAPI 會把金鑰綁定到該主機並改寫現場的 `config.ini`），改為記錄 log 並在 GUI 顯示提醒。`VirusTotalApiKey` 已自 Settings 移除（瀏覽器 VT 查詢仍僅用 hash，不儲存 VT API 金鑰）。
- **日誌**：`Logger` 僅寫入 `message` 與 `ex.Message`，未發現直接記錄 API Key 或密碼的程式碼。
- **SQLite**：`FactStorePersistence` 使用參數化查詢（`@id`、`@t`、`@src`、`@ek`、`@json`、`@ver`），**無 SQL 注入**。瀏覽器歷史查詢（Chrome `urls`、Firefox `moz_places`）的 `LIMIT` 由呼叫端以 `Math.Max(1, Math.Min(maxRows, 50000))` 數值運算產生，只拼接整數。
- **持久化 Fact Store build cache**：預設關閉；啟用後寫入 `%LOCALAPPDATA%\9SEC Evidence Workbench\FactStoreCache\`，可能包含帳號、路徑、命令列、網路端點等 normalized facts。寫入採原子發布並以 best effort 限制 ACL 為目前使用者；讀取限制為壓縮 1 GiB、解壓 4 GiB，損毀或不相容時不信任內容而回退 full rebuild。Settings 提供明確清除入口。此 cache 不是證據 source of truth。

### 3.2 建議

- 若未來在日誌中記錄「設定鍵名」或錯誤內容，**應避免記錄含 Key 的 value**（或對 value 做遮罩）。
- 部署說明中可提醒：**勿將 config.ini 放在共用的可寫目錄**，以降低被竄改或竊取的風險。
- 多使用者或共用分析工作站應在案件結束／交接前清除持久化 Fact Store cache；不可只依賴 best-effort ACL 作為資料保留政策。

---

## 4. 命令與 Process 執行

### 4.1 已緩解

- **CommandHelper**：allow-list 工具經 `ResolveSystemTool` 以 System32 絕對路徑執行；`RunCore`／`RunToFile` 以 `/d /v:off /s /c "…"` 停用 AutoRun／延遲展開；`cmd.exe` 子程序設定 `NoDefaultCurrentDirectoryInExePath=1`；`reg save` / `reg export` 直接呼叫 `reg.exe`；組件 `DefaultDllImportSearchPaths(System32)` + 啟動時 `SetDefaultDllDirectories`（可略過）。
- **DLL 搜尋順序的效果與限制**：啟動時 `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` 讓以名稱載入的原生 DLL 只在 System32 搜尋。
  - 副作用：程式目錄不再被搜尋，放在 EXE 旁的原生相依檔（例如 VC runtime）無法以名稱載入。SQLite interop 因此預載失敗時，log 會記錄錯誤碼，`126` 另附說明；請改用靜態連結 VC runtime 的 System.Data.SQLite 版本，或以系統層級安裝對應的 VC++ runtime。SQLite 功能停用時 GUI 仍可運作。
  - 限制：它在 `Main` 開始後才生效，無法保護 Windows loader 與 CLR 在此之前已載入的 DLL（經典的「EXE 目錄 DLL 植入」）。系統不支援（Windows 7／Server 2008 R2 未安裝 KB2533623）或呼叫失敗時，維持預設搜尋順序並寫入 log 警告。
  - 部署建議：從只有系統管理員可寫入的目錄執行（例如唯讀媒體或受 ACL 保護的資料夾），不要從下載資料夾、共用資料夾或受調查主機上一般使用者可寫入的位置執行；這才是防止 EXE 目錄植入的主要手段。
- **出站 HTTP(S)**：`OutboundTlsHelper` 於 `WebRequest.Create` 前套用，排除 SSL3/TLS1.0/TLS1.1；若無法設定現代 TLS 則拒絕送出；`EndpointGovernance` 拒絕遠端 `http://`（loopback 以 `IPAddress.IsLoopback` 解析，含展開 `::1`；**不含** IPv4-mapped `::ffff:127.0.0.1`）；AI/Upload `AllowAutoRedirect=false`，3xx 不跟隨。
- **SQLite**：拒絕 `System.Data.SQLite.dll.config` 與 `PreLoadSQLite_*`／`No_PreLoadSQLite` 覆寫；要求 Signed-Trusted、簽署者釘選（O 以 `Mistachkin Systems` 開頭、EV 註冊號 `364617-96`、管轄 Oregon／US，以 DER 逐一讀取屬性、值含控制字元即拒絕；憑證更新時 thumbprint 與 CN 會變，故不釘 thumbprint）與根憑證釘選（鏈必須終止於 DigiCert Trusted Root G4 或 DigiCert High Assurance EV Root CA，防止受害主機上被加入的自訂根憑證簽出同名憑證）；簽署者與憑證鏈取自同一次 `WinVerifyTrust` 驗證結果，並透過持有的檔案鎖 handle 驗證與最低版本（managed 組件版本與 `SQLite.Interop.dll` FileVersion 皆 ≥ 1.0.118.0）；憑證撤銷以**僅快取**方式檢查整條鏈（不含根），不產生網路連線，已知撤銷即拒絕，無法判定時記錄 log 後接受（soft-fail）；實務上多半為「無法判定」，此檢查主要能攔下快取中已有的撤銷資料；驗證後才出現的 interop 候選檔在載入前即拒絕（縮小但無法完全消除時間窗）；驗證用檔案鎖保持至程序結束；同步初始化；首次開連線後檢查程序內 `SQLite.Interop.dll`（空 allowlist 時任一已載入 interop 皆拒絕；mixed-mode 無獨立 interop 模組可接受）。此為降低 DLL 植入風險之閘門，**無法**保證已載入惡意原生碼未執行初始化程式碼。
- **設定**：`Export` 序列化受 DPAPI 保護的內容至目的地（不需先寫回 live 檔）；解密失敗金鑰以 **Clear**（欄位仍空時）或輸入新值才變更；記憶體外部工具路徑須為 `X:\...` 或 UNC。
- **LogCollector**：`wevtutil epl` 的 log 名稱與輸出路徑來自內建清單與 `Path.Combine`，非使用者字串。
- **以管理員重新啟動**：`MainFormCollection.TryRunElevated` 使用 `Application.ExecutablePath`，未使用使用者輸入。

### 4.2 已實作

| 項目 | 說明 |
|------|------|
| **VirusTotal URL** | `MainForm.IsValidVirusTotalHash` 僅接受 32（MD5）或 64（SHA256）字元十六進位，不符時顯示提示且不呼叫 `Process.Start`。 |

---

## 5. UI、匯出與 XSS

### 5.1 已緩解

- **HTML 報告**：`BuildHtmlReport` 輸出的工具名稱、Hostname、CaseID、collection coverage（profile、輸出分類、受限／略過步驟、缺失 artifact）、memory sidecar 摘要與路徑、Fact Store freshness／build detail、parser notes、load warnings 與 Guided Hunt 命中的 severity／title 等字串皆經 `EscapeHtml`（`&`、`<`、`>`、`"` 跳脫）；計數欄位為整數。
- **Entity Search**：`FactStore.GetByEntity(type, value)` 僅做 `value.Trim().ToLowerInvariant()` 後當作字典鍵查詢，**未將使用者輸入當作正則或指令**，無 ReDoS 或命令注入。

### 5.2 建議

- 若未來在 HTML 報告或其它匯出中**新增來自案卷/規則的任意字串欄位**，應一律經 `EscapeHtml`（或等效）再輸出，避免 XSS。

---

## 6. 事實層查詢與輸出

### 6.1 現狀與已實作

- **目前狀態**：執行階段已不再載入內建規則檔，也不在工具內直接對觀察資料做 heuristic / rule-based 結論。
- **查詢模式**：目前以 Fact Store、Entity search、Timeline 與 JSON/HTML 匯出為主，輸入主要來自本工具自產 CSV/XML/FactStore 資料。

### 6.2 建議

- 若未來重新引入外部規則或 AI 提示層，建議與事實層分離，並將任何規則/模型輸出明確標示為「輔助判讀」而非工具內建結論。

---

## 7. 鑑識完整性與檔案安全

### 7.1 已緩解

- **僅讀設計**：收集階段以讀取/匯出為主（登錄、事件日誌、MFT、檔案複製），不刪改原始證據。
- **分析根目錄分離**：匯入 folder/archive 後不在 evidence root 寫入 canonical 或 cache；`analysis_workspace_v1.json` 保存工具版本、來源 digest 與衍生檔 SHA-256。來源內預置的同名 canonical 只視為 raw evidence，不取代本次 parser 產物。
- **輸出目錄**：收集輸出目錄與 ZIP 路徑由程式與 `evidenceId`（經 SanitizeFileName）決定；完成後可依設定刪除暫存目錄，不影響原始磁碟。
- **輸出權限**：`IR_Output_<ID>` 建立時即帶受保護 DACL，名稱已存在時拒絕，收集與打包期間一直持有不共用刪除的資料夾 handle（資料夾與其實際上層無法改名或刪除後換成 junction）；本機輸出路徑若經過連結、junction、掛載點或 subst 磁碟機（逐層檢查每一段的目錄項目，且 handle 取得的實際路徑必須與要求的路徑完全相同），或有結尾為點或空格、裝置名稱的資料夾名稱，收集在任何收集器執行前拒絕並以 handle 刪除新建的空資料夾（不改用實際路徑，因為再經 Win32 正規化可能寫到外觀相似的資料夾）。以提高權限執行（權杖完整性等級 High 或 System）且已啟用 Administrators 群組時，DACL 只有 SYSTEM 與 Administrators：同一帳戶未提高權限的程序有相同的使用者 SID，因此不放入使用者 SID；未提高權限，或提高權限但沒有 Administrators 群組（例如 Backup Operators，否則收集器無法開啟自己的輸出）時另加目前使用者。UAC 關閉或使用內建 Administrator 帳戶時，該使用者的所有程序都是完整系統管理員，這項保護無法區分它們。每個 ACE 都必須繼承到檔案與資料夾（OI|CI）。條件：只有在本機 NTFS 上以提高權限收集時，標準使用者才無法預先放入 junction 子資料夾讓收集器寫到其他位置，也無法讀取或替換已收集的檔案。FAT/exFAT 不保存權限，coverage 標示 `output_access_protection=not_protected`；網路分享上無法確認時為 `unconfirmed`；輸出所在資料夾或其上層可被其他帳戶刪除或改名時為 `replaceable_parent`，GUI 在收集前詢問（無法檢查時也詢問），主控台醒目顯示警告後繼續。ZIP 與 `.sha256` 建立時也只允許相同帳戶，且不覆寫（名稱被占用時加後綴）；ZIP 的 SHA-256 在發布前從私人 staging 資料夾中不共用寫入或刪除的 handle 計算，ZIP 與 `.sha256` 都以 handle 移名並確認磁碟區序號與檔案 ID。刪除輸出資料夾前比對其身分，不同時不刪除。即時收集的 Amcache 與 SRUM 工作複本在提高權限時放在輸出資料夾旁新建並持有 handle 的 `<輸出資料夾名稱>.work-<GUID>`（同一 DACL 與連結檢查；未受保護時改用 `%SystemRoot%\Temp` 中經過相同檢查並持有 handle 的私人資料夾，不使用使用者的 TEMP 或未經檢查的資料夾），不會進入 ZIP，刪除前確認身分；無法移除時只警告，打包照常進行。網路上的輸出一律為 `unconfirmed`（連結與權限未驗證）；指回本機的 UNC 路徑或對應磁碟機拒絕。後果：提高權限收集的輸出、ZIP 與雜湊只有提高權限的系統管理員或 SYSTEM 能開啟。
- **來源複製不跟隨連結**：瀏覽器資料庫、Jump List、Prefetch 與 SRUM 備援複製以 `OBJ_DONT_REPARSE` 開啟來源並檢查最終路徑（Windows 10 1607 之前不支援此旗標時，改為從磁碟區根目錄以 handle 相對方式逐層開啟、拒絕 junction、symlink 與掛載點，不以完整路徑開啟），拒絕使用者設定檔中預先放置的 symlink 或 junction（避免收集器連到遠端 SMB 分享或複製其他檔案），並有單檔大小上限、每步驟與每位使用者的總量上限、輸出磁碟區保留空間（串流時每 16 MiB 再檢查），稀疏檔不複製；有多個 hard link 的來源照常複製並在 detail 計數（不讓惡意程式以新增連結隱藏設定檔中的 History）；被拒絕、超過上限或消失的檔案計入該步驟 coverage，複製期間變更的檔案重試一次，仍變更時保留並在 detail 註明；目的檔以 create-new 寫入、不覆寫。
- **ForensicStrict policy**：依實際輸出路徑分類為 `system_disk / removable / network / unknown`；系統碟輸出有強警示，未完成明確風險確認時 Collector 在建立輸出目錄前拒絕執行。預設另要求第二次確認，略過 enabled external memory acquisition / analysis handoff，並阻擋手動 Deep Scan、ZIP 上傳與 AI Analyze。確認狀態、限制與 profile skip 會寫入 coverage 和 analyst export，避免只存在於 UI。
- **Temp 清理**：`CaseManager.RemoveCase` / `CleanupAll` 僅刪除位於 `Path.GetTempPath()` 下且路徑長度足夠的解壓目錄，避免誤刪系統目錄。

### 7.2 建議

- 若在**高鑑識需求**環境，可考慮：  
  - 將 config.ini 的載入路徑固定為唯讀或簽章驗證；  
  - 記錄「本次收集使用的 config」雜湊，便於事後稽核。
- `ForensicStrict` 只能降低可避免的寫入、I/O 與外部工具啟動，**不能**消除 Windows live response 本身造成的程序、檔案系統、Prefetch、事件日誌、快取或記憶體變化。`operator_acknowledged_risks=true` 只代表操作員完成工具確認，不等於證據鏈、授權、媒體可信度或鑑識完整性已被獨立驗證。
- `output_target_class` 只保存分類，不保存完整輸出路徑；`unknown` 不應被解讀為安全或外接媒體。網路路徑亦可能產生認證、SMB 與網路側紀錄。

---

## 8. 其它注意事項

| 項目 | 說明 |
|------|------|
| **AI / 上傳 API** | **v0.22.0**：`AiEndpointAllowlist` 與 `UploadEndpointAllowlist`（**Advanced → Settings**）以 **http(s) 前綴**比對（scheme/host/port + path prefix）；**空清單預設阻擋**對應之出站 POST。ZIP **上傳**不對封包內容做 redaction，僅能允許或拒絕目的地。**AI Analyze** 對將送出之 Summary JSON 套用 `AiExportRedactionProfile`（`None`：不變；`Basic`：遮罩頂層 `host` / `case_id` 與 `collection_coverage` 內識別欄位；對 highlights / warnings / parser notes / fact 敘事與實體值 / analyst workflow 文字與 memory 側錄等多數自由文字套用 IP、Email、路徑類（含 UNC、磁碟路徑、常見 profile env token）遮罩；memory `CollectorUser` 含 `DOMAIN\user` 形式者改為 `[user_redacted]`；**Export Summary JSON** 檔案匯出不套用。`Strict`：移除敘事性樣本與多數欄位，保留彙總計數）。仍應保護 `config.ini` 與網路環境，allowlist 無法取代對受信任 endpoint 的實務控管。**Collection mode profile**：當 **Advanced → Settings** 選擇 `ForensicStrict` 時，**Local Collect** 完成後之 **ZIP 出站上傳**與 **AI Analyze** 會被工具**直接拒絕**（與 allowlist 是否已設定為獨立考量）；此 profile 另有輸出風險確認與高影響步驟限制，但**不**代表 zero-footprint 或完整低擾動鑑識方案。 |
| **大檔與資源** | Archive intake 限制最多 200,000 個 entry（另有單檔、總展開量、壓縮比與可用空間上限）；`CaseManager` 的目錄掃描本身不設數量上限。MFT 筆數由 `MftMaxEntries` 限制，CSV 讀取上限 100 MiB／500,000 列；USN/Activity Timeline 等已有大檔不載入邏輯。有助於降低 DoS 與記憶體耗盡風險。 |
| **依賴** | 專案盡量使用原生 API 與少數依賴；SQLite 以反射動態載入，未提供 DLL 時僅略過寫入/讀取，不影響主流程。 |

---

## 9. 結論與後續

- **高影響項目**（Zip Slip、路徑遍歷、SQL 注入、命令參數跳脫、HTML 跳脫）已在目前程式碼中處理或受限。
- **v1.1 已實作**：VirusTotal hash 驗證、MFT 磁碟代號驗證、設定匯出系統目錄拒絕；README 補充 config.ini 放置建議。v1.1 的規則引擎（含 Regex 逾時防 ReDoS）已隨規則檔載入一併移除；目前使用 Regex 的 AI redaction 另設逾時。

本報告為靜態程式碼檢視結果；若部署環境或使用情境有特殊需求（如高機密環境、合規要求），建議再進行滲透測試或專案型安全審計。
