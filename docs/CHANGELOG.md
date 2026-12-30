# Changelog — 9SEC Evidence Workbench

所有版本變更依日期倒序排列。格式參考 [Keep a Changelog](https://keepachangelog.com/)。
歷史項目中的 `IR_Collect` 是舊產品／執行檔名稱或現存程式 namespace，內容不回溯改寫。

---

## [Unreleased]

- **Windows 10/11 Jump List 條目**：DestList 條目路徑後面的 4 位元組是其後屬性資料（`1SPS`）的長度，現在會跳過這段資料。以前遇到第一筆帶屬性資料的條目後，後面的條目都被當成截斷而遺失（實機測試：160 筆只讀到 40 筆、11 筆只讀到 5 筆），tree、KAPE／Velociraptor 等收集與現場收集的 Jump List 都受影響。沒有 `1SPS` 簽章時照舊直接讀下一筆；屬性資料長度不合理時，保留該筆條目，之後的條目停止讀取並記為 `truncated entries`。另外，Windows 寫入 Jump List 時最後一個 sector 可能沒有補滿，以前若 DestList 結束在這個 sector，整個檔案會被當成損壞容器（實機測試：一個 160 筆的檔案因此退回位元組掃描）；現在只讀檔案實際有的位元組，不足時才警告。Fact Store 規則版本升至 27。
- **現場收集的 Jump List**：Jump List 複本改名為 `<使用者>_AutomaticDestinations_<檔名>`／`<使用者>_CustomDestinations_<檔名>`（兩位使用者的同名 AppID 檔不再互相覆蓋），並寫入 `jump_list_files.csv`（使用者、原始路徑、來源時間；`JumpLists\` 必須是新建資料夾，既有資料夾或 junction 會被拒絕；每次最多 10,000 個複本，使用者平分）與 `jump_lists.csv` 的 `Copy=`（檔名以百分比編碼）；分析有此清單的收集時改以 tree Jump List 解析器直接解析清單可信的複本（複本名稱截短不得切入使用者前綴、原始路徑須在該使用者設定檔的 Recent 資料夾）（DestList 時間、項目編號、主機、網路共用、磁碟區序號與類型、參數、`IdListPath`、自訂目的地），`GH-USB-001` 也能看到現場 Jump List 的卸除式磁碟紀錄；只有複本完整解析（解析器未回報任何問題）、至少產生一個 fact，且使用者／類型／檔名／路徑都對得上的 `jump_lists.csv` 列才不再重複成為 fact，其餘列保留並在警告中計數；清單不可用時整個收集改用 `jump_lists.csv`，舊版收集照舊使用 `jump_lists.csv`。收集端：每份複本以同一個 handle 建立、確認直接位於 `JumpLists\`、寫入並讀回內容與時間，任何失敗都透過該 handle 刪除（刪不掉時列入 coverage 的 could not be removed）；Automatic 與 Custom 資料夾分別列舉；保留不到使用者前綴的名稱不複製（捷徑亦同）；各使用者依檔名順序輪流複製 Automatic／Custom，無法複製的檔案把名額讓給下一輪；列舉不到設定檔時以目前設定檔資料夾名稱為使用者。捷徑清單 `lnk_files.csv` 的驗證同樣加上截短下限與設定檔資料夾檢查。清單只是與收集器輸出的一致性檢查，完整性仰賴載入時的 evidence digest 與 MyIRTeam 監管鏈紀錄。Fact Store 規則版本升至 26。
- **ShellBags 路徑檢查**：ShellBags 的 `Path` 改用與捷徑相同的嚴格名稱規則：UNC 伺服器須為主機名稱或標準 IPv4（`\\?\C:`、`\\.\pipe\x`、`\\evil:80\share`、`\\2130706433\s` 與只有 `\\?`、`\\evil:80` 的網路位置不再產生 `Path`），資料夾與檔案名稱不得含 `:`（如 `report.txt:payload`）、萬用字元或保留字元、DOS 裝置名稱或以空白、句點結尾；裝置名稱另含 `CONIN$`、`CONOUT$`（捷徑同樣適用）；現場收集 `shellbags.csv` 的 `DecodedPath`（第一階段名稱掃描）不再產生 `Path` entity，改為 `Details` 的 `DecodedPath=` 與 `DecodedPath` entity（截至 8,192 字元，舊版產生的 CSV 亦同），名稱之後有無法解碼、被截斷或不完整的項目時留空（不再把不相鄰的名稱接成路徑）；tree ShellBags 的 `ShellPath` 文字不變。Fact Store 規則版本升至 25。
- **暫存資料夾權限**：解壓、分析、登錄 Hive 複本與 ESE 暫存資料夾在支援持久權限的磁碟區（NTFS/ReFS）會驗證私人 DACL，僅允許目前使用者、SYSTEM 與 Administrators 存取。FAT/exFAT 無法保護複本，程式會警告。若 TEMP 或上層資料夾的權限可能讓其他帳戶替換暫存路徑，程式會警告並繼續執行。這是已知限制。為獲得完整保護，請將 TEMP 設為私人資料夾，例如使用者預設的暫存資料夾。
- **案卷載入**：解壓失敗或名稱衝突時保留既有的 Case_* 資料夾。
- **暫存資料夾清理**：收集封裝後的暫存資料夾、Fact Store 快取與記憶體分析輸出目錄改用 handle 刪除。遇到重新解析點時停止清理並警告，保留連結。
- **舊格式 Amcache**：支援解析 Windows 8 / Server 2012 / Windows 10 1709 以前的舊格式 Amcache（`Root\File`、`Root\Programs` 數字編號值，並保留命名值回退）；檔案列以機碼 LastWrite 填入 `FirstObservedTime` 且 `ExecutedTime` 留空，程式列以機碼名稱作為 `ProgramId`、以 `a`（Unix 秒）填入 `InstallDate`（解除 v0.32.0 對應限制）。
- **USB 儲存裝置與 ReadyBoost 紀錄**：由離線 `SYSTEM`／`SOFTWARE` 登錄檔解析 `Enum\USBSTOR`、`Enum\USB`、`MountedDevices`、`EMDMgmt` 與 `Windows Portable Devices`，新增 `UsbDevice` 與 `EMDMgmt` facts，並將 Fact Store 規則版本升至 21。磁碟代號與標籤只在裝置類別與執行個體都相符時才配對；USB 相關 facts 另有 2,000 筆／2 MiB 的上限（其中保留 200 筆給 `SOFTWARE` 紀錄），不會擠掉其他登錄檔的 facts。
- **現場收集的捷徑**：現場收集不再掃描自己的輸出資料夾（輸出放在 Desktop 下時曾重複複製自己的 `LnkFiles`）；捷徑複本改名為 `<使用者>_<上層資料夾>_<檔名>`，重名加 `_2`、`_3`，不再覆寫；新增 `lnk_files.csv` 記錄複本名稱、使用者、原始路徑、複製前的來源檔 UTC 時間與名稱截短長度（`NameClippedTo`）。複製時來源不跟隨連結、時間取自同一個 handle、超過 1 MiB 不複製、每次最多 10,000 份、完整路徑保持 260 字元以內；`LnkFiles` 必須新建（已存在時此步驟失敗），複本與清單以 `CreateNew` 寫入；未複製的捷徑列入 Recent Files 的 collection coverage；輸出資料夾也以磁碟區序號＋檔案 ID 排除（SUBST／對應磁碟機別名）。分析現場收集時只讀取證據清單內的 `LnkFiles\*.lnk` 與 `lnk_files.csv`，解析捷徑產生與資料夾／ZIP 相同格式的 `RecentFiles` facts（`LiveLnk_<n>`，依固定順序最多 5,000 個），因此 `GH-USB-001` 也適用於現場收集；`lnk_files.csv` 的內容須與證據清單的 SHA-256 相符，並以有上限的串流方式讀取，列的名稱（依截短長度精確比對）、大小、原始路徑與 UTC 時間都相符才採用，捷徑與清單都以不跟隨重新解析點的方式開啟並確認位於證據資料夾內；讀取失敗、開啟被拒或檔案在載入後被更動時，該次 Fact Store 建置不會快取；清單上限為 32 MiB，收集端與分析端共用，收集端在超過前停止複製，清單寫入失敗時刪除該複本並停止複製，否則時間留空並在 parser note 說明原因，清單未列出的複本另有警告；沒有 `lnk_files.csv` 的舊收集只取複本的修改時間、不填使用者，並略過內容相同的重複複本。Fact Store 快取以證據清單的雜湊建立捷徑輸入指紋，不再重新雜湊這些檔案。Fact Store 規則版本升至 23。
- **`GH-USB-001` 裝置關聯**：捷徑磁碟區的序號若有相同的 ReadyBoost（`EMDMgmt`）紀錄，摘要會加上 `readyboost=` 時間（說明中指出這代表抽取式快閃媒體，回報為固定磁碟的多半是 USB 隨身碟）；ReadyBoost 紀錄帶有裝置序號且只對應到一個 `SYSTEM` USB 儲存裝置時，再加上 `device=` 名稱與序號，不以磁碟代號配對。另列出 `SYSTEM` 記錄的 USB 儲存裝置數量與最新三個裝置的最後連線時間（含收集用的隨身碟）。只有登錄檔紀錄、沒有捷徑時不會觸發規則；使用到的 facts ID 接在捷徑之後，仍以 200 筆為限。
- **SetupAPI 裝置安裝紀錄**：資料夾與 ZIP 會讀取 `Windows\INF\setupapi.dev.log` 與輪替的 `setupapi.dev.*.log`（最多 16 個檔案，保留目前的紀錄與最舊的輪替檔；單檔超過 64 MiB 略過並警告，且不會擠掉同名的可用副本），逐行解析 `USBSTOR` 裝置安裝區段，新增 `SetupApi`／`DeviceInstallStarted` facts（裝置類別、廠商、產品、序號與 `UsbDevice` 一致，另含安裝結果）。區段開始時間是主機本地時間，依同一份 `SYSTEM` 登錄檔的時區規則（含日光節約時間）換算為 UTC，不使用分析電腦的時區；沒有可用的時區規則時保留本地時間、不給 UTC 時間。超過上限時優先保留每個裝置最早的安裝區段。`GH-USB-001` 列出的 `SYSTEM` USB 裝置若有相同類別與序號的安裝紀錄，會加上 `first=` 最早安裝時間；有檔案或區段被略過時註明清單可能不完整，類別或序號超過 1,024 字元時不比對；只有安裝紀錄時不會觸發規則。Fact Store 規則版本升至 22。
- **收集輸出權限與來源複製**：即時收集的 `IR_Output_<ID>` 資料夾建立時即套用受保護 DACL（以提高權限執行，即權杖完整性等級為 High 或 System 且已啟用 Administrators 群組時，只有 SYSTEM 與 Administrators；其他情況另加目前使用者），名稱已存在時拒絕；收集期間一直持有該資料夾的 handle，資料夾與其實際上層無法被改名或刪除後換成 junction；本機輸出路徑經過連結、junction、掛載點或 subst 磁碟機（handle 取得的實際路徑與要求的路徑不同），或有結尾為點或空格、裝置名稱的資料夾名稱時，在任何收集器執行前拒絕並刪除新建的空資料夾，請從實際的資料夾路徑執行；收集結束刪除資料夾前比對其身分。在本機 NTFS 上以提高權限收集時，子資料夾與檔案都繼承這份權限，標準使用者（包括同一帳戶未提高權限的程序）無法預先放入 junction 讓收集器寫到其他位置，也無法讀取已收集的檔案；UAC 關閉或使用內建 Administrator 帳戶時無法區分。FAT/exFAT 與網路分享上的輸出會在主控台與 `collection_coverage.json`（新增 `output_access_protection`、`output_access_warning`）註明未受保護或無法確認，上層資料夾可被其他帳戶替換時為 `replaceable_parent`（GUI 在收集前詢問是否繼續）。ZIP 在私人 staging 資料夾內建立，從不共用寫入或刪除的 handle 計算 SHA-256 後再以同一個 handle 移名發布並確認是同一個檔案；名稱被檔案或資料夾占用時改用 `<ID>_1.zip` 等名稱，無法發布時保留 staging 中的 ZIP，移名後無法確認身分時回報已發布的路徑；`.sha256` 同樣以 handle 發布，失敗時只警告，ZIP 與雜湊照常保留。即時收集的 Amcache 與 SRUM 工作複本在提高權限時放在輸出資料夾旁新建並持有 handle 的 `<輸出資料夾名稱>.work-<GUID>`（同一 DACL；未受保護時改用 `%SystemRoot%\Temp` 中經過相同檢查並持有 handle 的私人資料夾），不會進入 ZIP，刪除前確認身分；無法移除時只警告，不影響打包。網路上的輸出一律為 `unconfirmed`；指回本機的 UNC 路徑或對應磁碟機拒絕。瀏覽器資料庫、Jump List、Prefetch 與 SRUM 備援複製改為不跟隨連結開啟來源（Windows 10 1607 之前改為以 handle 相對方式逐層開啟），保留來源的建立、修改與存取時間，並設單檔上限（Jump List／Prefetch 64 MiB、瀏覽器 1 GiB、SRUM 4 GiB）、每步驟總量（瀏覽器 8 GiB、Jump List 與 Prefetch 各 1 GiB）與步驟內每位使用者上限（瀏覽器 2 GiB、Jump List 256 MiB），輸出磁碟區保留 512 MiB（串流時每 16 MiB 再檢查），稀疏檔不複製、Chromium 每個瀏覽器最多 100 個設定檔；被拒絕的連結、超過上限、空間不足或消失的檔案記在該步驟的 coverage（步驟為 `partial`），讀寫共用開啟、複製期間變更（重試一次後保留）與多個 hard link 的檔案另記在 detail。目的檔名稱衝突時加後綴、不覆寫（多個使用者的同名 Jump List 不再互相覆蓋），Jump List 改從取得的複本解析。以提高權限收集後，輸出、ZIP 與 `.sha256` 只有提高權限的系統管理員或 SYSTEM 能開啟，請以提高權限的命令提示字元複製出來。
- **最近修改檔案的 Hash**：`filesystem_7days.csv` 計算 SHA-256 時改以不跟隨連結的方式開檔（使用者設定檔中的連結不會再讓收集器開啟其他檔案或網路路徑；經連結的檔案 `SHA256` 留空）。
- **捷徑的殼層項目清單**：捷徑、現場收集的捷徑與 Jump List 內的連結會以 ShellBags 的解碼器解析 LinkTargetIDList（最多 64 個項目、4,096 字元，損壞的清單不影響其餘欄位），新增 `IdListPath` 與 `IdListKinds`；LinkInfo 沒有路徑且清單完整解碼、路徑乾淨時（ZIP 內的項目、完整且無控制字元的網址、只有伺服器名稱的網路位置 `\\server`、控制台、應用程式等；名稱為 `.`、`..` 或含控制字元的項目一律不採用，且每個候選路徑都須通過最後的嚴格檢查：拒絕 `\\?\`、`\\.\` 等裝置路徑、含 `:` 或 `?`、空標籤或非標準 IPv4 寫法（如 `\\2130706433`）的伺服器名稱、DOS 裝置名稱（`NUL.txt`、`CON`、`COM1.log`）、含保留字元或以空白、句點結尾的名稱，以及有亂碼、被截斷或位於 ZIP 內的網址）`Path` 改取自殼層項目清單並在 `ParserNote` 註明；名稱本身像路徑、共用資料夾或網址的項目只保留 `IdListPath` 與註記，不產生 `Path`，自動 Jump List 若有 DestList 路徑仍以其為 `Path`。共用解碼器另將 `The Internet` 根資料夾命名，且不再把搜尋結果等 0x1F 屬性檢視項目誤讀為資料夾 GUID（ShellBags 同樣適用）。Fact Store 規則版本升至 24。

## [0.32.0] — 2026-12-26

> 本版主題：**不需系統管理員權限，也能從其他工具收集的 Windows 資料讀出更多證據**。KAPE、Velociraptor、CyLR 與手動複製的資料夾或 ZIP，現在可讀出捷徑、Jump List、排程工作、Run 機碼與服務、UserAssist、ShellBags、USN Journal、SAM 帳號、Amcache 與 ShimCache，並新增外接媒體與反鑑識工具兩條規則。既有 CSV 欄位不變；`summary_v3` 新增選用的 `windows_host` 物件。Fact Store 規則版本提高，既有案件第一次開啟時會重建 facts。

### Security / Hardening
- **暫存資料夾刪除**：案件、分析、暫存、離線登錄檔與 ESE 的暫存資料夾，只有在根目錄解析到預期位置時才刪除，子項目一律相對於已固定的上層 handle 開啟。遇到重新解析點、身分變更、共用或權限錯誤時停止刪除並警告，其餘項目保留。舊的清理流程不再清除硬連結共用的唯讀屬性。
- **`scheduled_tasks.xml`**：收集的排程工作 XML 拒絕 DTD 與超過 32 層的巢狀結構，並限制大小與 fact 文字；達到上限時案件顯示載入警告。其他輸出不變。
- **`system_info.txt` 的 `Hostname:`**：只讀第一行，移除控制與格式字元，最長 63 字元（UAC 為 253）。第三方資料夾根目錄的 `system_info.txt` 不當作收集輸出。

### Added
- **內建唯讀登錄檔讀取器**：由離線 SOFTWARE、SYSTEM、NTUSER.DAT、UsrClass.dat、SAM 與 Amcache.hve 讀取，不需系統管理員，也不使用 `reg load`。未正常關閉的登錄檔以新格式 `.LOG1`／`.LOG2` 交易記錄在記憶體中補齊，不修改證據；舊格式記錄不重播，並留下警告。
- **資料夾與 ZIP 的新 facts**：
  - 捷徑（各設定檔 Recent 與 Desktop 的 `.lnk`）：目標路徑、網路共用、磁碟類型、磁碟標籤與序號、目標時間。
  - Jump List：自動與自訂目的地，含各筆 DestList 存取時間。
  - 排程工作：`Windows\System32\Tasks` 的每個 `Exec` 動作成為 `ScheduledTask` fact，`GH-TASK-001` 適用；工作 URI 與檔名不符時標示。
  - Run 機碼、Winlogon 與服務。
  - UserAssist（由檔案總管啟動的程式，含次數與最後執行時間）與 ShellBags（開啟過的資料夾與完整路徑）。
  - USN Journal：讀取原始 `$J`（含收集工具編碼的 `$UsnJrnl:$J`），以同磁碟區的 `$MFT` 還原完整路徑。保留最新 50,000 筆，另外最多保留 150,000 筆較舊的建立、刪除與更名紀錄，並回報保留與略過的確切數量。
  - SAM：本機帳號的建立（近似）、最後登入、密碼設定與失敗登入時間、登入次數，以及內建群組成員。絕不讀取密碼雜湊或相關資料。
  - Amcache 與 ShimCache：改由內建讀取器讀取，不再需要系統管理員；讀取失敗或交易記錄無法補齊時，才以複本 `reg load` 作為備援。
  - SRUM：未正常關閉的資料庫（`JET_err -550`）在分析工作區的私有複本上以 `esentutl` 重播旁邊的 `SRU` 交易記錄，證據檔案不變。
- **`windows_host` 摘要**：`summary_v3` 新增選用的 `windows_host` 物件，來自離線 SOFTWARE／SYSTEM 或現場收集的 64 位元 HKLM 機碼（記錄於 `system_info.txt`，也取代不可靠的 `OS:` 行）。Basic AI 遮罩會遮蔽電腦名稱與含路徑的主機資訊；Strict 移除整個物件。
- **`GH-USB-001`**（Medium）：由捷徑與 Jump List 找出從抽取式、光碟或非系統固定磁碟開啟的檔案，列出磁碟序號、標籤、代號與時間範圍。部分 USB 隨身碟會回報為固定磁碟，因此序號與系統磁碟不同的其他固定磁碟也會列出。
- **`GH-ANTIFOR-001`**：Eraser、SDelete、BleachBit、CCleaner、PrivaZer、Timestomp、SetMACE 的執行或存在，以及 `cipher /w:`、`fsutil usn deletejournal`、`vssadmin delete shadows` 等破壞性指令。抹除或竄改時間的工具執行或破壞性指令為 High，清理工具執行為 Medium，只有存在紀錄為 Medium 或 Low。

### Fixed
- **長路徑移動拆散登錄檔與交易記錄**：檔案因路徑過長移到 `__longpath__` 時，登錄檔與其交易記錄、SRUM 資料庫與其記錄現在一起移動，不分大小寫。先前在一般 TEMP 下可能少了 ShellBags。

### Known Limitations
- **暫存資料夾刪除**：新的刪除方式尚未在 Windows 7 實機測試。
- **USN Journal**：最多 200,000 筆 facts，在 32 位元 Windows 7 上記憶體用量較高。
- **外接媒體規則**：現場收集的捷徑尚未轉為 facts，因此 `GH-USB-001` 實際上只對資料夾與 ZIP 有效；沒有留下捷徑或 Jump List 的裝置看不到。未解析 USBSTOR、MountedDevices 與 setupapi。
- **反鑑識規則**：指令比對近似 cmd 與 PowerShell 的引號規則，不展開變數、不解碼 `-EncodedCommand`、不追蹤 `-File` 指令碼；印出或混淆的指令可能漏報，少數情況會誤報。
- **SAM**：只讀內建群組，不讀自訂的本機群組。
- **舊格式 Amcache**：Windows 8 與 Server 2012 的舊格式 Amcache（`Root\File`、`Root\Programs` 以數字編號的值）不解析，案件會顯示 "schema variant?" 警告；先前版本同樣讀不出這種格式。
- **Amcache 備援**：以 `reg load` 讀取掛載登錄檔的備援路徑只以測試替身驗證，未以實際掛載測試。
- **其他工具的資料夾**：Velociraptor 以 `.idx` 記錄的稀疏檔案不會重建；舊格式登錄檔交易記錄不重播。
- **收集**：本機資料夾內的檔案符號連結仍可能被跟隨。
- **偵測涵蓋**：沒有線索不代表沒有異常。

## [0.31.1] — 2026-12-19

> 本版只修正一個問題：**特製或損壞的 Jump List 檔案會使收集停滯**。受影響版本為 v0.25.2 到 v0.31.0，建議升級。既有 CSV 欄位與 JSON schema 不變。

### Security / Hardening
- **Jump List 路徑掃描改為線性時間**：先前所需時間隨檔案大小的平方增加，一般使用者資料夾中一個 256 KB 的檔案約需兩分鐘，接近 16 MiB 上限的檔案可使收集實際上無法完成。現在每個檔案最多檢查 65,536 個文字位置，也不再保留超過上限的暫存路徑；達到上限時於 `Details` 註明。一般 Jump List 的輸出不變。

### Known Limitations
- 與 v0.31.0 相同。

## [0.31.0] — 2026-12-19

> 本版主題：**不改動證據，並找出更多 Windows 線索**。v0.23.0 到 v0.30.0 以系統管理員分析資料夾時，Windows 可能寫入證據中的登錄檔，建議升級。既有 CSV 欄位與 JSON schema 不變；新增收集檔 `loaded_modules.csv`。

### Security / Hardening
- **以系統管理員分析不再寫入證據**：Amcache 與 ShimCache 改由登錄檔及其交易記錄的暫存複本讀取。分析 CyLR 或 Velociraptor 的資料不再因 "Evidence source changed" 中止，被分析的資料夾維持不變。位於連結後方或網路路徑的登錄檔不讀取；其他程式正開啟寫入的登錄檔回報為無法讀取；無法讀取的交易記錄會略過並註明。
- **收集時不連線到證據指定的網路位置**：程序映像、檔案完整性、Startup、使用者設定檔、瀏覽器、Jump List 與記憶體分析的路徑若位於 UNC、WebDAV、網路磁碟或 subst 磁碟，或經由連結指向共用資料夾，均不開啟，列為 `Remote-NotRead` 或 `Redirected-NotRead`，並記入收集涵蓋範圍。程序映像與完整性檔案由同一個不跟隨連結的本機 handle 讀取。
- **簽章檢查只用快取憑證**：檢查證據的簽章時不再下載憑證中的網址。
- **Windows 規則的證據文字**：`BoundedWindowsEvidence` 現在替換 `|` 分隔符號、C0/C1 控制字元、Unicode 行與段落分隔、雙向文字與格式控制字元及單獨的 surrogate，截斷時不拆開 surrogate pair。

### Added
- **各程序載入的模組**：收集 `loaded_modules.csv`，含雜湊與簽章。新規則 `GH-MODULE-SIDELOAD-001` 找出有簽章的程式由使用者可寫或投放位置載入的未簽章模組。
- **網路連線 facts**：非 UAC 的 Windows 案件將 `network_connections.txt`（`netstat -ano`，含各語系輸出）轉為 `NetworkConnection` facts，PID 保留於 fact ID 與 `Details`。上限 5 MiB 與 50,000 筆連線，超過時顯示診斷；UAC 封裝內的同名檔案不採用。
- **`GH-NET-PRIVPORT-001`**：程式以不常見的已註冊連接埠連線到私有位址（含 IPv4-mapped IPv6）。程式同時符合 `GH-PF-SIDELOAD-001` 的強證據時為 High，並標示依完整路徑（`sideload=path`）或檔名（`sideload=name`）比對。連線與程序取自兩次快照，所屬關係是對照結果而非證明。
- **`GH-AUTORUN-002`**：隱藏的 Run 項目目標；較強的訊號優先，每個指令只列一次。
- **`GH-SECPRODUCT-001`**：執行中的程式使用第三方資安產品的名稱，但沒有該廠商的簽章。
- **載入時補回重要事件**：由 EVTX 補入收集 CSV 缺少的重要事件，不修改收集的 CSV 與匯出選取；較舊的涵蓋範圍與失敗的檢查每個案件只回報一次。
- **收集鎖定中的 Amcache**：一般複製被拒時，以系統管理員執行的收集直接由 NTFS 磁碟區讀取 Amcache 與 LOG1/LOG2，包含分散儲存的檔案。先前在目前的 Windows 上此步驟一律失敗，並以代碼 2 結束。

### Changed
- `GH-SVC-001` 的證據先列可疑服務；先前較新的正常服務可能將其擠出。
- Prefetch 證據優先列出可疑的系統 DLL 名稱，並修正磁碟根目錄路徑的判斷。
- Amcache CSV 步驟在登錄檔無法完整解析時回報失敗，沒有收集到登錄檔時回報略過；先前兩者都顯示已匯出。

### Fixed
- **Velociraptor ZIP 遺漏事件記錄**：暫存資料夾名稱過長，約一半的檔案被移到他處，名稱較長的記錄（TerminalServices、Windows Firewall 等）沒有事件。暫存資料夾改用短名稱，僅在 Windows 無法容納路徑時才移動檔案；檔名中的百分比符號可正確還原。未正常關閉的 SRUM 資料庫現在會說明無法讀取的原因。
- **Windows 7、Vista 與 Server 2008／2008 R2 的 ShimCache**：先前只顯示一列佔位資料；現在逐筆解析，含檔案時間與執行旗標。Windows XP 仍只以位元組掃描讀取。
- **Timeline JSON 匯出**：控制字元、Unicode 行與段落分隔及不成對的 surrogate 現在會跳脫；先前實際案件的匯出檔可能不是有效的 JSON。
- **暫存資料夾殘留**：`-analyze`、`-correlate`、`-diff`、`-graph` 結束或失敗後會刪除 %TEMP% 中解壓縮的證據與分析工作區。`-analyze` 未指定輸出路徑時保留含報告的工作區並顯示路徑；設定 `EVIDW_KEEP_WORKSPACE=1` 可保留資料夾供除錯。舊版留下的資料夾不會刪除。
- **Microsoft Defender 服務誤報**：事件已有完整路徑時，不再加入事件文字中於空白處截斷的路徑。
- **事件重複顯示**：時間軸與事件檢視每個記錄只讀一份 filtered CSV；分析資料夾中的複本不再使事件出現兩次。

### Removed
- 移除內部規劃文件與重複 `AGENTS.md` 的 Cursor 規則檔；目前行為以 `SPEC.md` 為準。
- 移除只在單一開發電腦上有效的自我測試；它在其他電腦上不檢查任何內容也會通過。

### Known Limitations
- **登錄檔**：Amcache 與 ShimCache 仍需以系統管理員執行；服務、Run 機碼與 `System32\Tasks` 尚未由原始檔案解析。
- **其他工具的資料夾**：其中的 LNK、Jump List 與 USN Journal 尚未轉為 facts；Velociraptor 以 `.idx` 記錄的稀疏檔案不會重建。
- **收集**：本機資料夾內的檔案符號連結仍可能被跟隨。
- **偵測涵蓋**：沒有線索不代表沒有異常。

## [0.30.0] — 2026-12-14

> 本版主題：**正確的時間與更少的誤報**。主機與分析主機時區不同的舊案件，重新載入後時間會改變。CSV 欄位與 JSON schema 不變。

### Added
- **服務規則辨識具名管道指令**：服務命令如 `cmd.exe /c echo x > \\.\pipe\x`（常見的 SYSTEM 提權手法）現在觸發 `GH-SVC-001` High。

### Changed
- **Windows 規則依證據分級**：正常主機的日常活動不再標為 High。`GH-RDP-001` 改為 Medium；`GH-SMB-001` 對 `C$`／`ADMIN$` 為 Medium、僅 `IPC$` 為 Low；`GH-EXEC-SUSPATH-001` 僅在由 Temp、Downloads 等投放位置實際執行時為 High，其他使用者可寫位置為 Medium，只有 Amcache／ShimCache 存在紀錄為 Low；`GH-PF-SIDELOAD-001` 只看 DLL 等模組，不再因資料檔觸發，投放位置為 High、其他為 Medium；`GH-SVC-001` 對單純缺少引號的路徑為 Low。Windows Defender 在 `ProgramData` 的元件不再觸發。

### Fixed
- **收集時間被當成分析主機的時區**：事件記錄、程序、BAM、Jump List 等收集 CSV 與 Unix 文字 auth log 的時間沒有時區，原本以分析主機的時區解讀；主機與分析主機時區不同時，時間軸與跨主機關聯會整體位移且沒有警告。現在以受調查主機的時區換算：新收集記錄於 `collection_coverage.json` 的 `time_zone_id`，舊案件取自 `system_info_full.txt`，Unix 取自 `/etc/localtime`、`/etc/timezone` 或 `timedatectl`；找不到或只知道固定時差時顯示載入警告。Unix 未知時區以 UTC 解讀。GUI 的時間軸關聯改以 UTC 比較。
- **UTC 時間重複換算**：ShimCache、SRUM 與 UAC bodyfile 的 UTC 時間曾再被當成當地時間換算。帶時區的 ISO 格式 auth log 也不再遺失時區。舊版收集且沒有時區的 SRUM CSV 一律以 UTC 解讀。新產生的事件記錄 CSV 與這些時間一律寫為帶 `Z` 的 UTC。
- **已加引號的服務路徑誤報**：正確設定的服務曾因解析出的路徑沒有引號而觸發 `GH-SVC-001` High。
- **大型 Linux 登入記錄無聲略過**：超過 20 MiB 的 `auth.log`／`secure` 現在以串流讀取；超過 2 GiB 時顯示載入警告，過長的單行只保留開頭。

## [0.29.0] — 2026-12-14

> 本版主題：**直接分析其他工具收集的 Windows 資料，並修正遺漏最新事件的問題**。v0.28.0 與更早版本在事件記錄超過上限時會無聲遺漏最新的事件，建議升級；舊案件重新載入即可自動補回。CSV 欄位與 JSON schema 不變。

### Added
- **直接分析其他工具收集的 Windows 資料夾**：`-analyze` 與匯入功能現在依 Windows 原始路徑（如 `Windows\System32\winevt\Logs`）辨識資料，不需要先搬移檔案。適用於保留原始路徑的 KAPE、Velociraptor（`uploads\auto\C%3A\…`、`uploads\ntfs\…`）、CyLR 輸出與手動複製。讀取 38 種常用事件記錄、Prefetch、`$MFT` 與 SRUM，主機名稱取自事件記錄；其餘事件記錄以載入警告列出數量與範例。一份資料含多台主機、多個 Windows 磁碟或磁碟陰影複製時只分析其中一份，並警告應分開開啟的資料夾；其他位置中與本工具輸出同名的檔案不會被採用。解壓縮時因路徑過長而移動的檔案會還原原始路徑。Amcache 與 ShimCache 仍需以系統管理員執行；服務、Run 機碼與 `System32\Tasks` 尚未由原始檔案解析。已用公開的真實 KAPE 收集檔測試；Velociraptor 的路徑格式對照其官方測試檔，CyLR 對照其原始碼，兩者尚未以含事件記錄的真實收集檔驗證。

### Fixed
- **資料夾輸入的 MFT 上限**：`$MFT` 筆數達到 `MftMaxEntries` 時，資料夾輸入也會與封存檔輸入一樣顯示載入警告。
- **事件記錄超過上限時遺漏最新事件**：filtered CSV 每個 log 最多 `EventLogMaxEvents`（預設 10,000）筆，原本保留分析窗內**最舊**的事件且沒有警告，繁忙主機的事件調查時段可能整段消失。現在保留最新的事件，並為每種重要事件（服務安裝、排程工作、帳號與群組變更、清除記錄、Defender 偵測、RDP 驗證）另保留最多上限 1% 的較早紀錄。略過的筆數與時間範圍寫入載入警告與 `collection_coverage.json`；離線讀取 EVTX 時也列出早於分析窗、沒有時間，以及讀取期間遺失的事件數。
- **舊案件自動重讀**：舊版收集的 filtered CSV（50 列以上）若未包含同案 EVTX 的最後 5 筆事件，表示已被截斷；載入時改由 EVTX 重新產生並顯示警告，寫入分析工作區，不修改證據。
- **事件編號未檢查來源**：`GH-LOGCLEAR-001` 對編號 1102 不檢查 provider，遠端桌面用戶端等記錄的一般事件被誤報為 High「事件記錄遭清除」。現在事件編號與 provider 需相符才套用已知意義；例如 Application 中 EventSystem 的 4625 不再標為 `LogonFailed`，System 中 Kernel-Boot 的 25 不再標為 `RdpSessionReconnected`。沒有 provider 的列維持原有的動作名稱；`GH-LOGCLEAR-001` 則只接受 Security 記錄中沒有 provider 的 1102。

### Known Limitations
- **事件記錄上限**：每個 log 仍只讀分析窗（預設 7 天）內最多 `EventLogMaxEvents` 筆；略過的範圍列於載入警告，可調高設定後重讀。
- **其他工具的資料**：Velociraptor 與 CyLR 尚未以含事件記錄的真實收集檔驗證；Amcache 與 ShimCache 需以系統管理員執行；服務、Run 機碼與 `System32\Tasks` 尚未由原始檔案解析。
- **偵測涵蓋**：本版讓更多資料可讀，未新增偵測規則；沒有線索不代表沒有異常。

## [0.28.0] — 2026-12-13

> 本版主題：**證據可信度與 Unix 指令規則**。修正受調查主機上的使用者可偽造分析紀錄的問題（v0.27.0 與更早版本受影響），建議升級。CSV 欄位與 JSON schema 不變；既有案件請由原始收集資料重新分析。

### Security / Hardening
- **CSV 欄位換行可偽造整列紀錄**：所有 CSV 讀取皆為逐行，欄位內的換行（例如 audit `EXECVE` 參數或 journal 訊息）會使證據中的文字成為獨立的一列。寫入時換行改記為 `\n`／`\r`，Linux、macOS 與 Windows 收集與衍生的 CSV 均適用；BITS 工作清單（`ConvertTo-Csv`）同樣處理；`services.csv` 改以 WMI 直接查詢並加引號，不再依賴 `wmic`。以舊版產生的 CSV 不會改變，請由原始收集資料重新分析。
- **sudo 欄位順序**：強制 TTY、CHROOT、PWD、USER、GROUP、TSID、ENV、COMMAND 的實際順序與唯一性；順序不符時標記歧義並清空目標使用者。
- **sudo 續行信任**：journal 收集後依目錄、boot、PID、呼叫者 UID 分組及 Seqnum 排序，續行只影響最近的較早可信 sudo 非 PAM 邊界；audit 與所有 PAM 訊息不參與。相同 actor 的續行保留 `claimed_target`、有界 `continuation` 並清空目標；不可讀或不同 actor 記 `continuation_unreadable=1`；同鍵但非可信 sudo 程序（含缺 `_COMM`）的續行僅標 `continuation_unchecked=1`，保留目標且不加入文字。可信命令依讀入時是否 verified 各暫存最新 50,000 列，輕量紀錄每 UID 50,000 筆，全域為可信 sudo 200,000 筆、其他來源 50,000 筆；達限只影響被捨棄的命令，以及有紀錄遭捨棄之 UID 中較早的列並警告。讀完後評估 family 拒絕、截斷、無法排序及本檔超過 60 秒的覆蓋見證。保留 verified、可信程序降級、非可信列的優先順序；journal 去重不儲存訊息文字，首尾截取與文字續行上限均保護 surrogate pair 及百分比編碼。文字續行仍為單檔 256 行的盡力匹配。已知限制：使用者可在兩次 log 寫入間終止自己的 sudo，使偽造首段保持 verified；翻譯的 sudoers_locale、損壞欄位、未解碼壓縮 MESSAGE、journald rate limiting 可隱藏續行。verified 表示 journald 記錄到來自 sudo 程序的訊息，不表示目標與命令完整。
- **Guided Hunt 證據文字**：Unix 規則的 `detail=` 現在也會替換控制字元、換行與雙向文字控制字元。
- **journal 保留名額**：先選 journal 列，再以總上限 50,000 減去 min(10,000, 已選 journal 列數) 作為文字上限；CSV 仍先文字後 journal，沒有 auth 列的 journal 不佔用文字名額。避免 auth.log 偽造洪水排擠可信列；0.27.0 的偽造洪水保護僅涵蓋 journal 內部的列。

### Added
- **Unix 指令類 Guided Hunt 規則**：依 audit 執行紀錄、shell history 與 sudo 紀錄中的程式與參數比對，不做全文搜尋。新增 `GH-UNIX-CRED-001`（讀取 `/etc/shadow`）、`GH-UNIX-RECON-001`（linpeas、pspy 等列舉工具）、`GH-UNIX-PRIVESC-001`（sudo 可開 shell 的程式後出現 root shell）、`GH-UNIX-SSHKEY-002`（寫入 `authorized_keys`）、`GH-UNIX-PERSIST-004`（systemd 以 shell 背景執行程式）、`GH-UNIX-EXEC-001`（以動態載入器執行程式）、`GH-UNIX-IMPACT-001`（刪除備份或快照）、`GH-UNIX-IMPACT-002`（停用記錄或安全服務）、`GH-UNIX-ACCT-004`（刪除帳號或群組）；`GH-UNIX-PRELOAD-001` 另比對寫入 `/etc/ld.so.preload` 的指令。條件、嚴重度與限制見 SPEC。

### Fixed
- **audit 長參數**：核心將長參數拆成 `a2[0]`、`a2[1]` 時會接回；有引號的參數不再當成十六進位解碼（`chmod 4755` 原本顯示為 `chmod GU`）；參數上限由 256 提高為 2,048，仍不完整時在 Details 標示 `arguments_incomplete=1`。Details 值中的 `;` 與 `%` 改以 `%3B`、`%25` 表示，工作目錄名稱無法再偽造其他欄位。
- **audit `PROCTITLE` 參數邊界**：沒有 `EXECVE` 時，以 NUL 分隔的參數各自加引號，不再合併成無法分辨的空白。
- **audit 分組與惡意行**：中央 log 中不同 `node` 的相同事件編號不再併為一筆；過長或引號不成對的紀錄行不再使分析停滯。引號內的反斜線視為一般字元，名稱以反斜線結尾的資料夾不再遮蔽後面的執行檔欄位。
- **sudo 等包裝指令的合併短選項**：`sudo -nu root …` 等寫法現在能找到實際執行的程式；大量變數指派的 history 不再拖慢分析。
- **單一檔名不再使整份封存檔載入失敗**：`tar -c .` 產生的 `./` entry、TAR 檔名中的反斜線（如 `a\..\b`）、檔案 `A` 與目錄 `a/` 並存、以空白（含 U+00A0 等 Unicode 空白）或換行結尾的檔名、`CON .txt` 類裝置名稱、無結尾斜線的長目錄與重複的長檔名均可載入。名稱衝突者另存、僅大小寫不同的目錄合併時均產生載入警告；`../` 與絕對路徑仍拒絕。封存檔內既有的 `uac_archive_entries.csv` 不再被覆寫，大量重複檔名不再造成平方級探測，過長檔名縮短時保留副檔名。
- **外層資料夾使持久化與 process link 消失**：UAC 封存檔外多一層資料夾且有過長路徑時，證據根目錄停在外層，`uac_persistence.csv` 等會無聲缺少；現在會進入該層並一併移入 `__longpath__`。無法進入（多台主機、外層名稱過長或資料夾輸入）時產生載入警告，指出應開啟的資料夾。
- **Journal 公平選檔**：Auth 與 Event 共用 System／Login／Other 的 32／16／16 名額與 family 輪替，未用名額可轉用，避免大量 subordinate UID 或單一使用者 archive 排擠系統與登入證據。先讀系統與各使用者最新檔，再讀其餘系統封存檔，Other 最後；未讀警告加入各類別數量，Event 列舉失敗不再靜默忽略。
- **解壓縮移至 `__longpath__` 的 journal**：依 `uac_archive_entries.csv` 的原始路徑分類、排序與連結續行，並以資料夾雜湊驗證；沒有該檔時以雜湊比對已知的 journald 目錄，仍無法確認者列為 Other 並警告。移動後仍超過 Windows 上限的檔名會縮短，不再使整份 UAC 壓縮檔載入失敗；所有檔案都移至 `__longpath__` 時不再把它當成外層資料夾。
- **UAC sudo 無終端機紀錄**：修正未記錄 `TTY`、以 `PWD=` 或 `CHROOT=` 開頭的 sudo 命令遭略過；`Terminal` 留空，非首欄的 `TTY=` 與偽造或重複欄位仍標記為不明確，不採信目標使用者。

### Known Limitations
- **規則準確率尚未量測**：新的指令規則以 CAM-LDS 資料集開發，尚未用未見過的資料測試，也缺少含 audit 與 shell history 的正常主機資料，誤報情形仍待確認。
- **指令規則只看文字**：路徑中的萬用字元、長字串中的變數、`$'...'`、shell history 中 `cd` 後的相對路徑、以管線送入 shell 的腳本、以 PID 執行的 `kill` 與改名的工具不會命中；完整清單見 SPEC。
- **文字 log**：原始 log 中單獨的 CR 字元仍會將該輸入行切開；本機使用者可用 `logger` 寫入假的文字 sudo 列，因此這類列單獨最高為 Medium。
- **ZIP 檔名**：.NET 無法讀取的特殊檔名仍可能使 ZIP 載入失敗。

## [0.27.0] — 2026-12-11

> 本版主題：**Linux/macOS（UAC）分析深化**：原生 systemd journal 解析、`/proc` 行程連結與隱藏 PID、Linux/macOS Guided Hunt 規則、binary wtmp/btmp/utmp。只新增輸出，既有 Windows 輸出欄位與 schema 不變，無相容性變更。

### Security / Hardening
- **攻擊者可控文字一律視為資料**：Unix 規則的 Summary 與 evidence 皆有上限（每則 label 256 字元、最多 10 組、衝突候選最多 5,500 bytes），超出部分以 `(+N more …)` 標示；所有 Unix hypothesis 標註主機寫入的證據為資料而非指令。
- **偽造行與錨定**：`ls` 換行注入產生的 `/proc` 偽造行保留並以 `exe_conflict` / `cwd_conflict` 分開標記，改由 `GH-UNIX-PROC-CONFLICT-001` 呈現（任一候選可疑時 Medium）；隱藏 PID 的 `GH-UNIX-ROOTKIT-001` 維持 High 並列出全部候選，真實候選優先排序。行程連結、cron、systemd（含 XDG、`*.wants`／`*.requires`）、launchd、`rc.local`、`ld.so.preload` 與 `authorized_keys`（含 `/etc/passwd` 列出的家目錄，排除 `/tmp` 等共用暫存目錄）皆錨定於收集根目錄的 `[root]`，複製進 `[root]/tmp/...` 的檔案不再產生線索。
- **Cron 本體與命令分類**：週期 cron 腳本先交由有界串流讀取器（每檔 1 MiB、每行 16 KiB、每命令 4,096 字元、最多 8 行續行）處理；註解行在續行合併前移除，二進位樣式的本體去除控制字元後仍會掃描。命令以線性、引號感知的子句／管線切分器判斷：指令位置、`sudo`／`env` 等包裝、`sh -c` 第一個命令、依序生效的變數指派、下載後執行與直譯器是否讀取 stdin。新增 `GH-UNIX-PERSIST-002`（掃描未完成，Medium）與 `GH-UNIX-PERSIST-003`（cron 腳本中的網路下載指標，Low）。
- **Journal auth 信任**：journal 登入列僅在 journald 可信欄位（`_UID`、`_COMM`、`_EXE`、`_TRANSPORT`）一致時標 `Origin=verified`；sudo 欄位歧義、invalid UTF-8、`do_syslog` 截斷的長行與可疑使用者／遠端一律為 `unverified`。已驗證列在 auth 列上限中保有獨立名額，偽造的 `logger` 洪水無法擠掉真實登入。文字 `auth.log` 支援 RFC 3339／ISO 時間戳（含逗號小數）。
- **ACCT-003**：帳號變更線索的 Medium 需 `uid:0` 且 `_EXE` 與識別字相符（`adduser`／`addgroup` 僅接受系統目錄的 perl 直譯器）。

### Added
- **Linux/macOS Guided Hunt 規則**：於 `src/Analysis/GuidedHunt.Unix.cs`（與拆分後的 `GuidedHunt.Unix.Auth.cs`、`GuidedHunt.Unix.Persistence.cs`、`GuidedHunt.Unix.Activity.cs`、`GuidedHunt.Unix.Helpers.cs`）新增 16 條 ATT&CK 對應的 Unix 調查線索規則與 `GH-HYP-UNIX-*` hypothesis 範本，僅消費 UAC 與共享 `Process` facts，不輸出自動 verdict：
  - SSH 暴力破解：`GH-UNIX-SSHBRUTE-001`（單一 `RemoteIP` 累計 ≥ 10 次**嚴格早於** `SshLoginAccepted` 的有效時戳失敗登入；依 auth trust 分級：journal `origin=verified` 且無旗標為 High，無 `origin` 鍵的文字列為 Medium 並於 Explanation 提醒本機使用者可偽造文字日誌，`origin=unverified` 或帶 `user_suspicious=1`／`remote_ambiguous=1` 旗標一律不計入成功登入）、`GH-UNIX-SSHBRUTE-002`（單一 IP ≥ 50 次失敗且無有效成功登入，含無時戳失敗，Low，Summary 列出前 5 個 IP）。
  - 帳號與群組：`GH-UNIX-ACCT-001`（非 `root` 之 UID 0 帳號，High）、`GH-UNIX-ACCT-002`（`password_state=empty` 且互動式 `LoginShell`，Medium）、`GH-UNIX-ACCT-003`（`UacAudit` `AccountCreated`/`GroupCreated` 或 `UacJournalEvent` `useradd`/`groupadd`/`usermod`，Medium）。
  - 持久化：`GH-UNIX-SSHKEY-001`（`root` 的 `ssh-authorized-key` 或第一個經 %-unescape 的 `options=` 欄位含 `command=`，Medium）、`GH-UNIX-PERSIST-001`（cron／systemd／rc-local／launchd 指向 staging／隱藏路徑或命中可疑命令樣式，High；`cron-periodic-script` 套用 Debian `run-parts` 檔名規則 `^[A-Za-z0-9_-]+$`，略過 `.placeholder` 與含 `.` 的檔案）、`GH-UNIX-LAUNCHAGENT-001`（macOS `launchd-agent`／`launchd-daemon` 執行檔位於標準系統與 `/Applications/` 之外且未由 `GH-UNIX-PERSIST-001` 命中，Medium）、`GH-UNIX-PRELOAD-001`（`/etc/ld.so.preload` 項目，High）。
  - 執行、行程連結、Rootkit、反鑑識與 Web Shell：`GH-UNIX-SHELL-001`（`UacShellHistory`／`UacAudit` `ProcessExecutionObserved` 命中 `reverse-shell` 或 `download-exec`，High）、`GH-UNIX-ANTIFOR-001`（`history-tamper` 需具備明確修改動作，或破壞性 `/var/log/` `log-tamper`，High；單獨出現 `journalctl --rotate`／`--vacuum-*` 時降為 **Low** 並標註可能為例行維護，與其他竄改樣式或 `HISTCONTROL=ignorespace` 併發時升為 **High**）、`GH-UNIX-PROC-001`（`Process` `Executed` 的 Unix 絕對 staging／隱藏路徑，不誤觸 Windows 路徑，Medium）、`GH-UNIX-PROC-002`（`UacProcessLink` `ProcessExeLink` 目標為 `(deleted)`：位於 staging／隱藏路徑為 High，其餘為 Low 並提示檢查近期套件更新 `check for recent package upgrades`）、`GH-UNIX-PROC-003`（`UacProcessLink` `ProcessCwdLink` 位於 `/tmp`、`/var/tmp`、`/dev/shm` 或隱藏 staging 目錄，Medium；同 PID 的 exe 亦屬 staging 或 deleted 時為 High）、`GH-UNIX-ROOTKIT-001`（`UacHiddenProcess` 具對應 `/proc/<pid>/exe` 的隱藏 PID 為 High，ATT&CK `T1014, T1564`，Summary 列出 `<pid> -> <target>[ (deleted)]` 並記錄無 exe 連結之 race PID 忽略筆數；僅有 race PID 時不觸發）、`GH-UNIX-WEBSHELL-001`（`UacWebServer` HTTP 200 命中 web shell 查詢鍵／函式或上傳目錄腳本，High）。
  - 超出初始規格的樣式延伸：`python2 -c` / `python3 -c`（搭配 `socket`）、絕對路徑管線目標 `| /bin/sh` / `|/bin/sh` / `| /bin/bash` / `|/bin/bash`、緊湊型 `base64 -d|sh` / `|bash` 管線，以及 URL 編碼的 `system%28` 與 `eval%28`。
  - 輔以無 regex 的線性命令與子句比對（上限 4,096 字元）、`UacAuth` Details %-unescape 信任解析、Unix staging 路徑判斷（排除 `.`、`..`、`/.well-known/` 與 XDG `~/.local/bin/`、`~/.local/share/flatpak/` 前綴），並於 `IRCollectSelfTests` 補齊 26 項 Unix Guided Hunt 與 UAC 行程連結自測。
- **UAC process links 與 hidden PIDs intake**：`UacProcessLinkDeriver` 解析 UAC 3.x `live_response/process/` 下的 `running_processes_full_paths.txt`（及 `ls_-l_proc_pid_exe.txt`）、`ls_-l_proc_pid_cwd.txt` 與 `hidden_pids_for_ps_command.txt`（每檔上限 50,000 行、單行 4,096 字元，線性切分 `/proc/<pid>/(exe|cwd) -> ` 並保留含 ` -> ` 的目標路徑、清理控制字元並於 Details 跳脫分隔符），衍生 `uac_process_links.csv` 與 `uac_hidden_processes.csv`（後者附帶已知 exe 目標與 deleted 狀態）；經 `UacProcessLinkNormalizer`（`Source=UacProcessLink`，actions `ProcessExeLink` / `ProcessCwdLink`）與 `UacHiddenProcessNormalizer`（`Source=UacHiddenProcess`，action `HiddenProcessObserved`）進入 Fact Store、GUI **Basic Info** 分頁、Correlation 來源選單、HTML/Summary 計數與 `uac_evidence_index.csv`（`normalized-source`）。
- **UAC native journal events**：從 UAC 收集的 `.journal` / `.journal~` 解析 allowlisted identifier 與 emerg..err 優先級項目，衍生 `uac_journal_events.csv`（header 連結的 entry 與線性掃描合併、壓縮欄位僅計數不解碼）；已解析的 journal 檔在 evidence index 標為 `normalized-source`。Journal 中的 sshd/sshd-session/sudo/su/login 一律併入 `uac_auth_events.csv`（`Origin` / `Journal*` 欄位標記來源，可與文字 auth.log 重複）；已移除文字/journal 語意抑制。
- **UAC binary login databases**：`uac_login_events.csv` 現可解析 UAC 收集的 Linux glibc binary `wtmp` / `btmp` / `utmp`（little-endian、384-byte `struct utmp`）；採錨定路徑（`root`/`[root]` 下 `var/log`、`run`/`var/run` 的 canonical 檔名）、每種資料庫獨立 100k 列預算並以輪替檔由新到舊、檔內由尾到頭保留最新紀錄；僅在**目前** `wtmp`/`btmp` 或對應 binary 檔完整解析時才抑制 `last`/`lastb`/匹配的 `utmpdump`；時鐘異常紀錄保留 `epoch-utc-implausible`；不支援的壓縮輪替檔與格式不符檔仍為 `indexed-raw`。 輪替檔的日期後綴若不是真實日期或晚於分析當日（UTC）加一天的時區緩衝，排在最後；超過 16 個輪替檔時，警告會列出未讀的檔案；跳過紀錄或讀取失敗的檔案不算完整解析，不會抑制文字來源；文字來源只被同一收集包（同一外層資料夾）的二進位檔抑制；負的 `tv_sec` 保留為 `epoch-utc-implausible`。上限：每種二進位資料庫 100k 列、每種最多 16 個輪替檔、每檔最多讀 64 MiB，加上文字來源 100k 列，`uac_login_events.csv` 最多約 400k 列。

### Fixed
- **Unix Guided Hunt 實測與審查修正**：
  - `GH-UNIX-SSHBRUTE-001`：僅將具備有效時戳且**嚴格早於** `SshLoginAccepted` 的失敗登入計入 10 次門檻（無時戳或同時戳不再誤判為先前失敗；無時戳失敗仍計入 `GH-UNIX-SSHBRUTE-002`），並改為每個 IP 排序一次後二分搜尋，消除 O(N×M) 平方耗時。
  - `GH-UNIX-SSHKEY-001` / `UacPersistenceDeriver`：`ssh-authorized-key` 的 `Details` 改為先寫 `options=` 再寫 `comment=`，並對兩者值套用 `%`/`|` /`;`/`=` 的 %-escaping；規則端僅取第一個 `options=` 並單次解碼，防止 comment 注入假 `options=command=...`。
  - `GH-UNIX-PERSIST-001`：`cron-periodic-script` 套用 Debian `run-parts` 檔名規則，消除 `/etc/cron.{hourly,daily,weekly,monthly}/.placeholder` 與 dotfile 的全機誤報。
  - `GH-UNIX-ANTIFOR-001`：`history-tamper` 改為按 shell 子句檢查明確修改動作（刪除／覆寫／導向／連結至 `/dev/null`／`unset HISTFILE`／`HISTSIZE=0`／`HISTFILESIZE=0`／`history -c`／`history -w /dev/null`／`set +o history`，以及搭配其他竄改的 `HISTCONTROL=ignorespace`），消除 `find / -name .bash_history ...` 類搜尋命令誤報；例行 `journalctl --rotate` 與 `--vacuum-*` 單獨出現時降為 Low。
  - Unix staging 路徑判斷排除 XDG 標準使用者前綴 `~/.local/bin/` 與 `~/.local/share/flatpak/`（`/tmp`、`/var/tmp`、`/dev/shm` 及其他隱藏段維持旗標）。
  - `GH-UNIX-WEBSHELL-001`：Summary 措辭改為 `distinct remote(s):`，涵蓋僅有 `RemoteName` 的請求列。
- **UAC auth events**：OpenSSH ≥ 9.8 的 `sshd-session[PID]:` 登入字串現可與 `sshd` 一併解析。
- **UAC login events**：`utmpdump` 與 binary utmp 的 `RUN_LVL` / `BOOT_TIME` 紀錄中，`ut_host` 是核心版本（例如 `6.1.0`），先前會被當成 `RemoteAddress`；現改寫入 `Details` 的 `kernel=`，只有 `LOGIN_PROCESS` / `USER_PROCESS` / `DEAD_PROCESS` 與 btmp 紀錄填入遠端欄位。

### Known Limitations
- **Shell 混淆**：alias、函式、`${IFS}`、拆開的變數（`A=cu; B=rl; $A$B`）、`c\url`、編碼後的 `eval`、直譯器單行程式與超過兩層的命令替換不會被追蹤，只得到 `GH-UNIX-PERSIST-003` Low 或沒有線索。
- **偽造行取捨**：在非隱藏 PID 上偽造一行 exe 連結，會把 `GH-UNIX-PROC-002` High 降為衝突 Medium（風險目標仍列出）；保持 High 會讓任何人都能替任意 PID 偽造 High。
- **未涵蓋的持久化**：沿用原有行為的既有 cron 腳本遭修改、僅放在 systemd `ExecStartPre` 的 payload，以及收集範圍不含的路徑（例如未收集 `/root`）不會產生線索。
- **Journal**：壓縮欄位只計數不解碼；`unverified` 列仍可能是真實事件，需人工判讀。

## [0.26.4] — 2026-12-09

> 本版主題：**舊產品名稱清理**。輸出欄位與 schema 結構不變，無相容性變更。

### Changed
- **舊名稱清理**：記憶體擷取／分析紀錄（`memory_*.json`）的 `args_governance_note` 文字改稱 9SEC Evidence Workbench（欄位不變）；JSON Schema `$id` 改指向 `9-Security/Evidence-Workbench`；`.cursor/rules/ir-collect-agents.mdc` 改名為 `evidence-workbench-agents.mdc`，`AGENTS.md`、`.gitignore`、fixture README 與程式註解同步改用新名稱。C# namespace `IR_Collect` 與 DPAPI entropy 刻意保留（後者變更會使既有加密金鑰無法解密）。

## [0.26.3] — 2026-12-09

> 本版主題：**操作 log 改用新產品名稱**。無資料格式或相容性變更。

### Changed
- **操作 log 檔名**：EXE 旁的操作 log 由 `logs/ir_collect.log` 改為 `logs/9SEC_EvidW.log`，與 EXE 名稱一致（`BuildInfo.LogFileName`）；GUI／主控台提示同步更新。升級後舊的 `ir_collect.log` 不再寫入，可自行保留或刪除。

## [0.26.2] — 2026-12-09

> 本版主題：**發布封裝修正**。工具功能與 v0.26.1 相同，無相容性變更。

### Fixed
- **Release checksum sidecar**：`PackageRelease.ps1` 產生的 `.zip.sha256` 改用 LF 換行（`sha256sum` 格式），Linux／macOS 可直接 `sha256sum -c` 驗證；既有各版 Release 的 sidecar 已重新產生為相同格式（雜湊不變）。

## [0.26.1] — 2026-12-09

> 本版主題：**Settings 完整性與文件校準**。無相容性變更；新增的三個設定預設值與 v0.26.0 行為相同。

### Fixed
- **Settings 完整性**：`CollectionZipCompression`、`EventLogMessageFormatBudgetSeconds`、`RecentFileScanMaxSeconds` 原本只能在 `config.ini` 修改，現在可在 **Advanced → Settings** 設定，並由 `ConfigManager` 提供預設值（`Fastest`／`90`／`120`，與既有行為相同）。主控台與 `filesystem_7days.csv` 截斷列的提示改指向 Settings。新增自測 `ConfigManager_collection_tuning_keys_have_defaults_and_normalize`。
- **範例案卷自測**：`GuidedHunt_demo_case_trips_expected_rules` 改從目前目錄與 EXE 目錄向上尋找 `docs/sample-case`；review EXE 在 `%TEMP%` 執行時原本找不到範例而靜默通過，現在會實際執行，且在原始碼 checkout 中缺少範例時判定失敗。
- `CommandHelper` 的程式註解更正為實際的參數處理方式（固定字面參數或上游驗證值，未套用 `EscapeArgForCmd`）。

### Changed
- **文件校準**：README（雙語）、docs/README、SPEC、ARTIFACTS、CORRELATION_ARCHITECTURE、SECURITY、雙語使用手冊與 FIELD_SOP、SMOKE_RUN、REGRESSION_RUN、DEMO 對齊 v0.26.0 程式行為：Diff 需先按 **Compare**、Summary 實際區塊順序（Load warnings 改為載入對話框）、Correlation 選單完整項目、GUI 分頁實際名稱、CLI 預設輸出位置與完整 exit code、記憶體 preset／驗證模式值、analyst workflow 存放位置、`system_info.txt`、WMI 網路來源、瀏覽器範圍、`collection_timing.txt`、normalizer 實際行為與 ShellBags 已內建解析；`summary_v3`／`correlation_v1`／`graph_v1` JSON Schema 補上程式實際輸出的欄位與型別（Key/Value 計數陣列、可為 null 的 `source_evidence_sha256`）。`CURSOR_ENGINEERING_PLAN` 的本機絕對路徑改為相對連結。未變更程式行為。

## [0.26.0] — 2026-12-04

> 本版主題：**安全強化**。含設定相容性變更，升級前請先看下方 **Changed** 的第一點。

### Security
- **系統工具與 DLL 載入**：allow-list 內的系統工具一律以 `%SystemRoot%\System32` 絕對路徑執行；`cmd.exe` 包裝改為 `/d /v:off /s /c "…"`（停用 AutoRun 與延遲展開），子程序設定 `NoDefaultCurrentDirectoryInExePath=1`；`reg save`／`reg export` 直接執行 `reg.exe` 並依 argv 規則加引號。組件宣告 `DefaultDllImportSearchPaths(System32)`，啟動時 best-effort 呼叫 `SetDefaultDllDirectories`（不支援的系統略過）。
- **出站 HTTP(S)**：AI／Upload 在建立請求前強制 TLS 1.2，無法設定時拒絕送出；不主動要求 TLS 1.3，避免作業系統不支援時握手失敗。端點須為 `https`，`http` 僅限 loopback（以 IP 解析判斷；IPv4-mapped `::ffff:127.0.0.1` 不算）；不跟隨重導向，3xx 視為錯誤。
- **Registry**：`HKEY_USERS` 子鍵只接受 SID 格式，輸出路徑限制在 registry 輸出目錄內；UsrClass／ShellBags 區分「存在／確認不存在／探測錯誤」，只有確認不存在才略過，探測錯誤仍嘗試收集。
- **System.Data.SQLite 載入門檻**：要求 `System.Data.SQLite.dll` 為 Signed-Trusted 且版本 ≥ 1.0.118.0，並存的 `SQLite.Interop.dll` 也須 Signed-Trusted；有 `System.Data.SQLite.dll.config` 或 `PreLoadSQLite_*`／`No_PreLoadSQLite` 覆寫時拒絕載入。驗證完成才預載 interop，驗證時的檔案鎖保持到程序結束，首次連線後再核對已載入的 interop 模組。此門檻降低 DLL 植入風險，但無法保證惡意原生碼不會先執行初始化程式。
- **API 金鑰**：`AiApiKey`／`UploadApiKey` 以 DPAPI（目前使用者）加密存於 `config.ini`（`dpapi:` 前綴）；舊版明文仍可讀取，下次儲存時加密。解密失敗時保留原密文，Settings 新增 **Clear**。匯出設定改為序列化受保護內容，不再複製現場 `config.ini`。Settings 移除 `VirusTotalApiKey`。
- **記憶體外部工具路徑**：只接受 `X:\...` 或 UNC `\\server\share\...`；拒絕相對、磁碟相對、根相對、加引號，以及 `\\?\`、`\\.\`（含 `\\?/`、`\\./`）裝置命名空間路徑。
- **明文金鑰提醒**：`config.ini` 仍有明文 `AiApiKey`／`UploadApiKey` 或已停用的 `VirusTotalApiKey` 時，GUI 啟動會顯示提醒，log 記錄金鑰名稱（不含值）。工具刻意不在載入時自動加密，因為它常在受調查主機上執行（含 CLI 蒐證），DPAPI 會把金鑰綁定到該主機，也會改寫現場的 `config.ini`；請在自己的電腦上於 Settings 儲存以加密。
- **DLL 搜尋順序說明與記錄**：`SetDefaultDllDirectories` 無法套用（系統不支援或呼叫失敗）時改寫入 log 警告，不再靜默略過；SQLite interop 預載失敗時，錯誤碼 `126` 會附上「找不到原生相依檔」的說明。SECURITY 與使用手冊補充此設定的副作用（EXE 旁的原生相依檔不再以名稱載入）、限制（無法保護 `Main` 之前載入的 DLL）與部署建議（從僅管理員可寫入的目錄執行）。
- **SQLite 簽署者釘選與撤銷檢查**：System.Data.SQLite 的 managed 與 interop DLL 都必須由官方簽署者簽署（組織以 `Mistachkin Systems` 開頭、EV 註冊號 `364617-96`、管轄 Oregon／US），且憑證鏈須終止於官方使用的 DigiCert 根憑證，不再接受任何受信任的簽署者或本機自行加入的根憑證；簽署者以 DER 逐一讀取屬性比對，並取自同一次 `WinVerifyTrust` 驗證的結果；`SQLite.Interop.dll` 新增 FileVersion ≥ 1.0.118.0 下限。載入前以僅快取方式檢查憑證撤銷（不連網），已撤銷即拒絕，無法判定時記錄後接受。驗證後才出現的 interop 候選檔會在載入前被拒絕。證據收集用的簽章狀態（`file_integrity.csv` 等）不變，仍不做撤銷檢查以免在受調查主機產生網路活動。
- **CI**：第三方 Actions 以完整 commit SHA 釘選，工作流程權限為 `contents: read`，checkout 不保留憑證；self-test 結果檔可正確上傳。

### Fixed
- **Settings 儲存失敗**：寫入 `config.ini` 或 DPAPI 加密失敗時，Settings 視窗會顯示錯誤並保持開啟，不再靜默丟失變更。
- **`-graph` maxDepth 驗證**：`maxDepth` 非正整數（如 `two`、`0`、`-1`、`2.5`）時改回傳 usage error（exit code `2`），不再靜默改用預設深度 2 或 1；新增自測 `GraphCli_max_depth_rejects_non_positive_or_non_numeric`。
- **Execution artifact 檔名來源**：`ExecutionArtifactCollector` 的 Amcache／SRUM raw 檔名改由 `ArtifactNames` 常數推導，消除 `SrumLog`／`SrumJrs` 未使用常數與字面字串重複；輸出路徑不變。

### Changed
- **使用者可見的相容性變更**：AI／Upload 端點須改為 `https`（loopback 除外）；`config.ini` 移到其他使用者或電腦後須重新輸入 API 金鑰；記憶體工具路徑須為完整限定路徑；未符合上述條件的 SQLite 部署會停用 SQLite 功能（GUI 仍以記憶體 Fact Store 運作）。
- **文件校準**：README（雙語）更正 AI redaction profile 預設為 `Basic`（非選用關閉）、ForensicStrict 的 Deep Scan 阻擋與記憶體 handoff 略過皆為可調整的預設值；補上 `--collect` 別名、`-analyze -`（stdin）與 `-graph` maxDepth 規則；USER_MANUAL 同步；SPEC「DFIR 現場保護」交叉引用改指 `docs/README.md`。
### Known Limitations
- **SQLite 簽署者釘選**：釘選條件取自官方 1.0.114／1.0.115 版的簽章憑證；本版未能取得 ≥ 1.0.118 的官方版本實測。若新版憑證欄位或根憑證不同，SQLite 會停用（fail closed）並在 log 寫明原因，GUI 改用記憶體 Fact Store。
- **撤銷檢查**：只用快取資料，多數情況結果為「無法判定」而接受；主要能攔下快取中已有的撤銷紀錄。
- **Publisher trust**：release EXE 具 `nine-security Inc` Authenticode 簽章及時間戳，publisher certificate 仍為本機自簽，未建立公有 CA 信任鏈。

## [0.25.2] — 2026-08-17

### Added
- **Jump List OLE-CFB intake**：`.automaticDestinations-ms` 現在會以唯讀、有界限的 OLE Compound File reader 重組 FAT、DIFAT、miniFAT、directory、regular stream 與 mini stream，再從各 LNK stream 擷取目的地；CFB 鏈循環、越界、截斷與過大串流皆 fail-soft 並保留 parser warning。非 CFB 的 `.customDestinations-ms` 與損壞容器仍保留 bounded LNK／文字 fallback。

### Changed
- **Jump List 目的地涵蓋與 provenance**：文字 fallback 擴充至 A-Z 磁碟、UNC、HTTP(S)、known-folder 與磁碟根目錄；`jump_lists.csv` 的 `Details` 會標示 `Parser`、`Fallback` 與 `ParserNote`，`JumpListNormalizer` 會將降級狀態傳入 Fact `FallbackUsed`／`ParserNote`。每檔不再靜默只取前 10 筆，改為最多 4,096 個去重目的地並在到達上限時明確告警。本機 29 個 AutomaticDestinations（其中 2 個具可比較記錄）對 JLECmd path recall 為 **162/172（94.2%）**，原 v0.25.1 為 140/172（81.4%）。
- **Jump List 差異驗證可觀測性**：`scripts\DiffValidate.ps1 -Kind jumplist` 更新為 CFB/target reader 說明，並列出最多 10 個未命中的 reference path，便於區分容器重組問題與 shell-item/IDList coverage gap。

### Fixed
- **非零偏移 LNK 掃描**：修正 `TryParseLnkLocalPath` 回傳絕對位移造成後續 LNK 被跨過；`bytesConsumed` 現為相對於 LNK 開頭，並驗證 ShellLink CLSID、LinkInfo 長度與邊界，降低偽 header 與越界誤讀。

### Known Limitations
- **Jump List shell-item/IDList**：目前尚未完整解碼 shell namespace／Target IDList，因此 known-folder GUID、搜尋虛擬資料夾、USB shell namespace 與少數需逐段組裝的路徑仍可能無法重現。raw Jump List 必須保留供 JLECmd 或其他專用工具交叉驗證；94.2% 是本機資料集的觀測值，不代表其他主機的保證召回率。

## [0.25.1] — 2026-08-16

### Changed
- **文件規格校準**：將 README、SPEC、ARTIFACTS、文件索引與雙語使用手冊對齊已發布的 `v0.25.0`；補齊 UAC canonical/hash artifacts、CLI alias、release ZIP checksum sidecar 與正式簽章／時間戳 fail-closed 說明。未變更 collector、parser、schema 或分析行為。
- **執行檔發布名稱**：正式與本機建置 basename 統一為 `9SEC_EvidW.exe`。正式版在 staging 目錄以最終 basename 編譯、簽章與驗證後才升級，避免 PE `OriginalFilename` 漂移；本機與 `INCLUDE_TESTS` review build 改置於 `%TEMP%`，review EXE 在 gate 完成後清除，不再覆寫或污染專案根目錄的唯一正式 EXE。
- **BAT 入口縮減**：移除 `run_diff_validate.bat` 與 `run_endpoint_gate.bat`。`scripts\DiffValidate.ps1` 改為自行處理 reference-tool skip、review build 與清理；`publish_release.bat` 預設整合 regression、正式簽章／時間戳 build 與封裝，維持單一發布 gate。
- **Release package validation**：封裝前驗證 EXE FileVersion、PE `OriginalFilename`、Authenticode 簽章與時間戳；指定 `-Publish` 但缺少 GitHub CLI 時改為 fail closed，避免自動化誤報已發布。

### Security
- **Evidence source integrity**：folder/archive intake 必須完成逐檔 SHA-256 manifest，拒絕 reparse point 與不完整列舉；Fact Store build 前重驗 evidence digest 與各 normalizer input SHA-256。匯入證據內預置的 `fact_store.db` 只保留為 raw evidence，不直接還原成本案 facts。
- **Collector output preservation**：同 Evidence ID 的 output directory、ZIP 或 SHA sidecar 存在時在寫入前拒絕；ZIP/SHA 改由同目錄 staging 完成後才發布，失敗不覆寫既有證據。

### Fixed
- **Fact Store completeness visibility**：CSV 超過 100 MiB、500,000 列或讀取中斷時寫入 Load warnings 與 exports；persistent cache 重用時仍保留 normalization warnings。
- **CLI failure contract**：`-analyze` / `-correlate` / `-graph` 寫檔失敗回傳 `1`；collection 有 coverage gap 回傳 `4`，不再誤報完整成功。
- **MFT extension names**：`MftParser` 可從 resident `$ATTRIBUTE_LIST` 讀取 `$FILE_NAME` extension-record reference，以唯讀隨機讀取合併 Win32 長檔名並維持 parent/timestamp 一致；損壞 reference fail-soft。Non-resident attribute list 仍保留為已知邊界。

### Known Limitations
- **Jump List parser**：目前為 bounded MS-SHLLINK byte-scan，對本次 JLECmd 差異驗證 path recall 為 140/172（81.4%），尚非完整 OLE-CFB parser；raw Jump List 必須保留供外部工具交叉驗證。
- **Real-sample differential coverage**：本次 release gate 缺少可發布的完整 MFT、Prefetch、SRUM、Amcache 與 ShimCache 實體樣本，相關差異驗證明確 skip；合成 fixture 與 185 項 regression 均通過。
- **Publisher trust**：release EXE 具 `nine-security Inc` Authenticode 簽章及 DigiCert 時間戳，但目前使用的 publisher certificate 為本機自簽，未建立公有 CA 信任鏈。

## [0.25.0] — 2026-07-29

> 本版主題：**跨平台 UAC 證據收容、Case Diff、Fact Store 快取與 Forensic Strict 工作流程強化**。

### Added
- **UAC evidence intake**：GUI 與 `-analyze` / `-diff` / `-correlate` / `-graph` 可直接收容 folder、ZIP、TAR、TAR.GZ/TGZ。證據根目錄維持唯讀，archive/source digest、entry mapping、逐檔 SHA-256 evidence index 與 analysis workspace manifest 可稽核；支援的 Linux/macOS process、bodyfile、auth、auditd、system log、web log、package、network、account、shell history、persistence、journal/boot 與 login 來源會形成 bounded canonical CSV 及 facts，其他檔案維持 `indexed-raw`。
- **UAC executable hash facts**：新增 `uac_file_hashes.csv` 與 `UacFileHash` normalizer，收容 UAC `hash_executables` / `hash_running_processes` 的 MD5、SHA-1、SHA-256 checksum-path 與 named-digest 格式；保留 path、source kind、原始檔／行號及 parser envelope，並以 untimed 低信心 facts 支援 IOC、Diff、Correlation 與 Graph pivot，不形成執行或惡意 verdict。
- **Case Diff / Baseline Diff**：新增 GUI Diff 分頁與 CLI `-diff <baseline> <target> [out.json]`，輸出 `diff_v1` Added / Modified / Removed、雙側 provenance、coverage/freshness caveat 與有界截斷資訊。
- **Persistent Fact Store build cache**：Advanced Settings 可選啟用目前使用者 Local Application Data cache（預設關閉）；支援 exact `Reused`、filtered EventLog-only `Incremental`，其他變更或 cache 異常 fail-safe 回退 `Full`。
- **Low Impact / ForensicStrict 完整化**：新增輸出分類、系統碟警示、風險確認與預設二次確認；預設略過 enabled memory acquisition/analysis handoff、阻擋 Deep Scan／ZIP upload／AI Analyze，並將限制與 profile skips 寫入 coverage、Summary、HTML、`summary_v3`、`full_log_v3`。

### Changed
- **Read-only analysis workspace / atomic outputs**：folder/archive evidence root 不再承載 canonical、cache 或預設 CLI 報告；衍生資料寫入獨立 workspace 並以同目錄 temporary file 原子發布。
- **文件來源對齊**：現行文件統一使用 `9SEC Evidence Workbench`，明確區分 Windows live collection 與 UAC Linux/macOS evidence analysis；v0.22 舊規格標示為歷史文件，v0.25 WP-A/B/C 顯示實作狀態。

### Fixed
- **本機簽章憑證選擇**：跨 PowerShell 版本判讀 code-signing EKU，且只重用 RSA 私鑰實際可開啟的憑證，避免 `HasPrivateKey=true` 但 provider 已失效時產生 `NotSigned`。

## [0.24.2] — 2026-07-20

> 本版主題:**上手教學資產（合成範例案卷 + 雙語導覽）+ Prefetch 解析器 code-review 強化**。

### Added
- **合成教學案卷 + 導覽（Phase 4.2 教學資產）**:新增 `docs/sample-case/`——一個**手工合成、零真實證據**的雙主機案卷（WKSTN-07 工作站 + FILE-SRV01 伺服器,ASCII-only）,示範一條完整入侵故事(釣魚 → 從 `Temp` 落地執行 → Run 機碼持久化 → `C$` 管理共享橫移 → 兩台都清 Security 日誌),兩台主機以同一支 `invoice_update.exe` 的 SHA-1 相連。搭配雙語導覽 `docs/DEMO.md` / `docs/DEMO.zh-TW.md`,帶使用者把 `-analyze`／`-correlate`／`-graph` 端到端跑過(免提權、不碰 live 主機):`-analyze WKSTN-07` 觸發 4 條 Guided Hunt(`GH-EXEC-SUSPATH-001`／`GH-AUTORUN-001`／`GH-SMB-001`／`GH-LOGCLEAR-001`)、`FILE-SRV01` 觸發 2 條;`-correlate` 找出跨主機共享的 Hash 與 User;`-graph` 以該 Hash 為種子展開 18 節點/34 邊、深度 2 一路回溯到 `OUTLOOK.EXE` 釣魚源頭。刻意放的正常列(OneDrive、已簽章 7-Zip、System32、映射磁碟)不誤觸。新增整合兼漂移守門自測 `GuidedHunt_demo_case_trips_expected_rules`:載入這個 committed 資料夾跑真實分析管線,斷言上述規則 ID 與共享 Hash 皆命中,讓範例與 `docs/DEMO.md` 無法與程式碼靜默分歧。README(中英)加上「5 分鐘試玩」指路。

### Fixed
- **Prefetch 解析器強化（code-review 跟進）**：(1) **v30（Win10）run-count offset 標明為「推測、未驗證」** —— 原本與已驗證的 v31 共用 `0xC8` 的 `default` case,現拆出獨立 `case 30`,並在該版本(及 v17/v23/v26)的 `ParserNote` 附上「RunCount offset 為推測、未對 PECmd 差異化驗證」字樣(全部驗證樣本皆為 Win11/v31;Win10 樣本到手前不應假裝已驗證)。(2) **referenced-files 清單加上限 8192**,避免畸形/惡意 `.pf`(解壓上限 64MB)撐爆清單(normalizer 的 entity 本就上限 15;此為 parser 層的防護)。(3) 解壓 workspace 改用 `Math.Max(compress, fragment)` 較大值更穩健。(4) 精簡冗餘的 hash 長度檢查。新增自測 `Prefetch_handles_v23_and_malformed_inputs`(空檔/過短/無 SCCA → 優雅回 null 不丟例外;v23 分支 run count @0x98、1 個 last run @0x80 正確解析)。v31 解析邏輯不變,先前 80/80 vs PECmd 結果維持。

## [0.24.1] — 2026-06-16

> 本版主題:**Guided Hunt 規則 ×3（ATT&CK 對應）+ 分析層輸出的正式 JSON Schema**。

### Docs
- **分析層輸出的正式 JSON Schema（可呈堂/互通）**：新增 `docs/schemas/summary_v3.schema.json`、`correlation_v1.schema.json`、`graph_v1.schema.json`（JSON Schema draft-07）,讓第三方/法庭流程能驗證並消費 `-analyze`／`-correlate`／`-graph` 的輸出。新增漂移守門自測 `OutputSchemas_required_fields_present_in_generated_json`:實際產生的 correlation_v1／graph_v1 必須含 schema 標為 required 的每個欄位,使文件契約無法與程式碼靜默分歧。
- **README 補上離線分析 CLI**：`README.md` 與 `README.zh-TW.md` 新增「離線分析與關聯」段落,記錄 `-analyze`／`-correlate`／`-graph`／`-version`、每份輸出帶工具版本 + 證據 SHA-256 manifest、以及 Prefetch facts 與 Guided Hunt 線索（先前 README 只提到 `-c` 採集,未涵蓋本季新增的分析層 CLI）。

### Added
- **Guided Hunt 規則:事件日誌被清除（ATT&CK T1070.001;高訊號低誤報）**：新增 `GH-LOGCLEAR-001`,偵測 `EventLog:*` facts 中的 **Security 1102（稽核日誌被清除）** 或 **System 104（Eventlog 提供者的日誌被清除）**。清除日誌幾乎必然是反鑑識行為,severity High,附 hypothesis 範本(引導「誰、何時清的、缺口藏了什麼」)。新增自測 `GuidedHunt_flags_event_log_cleared`(1102 → 觸發;4624 登入 → 不誤觸)。
- **Guided Hunt 規則:可疑路徑執行（ATT&CK T1204 / T1036）**：新增 `GH-EXEC-SUSPATH-001`,當執行證據來源(Amcache／ShimCache／BAM／DAM／Process)的 `Path` 實體指向**使用者可寫/非標準位置的可執行檔**(Temp／AppData／Downloads／ProgramData／`$Recycle.Bin`／Public／PerfLogs,副檔名 .exe/.dll/.scr/.bat/.ps1…)時觸發。severity High,附 hypothesis 範本。新增自測 `GuidedHunt_flags_execution_from_suspicious_path`(Temp 的 evil.exe → 觸發;Program Files 的正常程式 → 不誤觸)。
- **Guided Hunt 規則:DLL side-loading（ATT&CK T1574.002,接上 Prefetch）**：新增 `GH-PF-SIDELOAD-001` 規則,偵測 Prefetch 執行 fact 載入了**使用者可寫/非系統路徑**的檔案(由 `PrefetchNormalizer` 的 `ReferencedFile` 實體判定——僅在載入自 Users／Temp／AppData／ProgramData／Downloads 時才有此實體)。對應 ATT&CK Defense Evasion / Hijack Execution Flow: DLL Side-Loading,severity High,附 hypothesis 範本。`BuildEvidenceLine` 強化:evidence 現在也顯示 `file=`(執行檔)與 `loaded=`(被載入的可疑檔案)。新增自測 `GuidedHunt_flags_prefetch_dll_sideload`(載入自 AppData 的 DLL → 觸發;單純系統載入 → 不誤觸)。把 v0.24.0 新增的 Prefetch 執行證據直接轉成可獵捕的訊號。

## [0.24.0] — 2026-06-16

> 本版主題:**新增 Prefetch (.pf) 執行證據解析器（80/80 對 PECmd 差異化驗證）**。

### Added
- **Prefetch (.pf) 解析器 + normalizer（新增執行證據 facts）**：Prefetch 原本只被原始複製、從未變成 facts（分析層缺口）。新增 `PrefetchParser`（Win8+ 的 MAM/Xpress-Huffman 壓縮容器經 ntdll `RtlDecompressBufferEx` 解壓 → 解析 SCCA 結構:執行檔名 @0x10、prefetch hash @0x4C、最多 8 個 last-run FILETIME @0x80、run count @0xC8(v30/v31)）與 `PrefetchNormalizer`（每個 last-run 時間一筆 `Source=Prefetch`／`Action=Executed` fact,帶 `FileName` 實體 + run count）；接入 `FactStore.BuildFromCase`（讀 `Prefetch/` 目錄）。`-parse prefetch <file>` CLI。**對真實樣本差異化驗證:60/60 完全一致 vs Eric Zimmerman 的 PECmd（執行檔名 + run count + last-run 時間全中）**;新增 `DiffValidate.ps1 -Kind prefetch`(對 PECmd 做 gate;實測 80/80 PASS)與自測 `Prefetch_parses_v30_and_normalizer_emits_executed_facts`。`FileName` 實體可與 MFT/Amcache 跨來源關聯（`-correlate`／`-graph`）。
  另抽出 **referenced-files**(執行檔啟動時載入的 DLL/檔案,filename-strings @0x64/size@0x68、檔案數 @0x58):**檔案數對 PECmd `FilesLoaded` 清單長度 80/80 一致**(harness gate 已含),fact details 帶 `RefFiles=N`;normalizer 並把載入自**使用者可寫/非系統路徑**(Users／Temp／AppData／ProgramData／Downloads,跳過 Windows／Program Files 噪音)的 referenced file 以 `ReferencedFile` 實體呈現(每筆上限 15)——對 DLL side-loading／惡意載入有訊號,且可跨來源關聯。

## [0.23.1] — 2026-06-15

> 本版主題:**Local Collect 收集速度大幅提升（實機驗證 ~16 分 → ~5.5 分）**，鑑識零妥協。

### Changed
- **事件日誌過濾跨 log 平行化（實測:Event Logs 為收集最大宗）**：實機計時顯示 `Event Logs` 達 **200.8 秒**（收集器總計 378 秒中最大宗）——因每個 log 各自吃滿 90 秒格式化預算、又**逐一序列跑**。`LogCollector.TryCollectFiltered` 改用 `Parallel.ForEach`（degree = min(4, CPU 數)）平行過濾各 log：每個 log 各自獨立的 reader + 輸出 CSV、各自的格式化預算,彼此不相干;`successCount` 改用 `Interlocked`、`Logger` 本就 thread-safe（`lock`）。對 live log 唯讀。預期 Event Logs 由 ~200 秒降到 ~單一最慢 log（~90 秒）。
- **打包壓縮改用 Fastest（預設；6.7× 快、體積僅 +2%）**：`PackDir` 原本對整個輸出（含 2.8 GB MFT）用 `CompressionLevel.Optimal`。實測 400 MB MFT-like 資料：**Optimal 43.6s→198MB vs Fastest 6.5s→202MB**（6.7× 快、僅大 2%）；對 ~3 GB 收集約由 ~5 分鐘降到 ~50 秒、體積幾乎不變。改為可由 `config.ini` 的 `CollectionZipCompression`（`Fastest`｜`Optimal`｜`NoCompression`）設定，**預設 `Fastest`**（live response 重速度；ZIP 為傳輸用暫存物）。打包時 console 提示目前壓縮等級。
- **收集每步加上計時**：`RunCollectorStep` 與打包步驟現在印出各步耗時（`[t] <step> done in N.Ns`），並把各步耗時（slowest-first + 總計）寫入收集輸出的 `collection_timing.txt`（GUI 模式不顯示 console，改由此檔取得），讓最慢的收集器一目了然、便於後續針對性優化。
- **事件日誌過濾大幅加速（不丟事件）**：`EventLogFilteredCsvExporter` 每筆事件呼叫 `record.FormatDescription()` + `LevelDisplayName` + `TaskDisplayName`（皆需載入發行者資源範本），在大型 log（尤其 Security）成為瓶頸——對真實 20 MB Security.evtx 實測 **113.7 ms/筆**（≈ 1 萬筆要 ~19 分鐘）。新增**每個 log 的格式化時間預算**（`config.ini` 的 `EventLogMessageFormatBudgetSeconds`，預設 90 秒；`0`=不限）：超過預算後仍**保留每一筆事件與完整結構化 EventData**（normalizer 實際使用的欄位、不受影響），僅把 message／level／task 的「人類可讀顯示字串」降級為便宜的結構化／數值等價值。實測降級模式 **0.1 ms/筆（約 1022× 加速）**，Security log 由 ~19 分鐘降到 ~90 秒。超出預算時於 console 提示。既有 EventLog normalizer 自測全綠（契約不變）。

## [0.23.0] — 2026-06-15

### Fixed
- **Local Collect 7 天檔案掃描加上時間上限（避免大型 profile 失控）**：`UserActivityCollector.CollectRecentModifications`（`filesystem_7days.csv`）原本遞迴掃 `C:\Users`+`Windows\Temp`+`ProgramData` 並對每個近期檔算 SHA-256，上限僅 500k 檔——在開發機（scoop／AppData 大量 cache）實測跑 24 分鐘仍未完。新增**牆鐘時間上限**（`config.ini` 的 `RecentFileScanMaxSeconds`，預設 120 秒；`0`=不限、完整掃描），超時即停並在 CSV／console 留一條誠實的 `[TRUNCATED…]` 註記；另多跳數個瀏覽器／Electron 快取目錄（GPUCache、ShaderCache、Service Worker、Crashpad、CacheStorage…）。實機驗證：原本卡住的 collection 現可完成（掃描 120 秒截斷、抓 4,246 近期檔、產出 ZIP）。新增自測 `RecentFileScan_respects_time_budget`。
- **ShimCache 新增離線 SYSTEM hive 檔案模式（Phase 2.3）**：`ShimCacheParser` 原本僅能讀 live registry，無法對 triage 取得的 SYSTEM hive 做解析或差異驗證。新增 `ParseFromHiveFile`（reg load SYSTEM hive、依 `Select\Current` 取 ControlSet、讀 `AppCompatCache` 值，與 live 模式共用解析邏輯；需提權）。`-parse shimcache <SYSTEM>` 與 `DiffValidate.ps1 -Kind shimcache`（對 AppCompatCacheParser 做 path recall）。
- **ShimCache 結構化 Win8/Win10 解析 + 每筆 LastModified（Phase 2.3）**：`ShimCacheParser` 原本只有 path byte-scan heuristic（無時間戳）。新增結構化 `00ts`／`10ts` entry 解析：自 header DWORD（或掃描簽章）定位首筆，依各 entry 自述長度逐筆走訪，還原 UTF-16 路徑與每筆 `LastModified` FILETIME（UTC）。優先走結構化路徑，無法辨識的舊版/未知格式才退回原 heuristic。新增單元測試 `ShimCache_structured_win10_entry_recovers_path_and_filetime`（合成 `10ts` value，斷言路徑 + FILETIME 還原）。
- **ShimCache 只讀正規 `AppCompatCache` 值（修真實 hive 上的假 fallback，Phase 2.3）**：差異化驗證實機發現 `Session Manager\AppCompatCache` key 下有三個值——`AppCompatCache`（真快取）、`CacheMainSdb`、`SdbTime`。`ParseKeyValues` 原本三個全解析：`CacheMainSdb` 被亂讀成裸 apphelp 檔名、`SdbTime`（96 B、無路徑）落入佔位分支設了 `FallbackUsed=true` 但無 note → 即使主值已解出 1,161 筆真實 entries，`-parse shimcache` 仍回 `fallback:true`、harness 一律 SKIP。改為只讀 `AppCompatCache` 正規值（與 AppCompatCacheParser 一致），消除假 fallback 與雜訊。`-parse shimcache` 另輸出 `rows[]`（每筆 `{path,LastModified}`）供時間戳抽查，`paths[]` 維持字串陣列供 recall 比對。修復後對真實 Win11 SYSTEM hive 驗證：**entries 1,024/1,024 完整涵蓋**、**path recall 對 AppCompatCacheParser 881/1,024 = 86%**、**還原 LastModified 873 筆**（過去 heuristic 為 0）。未填時間戳的 151 筆恰為封裝（Store）App entry——其在 AppCompatCache 中本就無 FILETIME；recall 的 ~143 筆差距亦為這些 Store moniker 的呈現格式與 AppCompatCacheParser 不同（雙方皆見同樣 1,024 筆，非漏抓），列為已記錄的次要差異。
- **Amcache 支援現代 schema（重大；現代 Windows 上原本解不出，Phase 2.3）**：差異化驗證發現 `AmcacheParser` 只查舊版分支 `Root\Programs`／`Root\File`，但 Win10 1607+／Win11 改用 `Root\InventoryApplication`／`Root\InventoryApplicationFile`——導致在**現代主機上回 fallback、零筆 file/program**（真實 Win11 hive 經 EZ AmcacheParser 解出 3,525 筆 file entries，我方原本 0 筆）。`Export` 改為先查現代分支、再退回舊版；分支不存在不再硬性 fail（讓另一 schema 接手）；並支援自 `FileId`（`0000`+SHA1）推導 SHA1。值欄位解析本就相容現代名稱（`LowerCaseLongPath`／`SHA1`／`ProgramId`）。修復後對真實 Win11 hive 驗證：**SHA1 recall 對 AmcacheParser 3,073/3,103 = 99%**（修復前 0）。
- **SRUM 改用原生 ESE reader（重大；原本完全不能用，Phase 2.3）**：差異化驗證發現 `SrumExporter` 透過 OLE DB ACE/Jet provider 讀 `SRUDB.dat`，但 SRUDB 是 ESE（esent／JET Blue）資料庫、ACE/Jet 只能讀 Access（JET Red）——即使裝了 64-bit ACE 2016 仍回 `Could not find installable ISAM`／`Unrecognized database format`，等於**在所有機器上都靜默退回 header-only、SRUM 功能從未真正運作**。新增 `EseReader`（直接 P/Invoke 系統內建 `esent.dll`，無外部相依；read-only + recovery off，可讀取複製出的 dirty DB），重寫 `SrumExporter` 以 ESE 逐表讀取（IdMap→SID/app 解析、App/Network 資源表）。對真實 `SRUDB.dat` 驗證：app rows 73,812（SrumECmd 73,808）、**distinct app 對 SrumECmd recall 684/684 = 100%**、UserId 正確解析為 SID。
- **MFT NTFS USN/fixup（重大正確性，Phase 2.3）**：`MftParser` 現在於讀屬性前套用 NTFS Update Sequence fixup（header 0x04=usaOffset、0x06=usaCount；還原每個 512-byte sector 末 2 bytes）。先前未還原 → 任何跨越 record offset 510-511／1022-1023 的欄位都會被 USN 覆蓋而毀損（差異化驗證實證：`tokenbinding.dll` 被讀成 `tokenbindi?g.dll`）。
- **MFT 取 Win32 長檔名而非 DOS 8.3（Phase 2.3）**：`$FILE_NAME` 解析改讀 namespace byte（content+0x41），依 Win32&DOS(3) > Win32(1) > POSIX(0) > DOS(2) 取最高者，而非用最後一個屬性覆蓋（先前會輸出 `ENTRIE~1.JSO` 而非 `entries.json`）。
- **差異化 harness UTF-8 讀取**：`DiffValidate.ps1` 改以 UTF-8 明確讀取我方 JSON 與 MFTECmd/LECmd/JLECmd 的 CSV（PowerShell 5.1 預設 ANSI 會把 CJK 檔名 mojibake 成假 mismatch）。
- 對真實 2.8 GB `$MFT`（280 萬筆）重跑差異化驗證：時間戳 **100%** 一致；檔名 real mismatch（gate）**= 0**。`DiffValidate.ps1-Kind mft` 改為 hardlink-aware（一筆 record 可有多個合法 Win32 名 → 我方名只要命中其一即算一致），並新增 `-MftCsv` 重用既有 MFTECmd CSV（免每次重跑 ~11 分鐘）。殘餘 78 筆（0.13%）為已記錄的 `$ATTRIBUTE_LIST` 涵蓋缺口：長 Win32 名存在延伸記錄、我方僅讀 base record（WinSxS `.cat`/`.manifest`），歸為 informational 非 gate 失敗，於 `MftParser` 程式碼註明為待補項。

### Added
- **GUI 開啟資料夾（Phase 4.1，把分析層接進 GUI）**：GUI 原本只能開 ZIP 案卷(`LoadCase`)。新增 **File 選單「Open Folder (triage)...」**(快捷鍵 Ctrl+Shift+O),以 Phase 3.1 的 `CaseManager.LoadCaseFromFolder` 載入任意 artifact 資料夾(他牌 triage 輸出／解壓案卷),與 ZIP 載入共用同一套後置流程(主機樹節點、load warnings、背景建 FactStore——抽成共用 `RegisterLoadedCase`)。新增 `BtnImportFolder_Click`(FolderBrowserDialog)+ `LoadCaseFolder`。已開 GUI 實機驗證:選單項出現、可選資料夾、主機節點正常載入。
- **證據雜湊 manifest + SBOM（Phase 5.2，報告↔證據密碼學連結 + 相依治理）**：資料夾分析(`-analyze`/`-correlate`/`-graph`)現在於**載入時(衍生任何 CSV 之前)** 對輸入資料夾每個檔案算 SHA-256,把報告綁回它實際消耗的證據。新增 `EvidenceManifest`(`HashFolder` → 每檔 {relpath,size,sha256} + 一個 rollup `evidence_digest`=對排序後 (relpath,sha256) 行再雜湊),`CaseData` 帶 `EvidenceFiles`/`EvidenceDigest`。`summary_v3` 新增完整 `evidence[]` + `evidence_digest`;`correlation_v1`／`graph_v1` 每台 host 帶精簡 `evidence_digest`+`evidence_file_count`(多機輸出不爆量)。真實驗證:對真實 `SRUDB.dat` 我方 SHA-256 與 Windows `Get-FileHash` **完全一致**;自測 `EvidenceManifest_hashes_inputs_and_summary_carries_digest` 以 `"abc"` 的教科書 SHA-256 做 known-answer。新增 `docs/SBOM.md`(相依宣告:esent.dll／wintrust.dll 系統 DLL、System.Data.SQLite.dll 僅在 Authenticode 受信任時載入、framework refs、bundled EZ tools 不入庫不在 runtime;build 釘選 csc + `build_common.rsp` lockfile + determinism 限制揭露)。
- **工具身分標記 + `-version`（Phase 5.1，可呈堂可重現性）**：新增單一版本真實來源 `BuildInfo`(`ToolName="IR_Collect"`、`Version` 一次性讀自執行組件 `AssemblyInfo.cs`,不再有第二處需同步),並把 `tool_name`／`tool_version` 寫進**所有機讀輸出**(`summary_v3`／`correlation_v1`／`graph_v1`／`full_log_v3`)——可呈堂要求:每份報告須宣告產生它的工具與版本。新增 CLI `IR_Collect.exe -version`(印工具身分 + 各輸出 schema 版本)。新增自測 `BuildInfo_version_matches_assembly_and_is_stamped_in_outputs`(版本對齊組件 + 序列化輸出含 tool_version/tool_name)。**可重現性說明(誠實揭露)**:本專案釘選的編譯器為 .NET Framework `v4.0.30319` csc(C# 5、pre-Roslyn),**不支援 `/deterministic`**,每次建置會嵌入新的 MVID/時間戳 → 無法達成位元層級可重現建置;`build_common.rsp` 的明確檔案清單即為釘選的建置輸入清單(lockfile)。逐檔雜湊的證據 manifest(報告↔證據的密碼學連結)與 SBOM／相依宣告列為後續增量 5.2。
- **多跳調查圖 CLI `-graph`（Phase 3.2b，深化）**：`InvestigationGraphBuilder.Build` 原本只有單跳(seed → 共現實體)。新增生產 CLI `IR_Collect.exe -graph <seedType> <seedValue> <maxDepth> <out.json> <folderA> [...]`:自 seed 實體 BFS 多跳展開(跨 ≥1 個資料夾)、節點/邊去重、每跳 fanout 預設 40 + 全圖 node/edge 上限,輸出新 `graph_v1` JSON(`nodes[]{type,value,depth,hosts}`／`edges[]{from,to,fact_count,host_count,hosts,sources,actions,first_seen,last_seen,depth}`,時間 ISO)。新增 `GraphCli`(可測 `BuildGraph(cases,seedType,seedValue,maxDepth,options)`)。新增自測 `GraphCli_multi_hop_reaches_sibling_via_shared_publisher`(兩個 Amcache file 共用 Publisher → 由 a.exe 經 Publisher 在 **depth 2** 才觸及 b.exe,證實真多跳而非單跳共現)。真實資料驗證:seed `User:S-1-5-18` depth 2 → 77 nodes / 147 edges,depth 分布 {0:1, 1:40, 2:36}(depth-2 節點僅經 depth-1 觸及),有界且正確序列化。
- **跨機關聯 CLI `-correlate`（Phase 3.2，深化多機關聯）**：關聯引擎(`SharedEntityPivotBuilder`／`InvestigationGraphBuilder`／`BuildTemporalCorrelations`)本就具備且可 headless 呼叫(自測已證),但**只有 GUI 入口、結果從不序列化**。新增生產 CLI `IR_Collect.exe -correlate <out.json> <folderA> <folderB> [...]`:以 Phase 3.1 的 `LoadCaseFromFolder` 載入 ≥2 個資料夾、各自建 FactStore,跑跨機 shared-entity pivot(預設 entity 型別 Path/Hash/User/IP/AppId)+ 時間桶關聯,輸出新 `correlation_v1` JSON(`shared_entities[]`／`temporal_correlations[]`,每筆含 host_count/hosts/sources/first_seen/last_seen,時間以 ISO-8601 字串而非 `/Date()/`)。新增 `CorrelationExport`(DTO + 序列化)、`CorrelationCli`(可測 `BuildReport(cases, types, options)`)。新增自測 `CorrelateCli_finds_shared_entity_across_two_folders`(兩台 host 共用同一路徑 → 該路徑為跨機 shared entity + correlation_v1 schema)。對真實資料端到端驗證:兩台各 90,051 facts → 435 shared entities(User 185 + AppId 250 上限)+ 500 temporal,共享 `User S-1-5-18`(85,248 facts)橫跨兩台,時間桶 ISO 正確。不需提權、不需 GUI。
- **分析層前門 `-analyze <folder>`（Phase 3.1，核心命題：不在採集上競爭、成為可信任的分析層）**：新增生產 CLI 模式 `IR_Collect.exe -analyze <folder|-> [out.json]`,可對「已採集好的 artifact 資料夾」(他牌 triage 輸出、或解壓後的 IR_Collect case)直接跑與載入 case 完全相同的 facts-only 關聯管線(`FactStore.BuildFromCase` + GuidedHunt),輸出 `summary_v3` JSON——不碰 live host、不開 GUI。`<folder>` 給 `-` 時從標準輸入讀資料夾路徑(吃標準輸入)。新增 `CaseManager.LoadCaseFromFolder`(不解 ZIP、不刪資料夾,read-only 重用 LoadCase 的掃描/MFT/EVTX 重建/ShellBags/fact_store.db 步驟;`mft_preview.csv` 載入抽成共用 `LoadMftFromPreviewCsv`)與 `AnalysisCli`(headless `BuildHeadlessSummary`,由 `store.Facts` 直接統計 source/entity/notes,不依賴 GUI helper)。本增量涵蓋 $MFT(raw 或 preview)、EVTX(離線重建)、以及採集器產生的 CSV。新增端到端自測 `AnalyzeFolder_ingests_artifacts_and_builds_summary`(合成資料夾 → 載入 → 建 facts → 序列化 summary)。
- **原始 hive/ESE 自動解析(Phase 3.1b)**:`-analyze` 遇到資料夾內有原始 `Amcache.hve`／`SYSTEM`／`SRUDB.dat` 但無對應 CSV 時,以 IR_Collect 自家(已驗證)解析器離線解析並寫出正規採集器 CSV,使**他牌 triage 包也能直接產出 Amcache/ShimCache/SRUM facts**。新增 `RawArtifactCsvDeriver`(於 `LoadCaseFromFolder` 掃描前執行;不覆寫既有 CSV;對需提權而 fallback 的 artifact 不寫檔、改記一條 load-warning 提示提權重跑)。為杜絕格式漂移,將 `ExecutionArtifactCollector` 三個 CSV 寫出體抽成共用 `ExecutionArtifactCsvWriter`(`WriteAmcacheCsvs`／`WriteShimCacheEntriesCsv`／`WriteSrumCsvs`),採集器與 deriver 共用同一格式。新增 round-trip 自測 `RawArtifactCsvWriter_amcache_output_is_consumable_by_normalizer`(合成 parse result → 共用 writer → `AmcacheNormalizer` 還原出 Path/Hash entity)。**驗證分工:SRUM 用原生 ESE reader、不需提權 → 對真實 `SRUDB.dat` 端到端自驗證通過(73,826 app + 16,225 network = 90,051 facts);Amcache/ShimCache 用 `reg load` 需提權,非提權時正確降級為 load-warning(待提權 `-analyze` 驗證)。**
- **解析器 fixture 語料庫（Phase 2.1）**：新增 `tests/fixtures/`，以位元組層級保存 IR_Collect 自有解析器的決定性測試樣本——LNK（Unicode/ANSI LocalBasePath + 截斷/無 LinkInfo）、MFT run-list（合法/over-claim 截斷/零長度 run）、SRUM 身分 blob（合法 SID / UTF-16 AppId / subAuth 溢位畸形），共 11 個樣本，含 `manifest.json` 與 `README.md`。每個已修復的解析器 bug 都有一個獨立於 inline 測試碼的常駐回歸守門。
- **語料庫產生器與漂移守門**：新增 `IR_Collect_review.exe -make-fixtures [dir]`（由 `FixtureCorpus.Build()` 決定性重建語料庫，預設 `tests\fixtures`）。`-test` 新增 `FixtureCorpus_*`：對每個已提交檔案以真實解析器驗證**並**在記憶體重建後做位元組相等比對，使已提交語料庫無法與產生器靜默漂移（已負向驗證：竄改一個 byte 即 FAIL）。Self-tests 共 115 項。
- **Phase 2.2 預備**：`manifest.json` 的 `requiresRealSample` 區段登錄無法忠實合成的容器格式（Amcache.hve、AppCompatCache、SRUDB.dat ESE、ShellBags、完整 $MFT）及各自對應的參考工具（AmcacheParser / AppCompatCacheParser / SrumECmd / SBECmd / MFTECmd），供差異化驗證 harness 使用。
- **解析器差異化驗證 harness（Phase 2.2）**：新增 `scripts/DiffValidate.ps1` 與 `run_diff_validate.bat`，把 IR_Collect 的**真實生產解析器**與 Eric Zimmerman 工具（LECmd / JLECmd）跑在同一批真實 artifact 上做差異比對。新增 review-build CLI `IR_Collect_review.exe -parse <lnk|jumplist> <file> [out]`（emit 穩定 JSON；因 winexe stdout 不可靠故支援寫出檔）。LNK 為硬性 gate：若 LECmd 取得 LinkInfo LocalBasePath 而我們未重現即 FAIL；僅靠 target IDList 解析者（我方目前不涵蓋）另計為 coverage note。實測本機 34 個真實 LNK：**22/22 一致、0 mismatch**、11 個 IDList-only。JumpList 為 informational：我方 byte-scan heuristic 對 JLECmd（完整 OLE-CFB 解析）的 path recall 約 53.7%，明確標示為 Phase 2.3 待補（非 gate 失敗）。Harness 在缺工具時 skip-with-reason（exit 3→wrapper 視為 pass），不靜默放行。
- **差異化 harness 擴及 SRUM / Amcache（Phase 2.3b/c）**：`-parse srum`（`SrumExporter.Export` → app rows ts/path/user）、`-parse amcache`（`AmcacheParser.ParseHive` → file rows path/name/sha1）；`DiffValidate.ps1` 新增 `-Kind srum`（對 SrumECmd `AppResourceUseInfo.ExeInfo` 做 app set-overlap recall）與 `-Kind amcache`（對 AmcacheParser FileEntries 做 SHA1 set-overlap recall），皆 informational。當我方解析器 fall back 時 skip-with-reason（**實測發現**：本機未裝 ACE OLEDB provider → 我方 SRUM 靜默退回 header-only，屬相依脆弱性；Amcache `ParseHive` 走 `reg load` 需提權）。`CollectLocalSamples.ps1` 改為連同 hive 交易紀錄（`.LOG1/.LOG2`）一起複製，讓參考工具能 replay dirty hive。
- **共用 jump-list 抽路徑**：自 `ParseJumpListFile` 抽出 `JumpListsCollector.ExtractJumpListPaths(byte[])`（生產與 `-parse` CLI 共用同一段邏輯，保證兩者不漂移）；行為與原 inline 合併邏輯等價，既有 jump-list 測試全綠。
- **MFT 差異化驗證（Phase 2.2 延伸）**：`-parse` 新增 `mft`（`MftParser.Parse` → 每筆 record 的 path 與 Std MACB 時間，上限 60000 筆，UTC 秒精度）；review-build 新增 `-dump-mft <drive> <outDir>`（以 `MftDumper` raw-extract `$MFT`，需提權）。新增 `scripts/CollectLocalSamples.ps1`（提權執行：raw dump `$MFT` + 以暫時 Volume Shadow Copy 複製鎖定的 Amcache.hve / SYSTEM / SRUDB.dat 到 `samples/`，事後刪除 shadow；`samples/` 已 gitignore，屬本機真實證物、永不入庫）。`DiffValidate.ps1` 新增 `-Kind mft`：以 EntryNumber join MFTECmd CSV，FILENAME 不一致為硬性 gate、時間戳為 informational。

## [0.22.2] — 2026-06-06

### Fixed
- **config.ini 機密 ACL 保護**：`ConfigManager.Save` 寫入後 best-effort 將 ACL 鎖到當前使用者（停用繼承、移除其他規則、僅授當前使用者 FullControl）；FAT/exFAT 等非 NTFS 優雅降級。降低明文 API key 在可預期位置被讀取的風險。
- **分析師匯出 CSV 公式注入中和**：新增 `CsvUtils.EscapeFieldForExport`（與收集端 `EscapeField` 分離、收集 CSV 維持位元穩定）；對開頭為 `= + - @ \t \r` 的值加 `'` 前綴。套用於 Timeline 匯出 CSV（其餘分析師匯出為 JSON，已安全）。
- **Registry SAM/SECURITY 失敗對稱**：`RegistryCollector` 不再因 SAM 在非 LocalSystem 下失敗而將整個 Registry 步驟標為失敗（與 SECURITY 一致處理）。
- **記憶體 handoff 引數治理註記**：`memory_acquisition.json` / `memory_analysis.json` 新增 `args_governance_note`，標明工具引數為操作者提供、未驗證，僅 `{OutputPath}`/`{OutputDir}` 受治理。
- **AI / Upload POST 連線洩漏修正**：失敗時釋放 `WebException.Response`，並帶出伺服器錯誤內文。
- **USN 串流寫檔（防 OOM）**：`CommandHelper.RunToFile` 改為串流 stdout 至檔案（不整段 buffer），含逾時、stderr 抽乾、exit code 檢查與失敗時清除半成品檔。
- **Jump List LNK Unicode 路徑**：`TryParseLnkLocalPath` 依 MS-SHLLINK 重寫，依 LinkFlags／LinkInfoHeaderSize 正確使用 `LocalBasePathOffsetUnicode`(0x1C) 或 ANSI(0x10)，修正現代 jump-list LNK 路徑讀錯。
- **MFT run-list 邊界**：`MftDumper.ParseRunList` clamp `end` 至 buffer 長度並逐 run 做邊界檢查，畸形/截斷的 record-0 不再丟例外（原本被吞掉→靜默截斷 $MFT）。
- **MFT fact action 正確性**：`MftNormalizer` 在 Created 無效退回 Modified 時，Action 改標 `Modified`（原本永遠標 `Created`，造成時間軸假建立事件）。
- **EventLog 5145 絕對路徑**：額外輸出 `ShareLocalPath + RelativeTargetName` 組成之絕對路徑，使 SMB 檔案存取可與 MFT/USN/Amcache 絕對路徑關聯（相對片段仍保留）。
- **SRUM SID 解碼**：`SrumExporter.DecodeIdBlob` 建 SID 前要求 revision byte=0x01 與正確長度，避免 UTF-16 AppId 文字被誤判成假 SID 字串。

### Changed
- **專案開源（MIT）**：原本僅釋出 binary 的公開鏡像改為發佈完整原始碼（`.gitignore` 改為追蹤 source、排除 build 產物/執行期狀態/證物）；新增 GitHub Actions CI（每次 push/PR build + 跑 self-tests）。

### Added
- **Regression 覆蓋**：`IRCollectSelfTests` 自 v0.22.1 起新增 10 項（config ACL、CSV 匯出中和、RunToFile 串流、記憶體引數註記 round-trip、LNK ANSI+Unicode、MFT run-list 邊界、MFT action、5145 絕對路徑、SRUM SID 辨識），共 114 項。

## [0.22.1] — 2026-06-06

### Fixed
- **Fact timebase 一致性（關聯引擎）**：MFT／ShellBags 之 fact 帶 `Kind=Utc`，EventLog／Process／Activity 為 naive-local，而 `DateTime` 比較忽略 `Kind`，導致跨來源關聯依主機 UTC offset 錯位。新增 `FactStore.ToComparableUtc`（naive=local→UTC、Local→UTC、Utc passthrough，MinValue/MaxValue sentinel 保留；與 `NormalizeFactTimeForJson` 匯出政策一致），並套用於 `FactStore.GetByTimeRange` 與 `SharedEntityPivot` 時間窗篩選／bucketing。**不**改寫各 collector 來源時間（MFT MACB 仍為 UTC，避免變更鑑識可見時間語意）。
- **External command 穩定性**：`CommandHelper.RunCore` 改為以背景執行緒抽乾 stderr、主執行緒讀 stdout，避免單一管線緩衝區塞滿造成的 deadlock；並加上逾時上限（5 分鐘）與逾時 kill，避免 `wmic`／`fsutil`／`systeminfo` 等卡住整個收集。
- **cmd 引數跳脫**：`EscapeArgForCmd` 修正——移除引號內錯誤的 `^&`／`\"`（前者注入多餘 `^`、後者會提早結束 cmd 引號狀態），改為去除非法的雙引號後，僅在含 metacharacter 時以雙引號包裹。
- **AI redaction ReDoS**：所有 redaction regex 加上 1 秒 `matchTimeout`，重寫有歧義的 `RxUnixProfilePath`；逾時時 **fail-closed**（整段以 `[redacted]` 取代，不外洩）。
- **`fact_store.db` 載入 fail-soft**：單一損毀／缺 `SchemaVersion` 的 fact 列改為略過並計數，不再丟棄整個案卷；僅在 schema 版本整體不支援或「有列但無一可讀」時硬性失敗。略過數以 Load warning 呈現，提示重建 Fact Store。
- **EventLog 缺時間事件保留**：`EventLogNormalizer` 對 `TimeCreated` 缺失／無法解析的列不再整列丟棄，改為以 `UnknownTime`／`Low` confidence 保留 fact 與其實體（含 `FallbackUsed` 與 ParserNote），避免遺失 4624／4769／5145 等高價值橫向移動事實。
- **Jump List 讀取強化**：`ParseJumpListFile` 修正忽略 `FileStream.Read` 回傳值（部分讀取殘留零尾被誤解析）並加上 16 MB 上限，避免使用者目錄下被竄改的超大檔造成 OOM。
- **Fact Store 併發安全**：以單一 lock 保護 `FactStore.Facts`／`EntityIndex` 的變更與讀取，避免背景重建（`AugmentFactStoreWithRebuiltEventLogs`）與 UI 端 pivot／graph／entity search 同時存取造成 `InvalidOperationException` 或讀到半建好的索引。
- **Entity search 結果上限**：Dashboard Entity search 對結果加上 5000 筆上限與截斷提示，避免廣泛實體在大型多主機 Fact Store 上把非 virtual ListView 灌爆造成 UI 卡死／OOM。
- **SQLite DLL 載入完整性驗證（防 DLL planting）**：`FactStorePersistence.GetSqliteAssembly` 在 `Assembly.LoadFrom` 前先以 `SignatureHelper` 驗證 `System.Data.SQLite.dll`，僅在 Authenticode 簽章 `Signed-Trusted` 時才載入；未簽章／不受信任／不存在一律拒絕並記錄原因（SQLite 功能優雅降級）。同時降低用過舊引擎解析不受信任瀏覽器 SQLite DB 的 CVE 曝險。

### Added
- **Regression 覆蓋**：`IRCollectSelfTests` 新增 10 項——cmd 引數跳脫、`fact_store.db` fail-soft（略過／不支援 schema／全毀）、fact 時間 UTC 對齊與混合 Kind 時間窗查詢、EventLog 缺時間保留、Fact Store 併發 append 交換語意與並行讀寫無例外、SQLite DLL 未簽章/缺檔拒載。

## [0.22.0] — 2026-04-09

### Added
- **WP-A 出站治理**：AI 與 ZIP 上傳各用 endpoint allowlist；空清單預設阻擋對應 POST。Summary → **AI Analyze** 可選 redaction profile（僅影響將 POST 之 JSON）；Summary JSON 檔與 ZIP 內文不改寫。
- **WP-E Collection mode profile**：Settings 可選 `Standard` / `TriageFast` / `ForensicStrict`；寫入 `collection_coverage.json` 與分析師匯出。`ForensicStrict` 阻擋 Local Collect 後 ZIP 上傳與 **AI Analyze**，並加強收集前風險提示（非零足跡承諾）。
- **WP-D Jump List 正規化**：`jump_lists.csv` 納入 Fact Store／Timeline／Correlation Source；BITS `RemoteName` 多段衍生實體；Unified Timeline 不再重複餵入 raw jump CSV。
- **WP-C ShellBags 第一階段**：產生 `Registry\shellbags.csv`、`ShellBagsNormalizer`、UI **ShellBags (parsed)**、Correlation/Timeline/Entity `Sid`。
- **Guided Hunt Pack v1 + 服務與身分跡證**：`ServiceNormalizer`；`logon_sessions` / `network_resources` / `server_connections` / `stored_credentials` / `kerberos_tickets` 納入 Fact Store overlay；ATT&CK 對映、可解釋規則（唯讀 facts）。
- **Memory handoff 一等公民**：sidecar `schema=*_v2`、preset／驗證／診斷欄位；Settings 擴充；Memory 可正規化回 Summary／export（仍不解析 dump 內文）。

### Fixed
- **Strict acceptance hardening**：`collection_coverage.json` 之 Event Logs 改為逐對 `.evtx` / `*_filtered.csv`；有 `missing` 時 overall 不誤標 `complete`。
- **Memory orchestration clarity**：analyst 面向輸出併列 `Coverage` 與 `Sidecar`；handoff 拒絕 case root／證物目錄為分析輸出路徑。
- **Summary / HTML / summary_v3 consistency**：跨來源 parser notes 一致；HTML 缺失計數不顯示 `-1`；`summary_v3` 缺失數以 `0` 表示。
- **Timeline graph handoff**：structured entity match 優先、分鐘級時間窗。

### Docs
- README、`docs/README`、SPEC、REGRESSION_RUN、SMOKE_RUN 與 acceptance 行為對齊。
- `USER_MANUAL` / `FIELD_SOP` 英繁雙語；SPEC 版本歷程詳載 v0.22.0 各工作包。

---

## [0.21.0] — 2026-04-08

### Added
- **Memory acquisition（collection-only）**：外部工具編排、`memory_acquisition.json` sidecar、`collection_coverage.json` 內 Memory 步驟與 `skipped_steps`/`missing_steps`、Settings 納入所有參數、平台收容與 Summary/HTML/summary.json/full_log_v3 可見性。
- **Regression / Release Hardening（part 1）**：新增 `run_review_regression.bat` 與 `docs/REGRESSION_RUN.md`，並擴充 `IRCollectSelfTests` 覆蓋 Phase 3 Event Log 1149/5145 行為、memory acquisition coverage downgrade、shared/related/investigation-graph/time-window synthetic pivots，以及 `summary_v3` / `full_log_v3` export-schema 穩定欄位。
- **Memory analysis handoff**：新增外部分析器編排、`memory_analysis.json` sidecar、`MemoryAnalysis\*` 輸出目錄、`collection_coverage.json` 的 **Memory analysis handoff** 步驟、Summary/HTML/`summary.json`/`full_log_v3` host 摘要可見性，以及 `IRCollectSelfTests` 對 memory-analysis coverage / export 的回歸驗證。
- **Endpoint gate**：新增 `run_endpoint_gate.bat`，將 `run_review_regression.bat` 與正式 `build.bat` 串成單一最終收斂入口；同時同步 AssemblyInfo / About fallback 與文件版本到 `v0.21.0`。

---

## [0.18.6] — 2026-03-13

### Fixed
- **Event Log**：可拉伸分隔線改為「資訊區(表格)」與「Per page」之間；Panel1=表格、Panel2=Per page+Event detail，不再在 Per page 與 Event detail 之間。
- **MFT View**：Path、Max size 標籤顯示完整（欄寬 50/80、MaximumSize 48/78），避免裁切為「Pat」「Max」。

---

## [0.18.5] — 2026-03-13

### Fixed
- **Event Logs**：Event ID、Source 標籤顯示完整（MaximumSize 放寬為 68/52），輸入框與 User/Contains/Apply/Reset 右移避免重疊。
- **Event detail**：資訊區可拉伸（SplitContainer Panel1MinSize/Panel2MinSize）、RichTextBox 垂直捲軸，內容可捲動不裁切。
- **MFT View**：標籤改為 Path / Min size / Max size 簡短不重疊；篩選列 AutoScroll、MinimumSize 使 Apply/Reset 在窄視窗下可捲動可見。

---

## [0.18.4] — 2026-03-13

### Fixed
- **Dashboard**：Correlation / Export 改圖示 50×50 並排；Entity search 上移、與按鈕間隔縮小。
- **Timeline Analysis**：Source/From/To 標籤不裁切、與控制項間隔 4–6px；Per page 不裁切、與下拉間隔剛好；一次到位欄寬與 MaximumSize。
- **MFT View**：Path/Min/Max 與輸入框間隔縮小、Path 固定 220px；Min/Max 篩選套用後 Refresh 生效。
- **Per page**：兩處分頁列標籤 MaximumSize 72、combo Left 84，不遮、間隔剛好。
- **Event Log 篩選**：Event ID / Source / User / Contains 標籤 MaximumSize、輸入框右移不遮；搜尋邏輯已確認正常。
- **Event detail View**：View 標籤不遮選單；按鈕與下拉選項文字一致；一律不顯示 "View:" 前綴（僅選項文字）。

---

## [0.18.3] — 2026-03-13

### Fixed
- **Timeline Analysis**：From: 標籤 MaximumSize、dtFrom 右移避免遮到日期框；To: 與日期框間距縮小（dtTo Left 442）；Source: 標籤 MaximumSize 58、comboSource Left 72 避免字顯示異常與遮到方框。
- **Per page**：MainFormTimeline 與 MainForm.CreatePagingBar 之「Per page:」標籤 MaximumSize 64、combo Left 84 避免遮到下拉框；分頁列後方控制項右移 8px。
- **MFT View**：Path 與輸入框間距縮小（標籤欄 82px）、Path 輸入框改固定寬 220px；Min/Max 與輸入框間距縮小（標籤欄 98px、輸入 82px）；套用篩選與 Reset 後增加 Refresh() 使 Min/Max Size 篩選正確重繪生效。

---

## [0.18.2] — 2026-03-12

### Fixed
- **Recent Files**：排除 desktop.ini、Thumbs.db；Recent 資料夾僅輸出 .lnk 至 CSV（符合 SPEC），避免只顯示一筆 desktop.ini。
- **Lnk Files (Dump)**：改為先依副檔名複製 .lnk 再取 FileInfo 寫 CSV，權限或 metadata 失敗時仍可產出 Dump，避免 Lnk Files (Dump) 為空。
- **MFT View**：篩選區改為 TableLayoutPanel，Path contains 不再遮住輸入；Min Size / Max Size 套用後呼叫 Invalidate 使篩選生效；Min/Max 防呆（僅允許數字、非負整數、Min≤Max 提示）；Min/Max 標籤欄寬 118px、MaximumSize 避免標籤遮住輸入框。
- **Timeline Analysis**：Source 標籤設 MaximumSize 避免遮住下拉；comboSource 與 From 間距調整；CSV/JSON 匯出按鈕同高、同 Margin、WrapContents=false 使按鈕對齊。
- **USN Journal**：篩選區改 Dock Top 僅佔實際高度不自動填滿；Reset 按鈕寬度 60px 避免「Reset」被裁切；Exclude/Include ComboBox 寬度 84px、IntegralHeight 避免選單字被遮。

---

## [0.18.1] — 2026-03-12

### Added
- **ArtifactNames**：集中產出檔名常數（`src/ArtifactNames.cs`），供 CaseManager、FactStore、MainForm、RuleEngine、Collectors、Normalizers 共用；含 `IsEventLogFilteredCsv`、`GetEventLogLabelFromFileName` 輔助方法；build.bat / build_release.bat 加入 ArtifactNames.cs。
- **ArtifactNames 擴充**：新增 ServicesCsv、UsnJournalCsv、Filesystem7DaysCsv、InstalledSoftwareCsv、RecentFilesCsv、JumpListsCsv、FileIntegrityCsv，並全面替換字串常數。
- **CSV 讀取上限**：CorrelationCsvHelper.ReadCsv 增加檔案大小上限 100MB、列數上限 500000，逾限記錄 Logger。

### Changed
- **讀取編碼**：凡確定為本工具產出的檔案（system_info、process_list、activity_timeline、autoruns、scheduled_tasks、EventLog *_filtered.csv、視覺化 txt、USN CSV），讀取改為優先 `Encoding.UTF8`，失敗再 fallback Default；CaseManager 讀 system_info.txt、MainForm 文字/CSV/XML、MainFormAnalysis、MainFormTimeline、MainFormVisualization、RuleEngine、ScheduledTaskNormalizer 已統一。
- **Logger**：寫入 log 檔改為 `UTF8Encoding(false)`（no BOM），與 SPEC 輸出一致。
- **空 catch**：Collector（DeleteOutputDirAfterZip 讀取）、RegistryCollector（EnableBackupPrivilege）、FactStore（MftMaxEntries 讀取）、RuleEngine（FindArtifactPath）、MainFormTimeline（process list / EventLog CSV 解析）、MainForm（GetArtifactPath、CountCsvRows、CountXmlTasks、ReadCsvRows）改為 `catch (Exception ex)` 並呼叫 `Logger.Warning`，便於除錯。
- **安全性**：LogCollector wevtutil 路徑改為 CommandHelper.EscapeArgForCmd；UsnCollector 磁碟代號驗證為單一 A–Z；拖放路徑正規化並拒絕含 `..`。
- **Auto Build Fact Store**：載入案卷時若開啟 Auto Build，改為 BackgroundWorker 背景執行，避免大案卷卡住 UI；完成後於 UI 執行緒寫入 FactStore 並 UpdateSummary。
- **CSV 解析**：MainForm.SplitCsvLine 改為委派 `CsvUtils.SplitLine`（RFC 4180，含 `""` 跳脫），與 CorrelationCsvHelper 一致。
- **Event Log 大檔**：LoadEventLogTabAsync 開檔前檢查 .evtx 大小，>50MB 則跳過並顯示提示。
- **Fact Store 建置中**：CaseData.FactStoreBuilding；Export/Entity Search 略過建置中主機；手動 Build 時設 flag 並於完成或失敗時清除。
- **證據 ID**：NormalizeEvidenceId 限制長度 64、僅允許英數字與 `-`/`_`。
- **ReadScheduledTasks**：讀取前檢查 XML 檔案大小 20MB 上限。
- **MainFormAnalysis**：MaxProcessListBytes / MaxScheduledTasksXmlBytes 常數取代魔術數字。
- **測試**：新增 CaseManagerTests.RunLoadCaseMinimalZip、RunBuildFromCaseMinimal；CommandHelperTests.RunEscapeArgForCmd、RunCommandHelperRunSafe；build.bat 加入 CaseManagerTests.cs、CommandHelperTests.cs。
- **規則引擎**：載入 ir_rules.json 後 ValidateAndSanitizeRuleFile（Id 空則補、Regex 逾 500 字元截斷並記錄）。
- **ConfigManager**：Import 僅接受 .ini、且目錄須通過 IsPathSafeForExport。
- **Settings**：VirusTotal / AI / Upload API Key 欄位改為 UseSystemPasswordChar。
- **Scheduled Tasks 分頁**：CreateScheduledTaskTab 以 ResolveArtifactPathFlexible 解析路徑，XML 逾 20MB 不載入。
- **規則引擎**：correlation_rules 的 condition.Regex 逾 500 字元時一併截斷並記錄（ReDoS 緩解）。
- **CaseManager**：LoadCase 於檢查 zip 存在後以 GetFullPath 正規化 zipPath。
- **文件**：README 設定檔段落補述 config.ini 敏感資料與檔案權限建議。

---

## [0.18.0] — 2026-03-12

### Added
- **File 選單「Clear all hosts」**：清除所有主機 Fact Store 改由 **File → Clear all hosts** 觸發，Dashboard 不再顯示「Clear Fact Store (all hosts)」按鈕。
- **Dashboard 右/下邊界**：結果表單 (listCorrelation) 於 Resize 時保留右、下各 24px 留白；最後一欄 (Hosts/Window) 設為 -2 填滿剩餘寬度，拉伸視窗時有明確邊界感。

### Changed
- **Global Correlation Overview**：移除「尚無案卷…」「建議以系統管理員…」「建議流程…」等說明文字，僅保留標題與按鈕區。
- **Dashboard 按鈕**：五顆按鈕統一為 300×50，上列 2 顆（Find Common Artifacts、Find Timeline Correlation）、下列 1 顆（Export full LOG JSON）；**Build Fact Store (all hosts)** 按鈕已移除。
- **Auto Build Fact Store**：預設改為勾選（ConfigManager 預設 `FactStoreAutoBuild=1`）；載入案卷時預設自動建置 Fact Store。
- **Entity search / Correlation 結果表**：Find Common Artifacts 與 Find Timeline Correlation 之最後一欄改為自動填滿 (-2)。
- **文件**：README/SPEC 更新建議流程、File 選單說明、Clear all hosts、Dashboard 邊界與按鈕說明；TODO 標註 UI 說明文字移除完成。

### Removed
- **Build Fact Store (all hosts)** 按鈕（改為載入時自動建置，Settings 可關閉）。
- **Clear Fact Store (all hosts)** 按鈕（改為 File → Clear all hosts）。

---

## [0.17.9] — 2026-03-06

### Added
- **Settings 對話框補齊**：AI API Endpoint、Upload Endpoint、Upload API Key、Event log days、Event log max events per log、Delete output dir after ZIP 均可在 Advanced → Settings 中設定（符合「所有可調選項均於 Settings 露出」）。
- **docs/IMPLEMENTATION_STATUS.md**：功能實作完整性檢查報告（Settings 補齊、About 版本、設計取捨與對照）；後續內容已整理進一般專案文件。

### Changed
- **Activity Timeline 日期防呆**：From/To 之 DateTimePicker 設 MinDate=1980-01-01、MaxDate=2100-12-31，避免無效年（如 026）；Apply 時若 From > To 自動對調並提示。
- **About / AssemblyInfo**：版本同步為 0.17.8（fallback 與 AssemblyVersion/AssemblyFileVersion）。
- **Settings**：表單增高以容納新欄位；VirusTotal API Key 說明改為「for future API use; Query VT opens browser」。

---

## [0.17.8] — 2026-03-06

### Security
- **VirusTotal**：右鍵「Query VirusTotal」僅接受 32（MD5）或 64（SHA256）字元十六進位 hash，不符時提示且不開啟瀏覽器，避免 URL/命令注入。
- **MFT 磁碟代號**：`MftDumper.NormalizeDriveLetter` 與 `RawDiskReader` 建構子強制驗證單一 A–Z，防止路徑遍歷。
- **設定匯出**：`ConfigManager.Export` 經 `IsPathSafeForExport` 拒絕寫入系統目錄（SystemDirectory、Windows、ProgramFiles）；回傳 `bool`，UI 於拒絕時顯示警告。
- **規則引擎 ReDoS**：`RuleEngine.SafeRegexIsMatch` 以 2 秒逾時執行規則/關聯之 Regex，逾時或 `ArgumentException` 視為不匹配。

### Changed
- **ConfigManager.Export**：簽名改為 `bool Export(string path)`，呼叫端依回傳值顯示成功或「Export refused」訊息。
- **docs/SECURITY.md**：更新為 v1.1，標註上述項目已實作。
- **docs/README.md**：補充「設定檔 (config.ini)」放置與匯出限制說明。

---

## [0.17.6] — 2026-03-06

### Added
- **CommandHelper.EscapeArgForCmd**：路徑／參數含 `"`、`&`、空格時跳脫後再傳給 cmd；RegistryCollector 之 reg export／reg save 改用此方法，避免路徑特殊字元破壞指令解析。
- **docs/SMOKE_RUN.md**：End-to-end smoke run 檢查清單（手動收集／匯入／檢視流程）。

### Changed
- **延遲分頁**：DeferredTab_Enter 兩處 `tab.BeginInvoke` 改為 `SafeInvoke`，與表單 Dispose 防護一致。
- **GetCaseRootPath**：`c.Artifacts.First()` 改為 `FirstOrDefault()`。
- **MainForm**：LoadNormalCsvData、TryLoadUsnJournalData、CreateActivityTimelineTab 之空 catch 改為 `Logger.Warning`。
- **CaseManager.LoadCase**：掃描解壓目錄時檔數上限 200000，達限記錄 log 並 break。
- **MainForm.CountFiles**：改為 `Directory.EnumerateFiles` 計數、上限 50000，catch 改為 `Logger.Warning`。
- **Event ID 掃描**：evtxFiles 僅單次迭代，移除多餘 `.ToList()`。
- **CODE_REVIEW**：CommandHelper 標為已處理；中期／長期項目結案。

---

## [0.17.5] — 2026-03-06

### Changed
- **分頁列**：所有 LOG 分頁與 Timeline Analysis 之分頁列改為 Dock Bottom，顯示於表格下方。
- **Code Review**：File.ReadAllLines 加檔案大小上限（Visualization 5MB、Analysis 50MB/20MB、CaseManager 5MB）；關鍵路徑空 catch 改為 `Logger.Warning`（Create*Tab、FactStorePersistence、MainFormAnalysis 關聯讀取）。
- **USN 篩選區**：單行 Contains→輸入→then Exclude→[+][Reset]；按 [+] 時該列結尾改為 [-] 並在下一列新增 [+][Reset]；篩選區可拖曳分隔線調整高度，依條件列數自動增高，預設僅一行（約 48px）。
- **延遲載入分頁**：內容掛上後以 BeginInvoke 執行 PerformLayout + Refresh，避免篩選區按鈕裁切（如 Reset 顯示為 Rese）。

---

## [0.17.4] — 2026-03-06

### Added
- **LOG 分頁 (五類)**：USN Journal、Activity Timeline、Event Log、Processes（及所有 CSV 表格分頁）、Timeline Analysis。
- **自動切頁**：筆數超過 500 時自動顯示分頁列，僅顯示當前頁以減輕卡頓。
- **每頁筆數**：預設 150 筆，可選 200 / 250 / 300（Per page 下拉）。
- **導航**：分頁列顯示「Page X of Y」、Prev/Next、Go to 頁碼輸入＋Go 按鈕。

### Changed
- **CreatePagingBar**（MainForm）：共用分頁列，支援可選 row Tag（Event Log 詳情綁定）。
- **Timeline Analysis**：維持 VirtualMode，筆數 > 500 時顯示分頁列並依頁偏移顯示。

---

## [0.17.0] — 2026-03-06

### Added
- **BrowsingHistoryView 瀏覽時間**：Chrome/Chromium History 改為以 SQLite 查詢（`FactStorePersistence.TryGetChromeHistory`），表格新增「Last visit」欄位；無 System.Data.SQLite.dll 或非 Chrome 格式時沿用 Regex 僅顯示 URL。
- **Jump Lists Path 解析**：依 MS-SHLLINK 自 .automaticDestinations-ms / .customDestinations-ms 掃描 LNK 標頭，自 LinkInfo 讀取 LocalBasePath（UTF-16/ANSI），並於區段內掃描 C:\ / D:\ UTF-16 作為後備；與既有啟發式合併去重，減少 Custom 項目 Path 為空。
- **Import 案卷 Temp 自動清理**：關閉主視窗（含 File → Exit、按 X）時呼叫 `CaseManager.CleanupAll()` 刪除 %TEMP% 下解壓目錄；右鍵「Clear Host Data」時呼叫 `CaseManager.RemoveCase(c)` 刪除該案 Temp 目錄並自清單移除。

### Changed
- **Event Log 詳情 View**：ComboBox 改為 Button + ToolStripDropDown（Description / Parsed fields / Raw XML），選單改為浮動視窗，不再被 GroupBox 裁切。
- **Event Log 分頁載入**：切換至單一 log 分頁時改為背景載入（`LoadEventLogTabAsync` + BackgroundWorker），避免大量 EVTX 解析造成主視窗「沒有回應」。
- **CSV / USN Journal 表格**：`CreateCsvTab` 建立後將所有欄位設為 `SortMode = NotSortable`，避免欄位標題快速連點觸發重複排序導致沒有回應。

---

## [0.16.0] — 2026-03-06

### Fixed
- **Find Common Artifacts**：`CaseManager.FindCommonFiles` 對 `MftEntries == null` 的 case 跳過，避免 NRE；顯示主機名改為 `Hostname ?? "host"`。無 host 時先提示「No host loaded」。
- **Find Timeline Correlation**：事件主機改為 `e.Host ?? "host"`；`ReadProcessEvents` / `ReadAutorunEvents` / `ReadScheduledTaskEvents` 開頭檢查 `ExtractPath` 為空則直接回傳；`ReadEventLogEvents` 檢查 `Artifacts == null`。無 host 時先提示。
- **Build Fact Store**：建置期間停用「Export full LOG JSON」與「Clear Fact Store」按鈕，避免背景建置中誤觸造成 race；`MainForm` 新增 `btnExportFullLogJson`、`btnClearFactStore` 欄位。
- **RunCorrelation**：清單欄位改為每次執行時重設為 File/Artifact、Count、Hosts，避免先使用 Entity Search 或 Timeline 後欄位與內容不對齊。
- **RunEntitySearch** / **RunExportFullLogJson**：無 host 時先提示「No host loaded」。

---

## [0.15.0] — 2026-03-06

### Changed
- **`MainFormVisualization.cs`**（新增 partial class）：從 `MainForm.cs` 提取 System Info / IP Config / Connections / ARP / DNS 視覺化分頁方法，`MainForm.cs` 縮至 2865 行（原始 4028 行，共減少 1163 行）。
- **`MainFormTimeline.cs`**（新增 partial class）：從 `MainForm.cs` 提取 `TimelineEvent` 類別、`BuildTimelineEvents`、`CreateTimelineTab`。
- **`CorrelationCsvHelper.SplitCsvLine`**：改為委派 `CsvUtils.SplitLine`，消除重複實作；順帶修正原版不處理 escaped quote（`""`）的解析 bug。

### Fixed
- CSV 解析中含 `""` escaped quote 的欄位現在能正確還原為 `"`（影響 EVTX Description、CommandLine 等可能含引號的欄位）。

---

## [0.14.0] — 2026-03-06

### Changed (Architecture)
- **`ConfigManager`**：路徑改用 `AppDomain.CurrentDomain.BaseDirectory`，不再依賴 CWD；`LogCollector`、`CaseManager.GetMftMaxEntries` 改為透過 `ConfigManager` 讀取設定，消除三處各自讀 config.ini 的不一致。
- **`CaseManager.LoadedCases`**：改為執行緒安全快照屬性（`private _cases` + `_lock`），呼叫端取得副本，避免 race condition。
- **`MainForm.cs`** 拆為 5 個 partial class：`MainForm.cs`、`MainFormAnalysis.cs`、`MainFormCollection.cs`、`MainFormSettings.cs`（本版）；v0.15 再加 `MainFormVisualization.cs`、`MainFormTimeline.cs`。
- **`Utils/CsvUtils.cs`**（新增）：`EscapeField`（RFC 4180）與 `SplitLine`（支援 escaped quote）集中實作；7 個 Collector 移除各自私有的 `EscapeCsv`，統一呼叫 `CsvUtils.EscapeField`；`RuleEngine.ReadCsvRecords` 改委派 `CorrelationCsvHelper`。
- **`RuleEngine`**：新增 `LoadRuleFile()`（含修改時間快取），`EvaluateCase` 與 `EvaluateCorrelationRules` 共用同一次 `ir_rules.json` 讀取。
- **`FactStorePersistence`**：SQLite Reflection `Type`/`MethodInfo` 改為靜態快取，大幅降低 Build Fact Store 時的 Reflection 開銷。

### Fixed
- **`LogCollector.CollectFiltered`**：整批失敗時改為實際執行 full `.evtx` fallback（原版只印訊息，不執行）。
- **`FactStore.BuildFromCase`**：MFT Normalizer 上限從 `ConfigManager.MftMaxEntries` 讀取，不再硬寫 50000。
- **`SystemCollector.GetProcessWmiInfo`**：WMI `GetOwner` 回傳的 `outParams` 包在 `using` 內釋放，避免 COM 資源洩漏。
- **`MftParser.fileSize`** 初始值 `-1` 改為 `0`，避免表格顯示 `-1` 及影響大小篩選。
- **`ConfigManager.Save`**：改用 no-BOM UTF-8（`new UTF8Encoding(false)`），與其他輸出一致。
- **`MftParser.Parse`**：靜默 `catch` 改為 `Logger.Warning`，損毀記錄不再靜默跳過。
- **全域**：`catch` 內移除 `(ex != null ? ex.Message : "")` 冗余防衛（18 個 .cs 檔），改為直接使用 `ex.Message`。

### Removed
- `src/PngToIco.cs`、`src/ImgToIco.cs`（孤立殘留工具，已從 src/ 刪除）。
- `Collector.cs` 舊 "Placeholder logic" 注解。
- 各 Collector 私有 `EscapeCsv` 方法定義（共 7 個，統一改用 `CsvUtils.EscapeField`）。

---

## [0.13.0] — 2026-02-10

### Fixed (Security)
- Zip Slip 修正：解壓改為 `ExtractZipSafely`，驗證每個 entry 不超出目標目錄。
- `GetArtifactPath`/`FindArtifactPath` 加入路徑驗證，防止路徑穿越。
- `CleanupAll` 加入 null 檢查；DragDrop 加入安全驗證；VT 連結限定 https。
- `FillGridFromCsv` 欄數不足時補空白，防止陣列越界。

### Changed
- 打包後預設刪除暫存目錄（config `DeleteOutputDirAfterZip`，可設為 0 保留）。
- Recent Files 排除 Jump List 子目錄（`AutomaticDestinations`/`CustomDestinations`）。
- Recent Mod（7d）改為不跟隨 junction/symlink，避免重複路徑。
- 分頁改名：MFT View、BrowsingHistoryView、Registry exports。
- USN Journal 跳過 fsutil metadata，改為顯示檔名/原因/時間表格。

---

## [0.12.0] — 2026-02-10

### Fixed
- MFT 從 GUI 收集必失敗：修正無主控台時 `Console.OutputEncoding` 拋錯，改為 try-catch 略過。
- MFT Browser 無資料時顯示說明與 logs 路徑。
- UserActivity 拒絕存取/路徑太長改彙總計數，不再對每一筆寫 log；結束時輸出 Skipped 摘要。
- Prefetch 略過時寫入 `logs/ir_collect.log`。
- Registry 啟用 `SeBackupPrivilege`，收集結束輸出「System hives: X/4」。
- Event Log 匯出失敗時自動重試一次，結束時輸出「N exported, M failed」。

### Added
- README 新增「DFIR 現場保護」與「收集階段部分失敗的處理」說明。

---

## [0.11.0] — 2026-02-10

### Added
- **Phase B3**：Fact Store 可選寫入 SQLite（Settings 勾選 `FactStoreWriteSqlite`），各 host 寫入 `fact_store.db`。
- Dashboard「Export full LOG JSON」匯出全量 Facts（含 DateTime 正規化，避免 JSON 序列化錯誤）。
- Settings 新增「Auto Build Fact Store when case is loaded」選項。
- 新增「Clear Fact Store (all hosts)」按鈕。

### Changed
- Build Fact Store 改背景執行（`BackgroundWorker`），不再凍結 UI。
- `FactStore` 索引改用 `HashSet<Fact>` 與 `AddRange`，提升建立效能。

### Fixed
- Build 防呆：若任一 host 已有 Fact Store 資料則不覆寫，提示先 Clear。

---

## [0.10.0] — 2026-02-09

### Added
- **Fact Store**：記憶體 `FactStore`、Entity 索引（`HashSet`）、`GetByEntity`/`GetByTimeRange`。
- **Normalizers**：Process、Autorun、ActivityTimeline、MFT、ScheduledTask、EventLog（*_filtered.csv）。
- **Entity search**：支援 Path / Hash / User / RegistryKey / Provider / EventId。
- **Correlation rules**：`ir_rules.json` 跨來源關聯（Source 前綴匹配）、`process_and_eventlog`、`mft_and_process`、`autorun_and_eventlog`、`time_window_minutes`。
- **Timeline**：整合 EventLog（*_filtered.csv）；Export CSV/JSON。
- **EVTX 詳情**：View 切換 Description｜Parsed fields｜Raw XML。
- **Export HTML Report**：Summary 分頁一鍵匯出單一 HTML（Host、Counts、Highlights、Rule/Correlation findings）。
- **Event Log 收集優化**：`EventLogDays`/`EventLogMaxEvents`（config.ini）可選篩選模式，產出 `*_filtered.csv`。
- **Logger**（`Utils/Logger.cs`）：集中式日誌，取代分散的 silent catch。
- **ZipFile**：改用 `ZipFile.CreateFromDirectory`/`ExtractToDirectory`，不再依賴 PowerShell。

---

## [0.9.0] — 2026-02-09

### Changed
- MFT：使用動態系統碟；`mft_preview.csv` 含完整 MACB（8 個時間戳）。
- `process_list.csv`：補齊 CommandLine、Hash、Signature、User（WMI GetOwner）、PPID/SessionId/ThreadCount/WorkingSetSize。
- 文件（SPEC/PLAN/README）與程式碼狀態同步。

---

## [0.8.0] — 2026-01-25

### Added
- **Timeline Analysis** 分頁：整合 Process StartTime 與 MFT Created/Modified，提供單一時間軸視圖。

---

## [0.7.1.0] — 2026-01-24

### Added
- **ConfigManager**（`ConfigManager.cs`）：VirusTotal/AI API Key 儲存。
- Advanced 選單：Settings / Import / Export 功能。
- 主機列表與資料表格右鍵選單（Clear、Summary、Copy、VT Query）。

### Fixed
- 部分 UI 邏輯重複與 C# 5.0 相容性問題。

---

## [0.7.0] — 2026-01-24

### Added
- **MenuStrip**：File（Open Case / Exit）、Advanced、Help（About）。
- 側邊欄收合按鈕、寬度調整、Dashboard 分離。
- System Info/Network 自動解析與視覺化（Grid/TreeView）。
- **MFT Browser**：Virtual Mode 支援大數據（100k+ 筆）。
- **build.bat**：自動簽章（Self-Signed "nine-security Inc"）。

---

## [0.6.0] — 2026-01-23

### Added
- **Dynamic Host Tabs**：根據 Artifact 動態顯示分頁。
- Scheduled Tasks：改為 XML 收集與解析（含 Command/Args 欄位拆分）。

### Fixed
- 亂碼修正（`chcp 65001`）。
- 介面字體放大優化。

---

## [0.5.0] — 2026-01-22

### Added
- 全面收集模組：Process、Network、Registry（Autoruns）、Services、Scheduled Tasks、Event Logs。
- 自動驗證測試。

---

## [0.4.0] — 2026-01-22

### Added
- GUI 全面翻新：Dashboard、雙欄式佈局、Async 收集、Drag & Drop 多檔匯入。

---

## [0.3.0] — 2026-01-22

### Added
- **CaseManager**：多主機分析，可同時載入多個 ZIP 案卷。
- **Correlation Engine**：尋找跨主機共同檔案。

---

## [0.2.0] — 2026-01-22

### Added
- **MFT 收集**：`RawDiskReader` 直接讀取磁區，匯出 `$MFT`；MFT Parser 產出預覽 CSV。

---

## [0.1.0] — 2026-01-22

### Added
- 專案初始化：C# Solution 結構、`build.bat` 編譯腳本、GUI/CLI 雙模式架構。
