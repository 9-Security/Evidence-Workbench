# 9SEC Evidence Workbench 現場 SOP

[English](FIELD_SOP.md) | **繁體中文**

本文件是給現場應變人員的短版操作流程。若需要完整功能說明，請看 **[USER_MANUAL.zh-TW.md](USER_MANUAL.zh-TW.md)**（繁體）或 **[USER_MANUAL.md](USER_MANUAL.md)**（英文）。

## 1. 現場前檢查

- 優先以系統管理員執行 `9SEC_EvidW.exe`
- 優先從外接儲存裝置執行，並讓輸出寫到外接儲存裝置
- 輸出資料夾、ZIP 與 `.sha256` 使用私人 DACL。以提高權限收集後，只有提高權限的系統管理員或 SYSTEM 能開啟（檔案總管會要求提高權限；請以提高權限的命令提示字元複製出來）；未提高權限的收集另允許執行收集的帳戶。只有本機 NTFS 上的輸出受保護：FAT/exFAT 無法保護，網路分享無法確認，`collection_coverage.json` 會註明（`output_access_protection`）。請使用只有系統管理員能修改的資料夾（不要用 `C:\` 下繼承 `Authenticated Users: Modify` 的資料夾），否則狀態為 `replaceable_parent`，GUI 會在開始前詢問。UAC 關閉或使用內建 Administrator 帳戶時，該使用者的每個程序都已是完整系統管理員，這項保護無法區分它們。輸出路徑經過連結、junction、掛載點或 subst 磁碟機時拒絕收集；請從實際的資料夾路徑執行。
- 確認磁碟空間足夠，尤其若有啟用 Memory acquisition
- 若案件敏感，先確認 `config.ini` 內 AI / Upload endpoint 是否符合政策
- 若要降低擾動，在 **Advanced → Settings** 選擇 `ForensicStrict` 並保留五項 safeguard。先確認畫面顯示的輸出分類；`unknown` 不代表外接或可信任媒體。

## 2. 快速收集

### GUI

1. 執行 `9SEC_EvidW.exe`
2. 按 `Local Collect`
3. 輸入 `Evidence ID`
4. 等待收集完成
5. 確認工具自動載入剛產生的 ZIP

`ForensicStrict` 下先檢視輸出分類與受限步驟，再完成兩次確認。已啟用的 memory
acquisition / analysis 預設會略過，手動 Deep Scan 會被阻擋。

### CLI

```cmd
9SEC_EvidW.exe -c
9SEC_EvidW.exe -c Case001
```

收集完成後應看到：

- `<EvidenceId>.zip`
- `<EvidenceId>.zip.sha256`

## 3. 第一時間必看

收集或匯入完成後，先看 `Summary`，順序如下：

1. `Collection Coverage`
2. profile、輸出分類、確認狀態、限制與 profile 略過
3. `Memory acquisition`／`Memory analysis handoff`
4. `Fact Store Cache` freshness
5. `Parser Notes`

載入警告不在 Summary 中：請看案卷載入時跳出的 **Load Warnings** 對話框（HTML 報表與 `summary.json` 也會列出）。

原則：

- 先確認收集是否完整，再開始推論
- 不要把 `missing` 解讀成「沒有這個活動」
- 把 `skipped_by_profile` 視為明確的 coverage 限制；enabled step 被 profile 略過時 overall 會是 `partial`
- 看到 parser fallback 或 sidecar 異常時，要把不確定性寫進判讀

## 4. 單機調查最短路徑

1. `Summary`
2. `Timeline Analysis`
3. `Facts`
4. `Event Logs`
5. `Basic Info → Processes`
6. `Persistence`

## 5. 多機關聯最短路徑

1. 匯入所有主機
2. Dashboard 執行 `Find Shared Entities`
3. 聚焦可疑 `User`、`RemoteIP`、`Share`、`ServiceName`、`TaskName`
4. 執行 `Build Investigation Graph`
5. 用 `Open Timeline` 驗證時間關係
6. 必要時回到 `Facts` 看 provenance

## 6. 匯出交接

最常用的交接輸出：

- `Summary JSON`
- `HTML Report`
- `Export full LOG JSON`

建議：

- 給人工交接優先用 HTML + Summary JSON
- 給後續分析流程或外部工具優先用完整 LOG JSON

## 7. 何時重建分析資料

遇到下列情況時，使用 **Advanced → Rebuild Selected Host Event Logs** 或 **Rebuild Selected Host Fact Store (full / changed artifacts only)**：

- 匯入的是舊案卷
- `fact_store.db` 顯示 stale
- Event Log filtered CSV 不完整
- 調整了 `EventLogDays` 或 `EventLogMaxEvents`

## 8. Memory 功能判讀

- `memory_acquisition.json` / `memory_analysis.json` 是 sidecar，不是最終結論
- sidecar 顯示 `complete`，不代表 dump 或分析輸出一定存在
- 一律以 `Summary` 與 `collection_coverage` 的 `Coverage` 為準

## 9. 現場不要做的事

- 不要先跳進 Event Logs 細看，而忽略 `collection_coverage`
- 不要把工具輸出的 facts 直接當成惡意判決
- 不要把外部 memory 工具的 sidecar 狀態當成最終證據
- 不要把輸出寫回受調查主機的系統碟，除非沒有其他選擇

## 10. 快速排錯

### MFT 沒資料

- 重新以系統管理員執行
- 檢查 `logs/9SEC_EvidW.log`
- 檢查 Summary 的 MFT coverage

### Event Logs 不完整

- 看 Summary 的 Event Logs coverage
- 重建 Selected Host Event Logs
- 檢查 `logs/9SEC_EvidW.log`

### Facts / Entity search 不能用

- 確認 Fact Store 已建立
- 檢查是否 stale
- 重建 Selected Host Fact Store (full)

### Memory 顯示 complete 但沒 dump

- 以 `collection_coverage` 為準
- 查 `memory_acquisition.json` 或 `memory_analysis.json`

## 11. 一句話原則

先看收集完整性，再看時間軸，再做關聯，最後才下結論。
