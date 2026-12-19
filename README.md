# Aegis PR：資料收集原型

> **目前版本狀態**：本專案可在本機對 Git 差異產生待人工審核的報告，仍是研究原型。下方較早段落保留歷史紀錄；如與目前功能不一致，請以本段及後續帶日期的更新為準。

在欲審查的 Git 儲存庫中，使用已安裝 Node.js 20 以上與 Git 的環境，執行 `node <Aegis專案絕對路徑>/cli.mjs review <base> <head> <新的輸出資料夾>`。工具會建立資料夾，產生 `report.json`、`report.sarif` 與 `report.md`；不會覆寫既有資料夾、不自動查詢 OSV、不連接 AI 服務或發表評論。請人工檢查候選與報告內的涵蓋範圍；未命中並不代表安全。

可先在目標目錄執行 `node <Aegis專案絕對路徑>/cli.mjs doctor`，檢查 Node、Git、目前目錄的 manifest、支援框架名稱與 lockfile。若 Git 子程序受環境限制，會回報無法判定，不會推論 Git 一定未安裝。

掃描結果的 `cross_file_context` 會從指定 head 版本追蹤有限範圍的靜態相對匯入，並列出檔案關聯、解析失敗及限制；預設最多 200 個檔案、向外追蹤兩層。此功能不解析路徑別名或外部套件，也不是資料流、執行可達性或授權驗證。

如果 `.js`、`.mjs` 或 `.cjs` 相對匯入沒有同名 JavaScript 檔，分析器會嘗試尋找相應的 TypeScript 來源，並標記為未驗證推測；存在多個可能來源時維持未解析。實際結果仍取決於 TypeScript 設定與執行環境。

本專案依上傳藍圖從 Phase 0 開始，現有功能是公開 GitHub PR 探勘、明確 AI 聲明擷取、PR metadata 與 diff hunk 收集，以及少量文字規則產生的未驗證安全候選。這不是完成品，也不是安全審查或完整掃描器。

## 執行

需要 Node.js 20 以上與已登入的 GitHub CLI（`gh auth login`）。無須 npm 安裝。

```powershell
node cli.mjs search 70 discovery.jsonl
node cli.mjs collect Qiskit/qiskit 17768 example-pr.json
npm test
```

`discovery.jsonl` 每行一個公開搜尋結果，含原始 PR 網址、AI 聲明與工具。它是初選池，尚未依 TypeScript/Node、framework、fork、文件或 diff 大小條件篩選；排序來自 GitHub 搜尋，不能視為隨機樣本。`example-pr.json` 是一次真實 API 收集快照。`collect` 依次取得 PR、files、reviews、commits 和評論清單；目前只保存 reviews/comments 數量，並未保存原文或逐條分析。檔案缺少 API patch 時標記 `collection_incomplete`，並非全部差異保證齊全。搜尋僅涵蓋 body 的少量正向語句，會漏掉其他聲明，也可能誤讀引用內容，須人工審核。AI 工具參與不代表每個 hunk 都由 AI 產生。

文字規則只產生 `needs_context`、`unreviewed` 候選，沒有命中不代表安全；測試、文件等也不會自動排除，須人工檢查。它不是 AST、資料流或授權驗證；沒有 OSV、Semgrep、CodeQL、修補、GitHub Action、SARIF、資料庫、完整 schema 或仲裁系統。請勿將結果用於自動封鎖或自動發送評論。避免將可能的真實秘密或敏感內容存入公開資料集。

## 標註規則與剩餘工作

每個實際候選要保存檔案、版本、行號與 repo 上下文；缺少架構資訊時判 `needs_context`，不能自行補造 source、sink 或攻擊情境。`false_positive` 必須有反證；`noise` 需有具體理由；沒有候選時不應硬湊三筆。兩位不同的人獨立標註，再由第三者仲裁，才能建立 golden set 與一致性統計。目前未執行人工雙人標註、仲裁或評測。

已完成兩份標註時，可用 `node cli.mjs reference first.jsonl second.jsonl decisions.jsonl output.json` 合併一致項目及第三人仲裁項目；沒有仲裁資料時以 `-` 取代 decisions 檔。兩位標註者及仲裁者需使用不同 ID 並自報為真人，系統無法驗證身分或獨立性。未配對與尚未仲裁的項目會另列並排除，輸出明確標示 `provisional_not_golden`；原標註、理由及證據保留在記錄內。`evaluate` 可直接讀取此 JSON 作參考資料，結果只涵蓋可配對且判定明確的項目。

後續依序完成目標語言與框架篩選、完整資料與授權查核、標註 schema 與獨立標註介面、分析器與 OSV、回歸資料集，再開發 GitHub Action 與 AI 修補。文件所列 KPI 是目標，尚未驗證。

來源： [GitHub Pull Requests REST API](https://docs.github.com/en/rest/pulls/pulls)、[OSV query API](https://google.github.io/osv.dev/post-v1-query/)。

## 70 筆初步篩選

```powershell
node screen.mjs discovery.jsonl screened.jsonl
node collect-screened.mjs
```

`screen.mjs` 使用 GitHub GraphQL 分批取得 repo fork、授權識別、PR 狀態、檔案路徑及變更數，機械篩選非 fork、新增不超過 500 行且含非測試的 JS/TS 檔案。這些只是篩選線索，不證明是指定框架、production endpoint 或有安全問題。每個 PR 最多檢視前 100 個檔案，超出會標記不完整並列入待處理。`excluded_or_incomplete` 只表示未通過機械條件或資料不完整，並不代表人工排除結論。授權識別僅供後續查核，`NOASSERTION` 或空值不代表允許複製或發布。

`collect-screened.mjs` 逐筆收集通過機械條件的 PR，輸出 `collected/` 與 `collection-summary.json`。輸出可能含原始程式差異，對外散布前應確認授權及敏感資料。收集結果為快照，重新執行會覆寫同名檔案。

此次 70 筆篩選中，5 筆通過機械條件，65 筆未通過或不完整；5 筆均已收集，但均未產生這三條簡易文字規則的候選。這不能解讀為沒有安全漏洞或已完成逐筆標註；其中多筆只是前端、CLI 或含其他語言的變更，尚需人工確認是否符合藍圖的 API／框架條件。

## 本機 Git 差異掃描

安裝 Node.js 20 以上及 Git，在本專案執行 `npm ci --ignore-scripts`。從要掃描的 Git 儲存庫執行 `node <本專案絕對路徑>/cli.mjs scan <base-ref> [head-ref] [output.json]`；head 預設 HEAD，未指定輸出檔時寫到 stdout。比對 merge-base 至 head 的 JS/TS 差異，產生語法樹及硬編碼字面值候選，並列出未支援的檔案。輸出檔若已存在會拒絕覆寫。

這是研究原型，只產生 needs_context 候選；沒有完整 repo 資料流、OSV、Secret scanner、修補或 GitHub 發布功能，不可用結果宣稱無漏洞。輸出不包含 diff 或候選字面值，但路徑和識別字仍可能含敏感資訊。執行時不會執行被掃描的程式或自動發布 PR 評論。

## 輸出 SARIF

本機掃描完成後，執行 `node cli.mjs sarif <scan.json> <output.sarif>`。輸出使用 SARIF 2.1.0，將候選標記為 note、needs_context，不輸出程式片段或字面值。目標檔案已存在時不覆寫，不會自動上傳、留言或設置 merge gate。此輸出尚未進行 GitHub ingestion 驗證，且沒有穩定跨版本 fingerprint；掃描位置可能不是 PR 新增行，因此不能保證 GitHub 顯示 PR 警示。路徑及規則名稱仍可能含敏感資訊。

## GitHub Action 原型

`action.yml` 是 composite action，接受 base/head commit，要求 runner 已有 Node.js 20+、npm、Git，且被分析 repo 已 checkout 並包含兩個 commit 的歷史。Action 安裝此工具自己的鎖定依賴（`npm ci --ignore-scripts`），在 runner 暫存目錄產生 JSON 和 SARIF，透過 `json-path`、`sarif-path` outputs 提供路徑。暫存檔只保留於當次 job，若要跨 job 留存須另行設定 artifact。

目前此 action 只存在本機，尚未發布到 GitHub、未在 GitHub-hosted runner 驗證，也沒有上傳、留言、要求寫入權限、阻擋合併或自動修補。請勿把尚未驗證的候選自動作為 code scanning 警示發布。SARIF 相容性和正式部署仍需實際驗收。`action-flow.test.mjs` 用隔離臨時 Git repo 測試底層 scan→SARIF 流程，不等同真實 Action runner 測試。

本機 Action shell 驗證：從 action.yml 擷取 scan 步驟，以 Git for Windows Bash、既有 Node 與已安裝依賴，對 turistas-cp #102 固定 commits 執行；讀回 GITHUB_OUTPUT 模擬檔案，確認 JSON 和 SARIF 皆存在且各含 1 筆候選。該檢查未執行 npm ci 步驟，也不是 GitHub runner、SARIF 上傳或 GitHub ingestion 驗證。

後續以獨立複製目錄執行 `npm ci --ignore-scripts --no-audit --no-fund`，並使用該目錄安裝的依賴執行 action.yml 的 scan shell；固定 PR 測試得到 1 筆 JSON 候選及 1 筆 SARIF 結果。此為 Windows + Git Bash 本機測試，仍不是 GitHub-hosted runner 或 GitHub ingestion 實測。

使用 `python validate-sarif.py` 對本次固定樣本的 SARIF 執行 SchemaStore SARIF 2.1.0 JSON Schema 驗證，並比較 JSON 掃描來源與 SARIF 的 rule、檔案、行號；另以該 PR 的 Git diff 確認該候選行是新增行。驗證結果與 schema 雜湊保存在 `dataset/sarif-validation.json`。此檢查依賴已安裝的 Python `jsonschema`，僅適用目前固定樣本，不能代替 GitHub ingestion、所有檔名情況、其他 PR 警示位置或 fingerprint 的驗證。

## 2026-12-19：Markdown 報告與評測

從本機掃描的 JSON 建立 Markdown 報告：`node cli.mjs markdown scan.json report.md`。報告只顯示規則、路徑、位置與限制，不包含程式片段或秘密字面值；它不會上傳，也不會覆寫既有檔案。檔名及規則名稱仍可能涉及敏感資訊。

`node cli.mjs evaluate reference.jsonl predictions.jsonl evaluation.json` 計算二元 TP、FP、FN、TN 與 precision、recall 和 false-positive rate。兩個輸入均為 JSONL，每行至少有 `finding_id` 與 `verdict`；允許 true_positive、false_positive、noise、needs_context。false_positive 與 noise 在二元比較中均歸為非正例，needs_context 不納入計算；缺少預測與額外預測另行列出。指標只涵蓋兩方都有明確判定的紀錄，不能視為整體資料的召回率；標註來源與獨立性需另外查證。輸出不覆寫。

結果另列 `coverage` 和 `recall_bounds_for_reference`。覆蓋率只針對參考資料中已有明確判定的項目；上下限分別假設尚未評測的已知正例全部漏掉或全部命中，不涵蓋參考資料尚未判定的項目，也不是正式產品績效。

此工作區已複製可讀取的 raw、context 與依賴快照；兩份 raw 快照遭 Windows 防護攔截而缺失，第三方 worktree 尚未複製。依賴這些缺失資料的重建不能視為完整。一般 scan 不自動執行 OSV，不能宣稱已完整涵蓋新增依賴風險。

## 直接依賴與 npm lockfile

`scan` 比較新增或修改的直接依賴，也會在 npm v2/v3 lockfile 變更時，列舉其目錄下的 manifest，比較可解析的直接依賴版本。結果存於 `dependency_inventory`，並可顯示於 Markdown 報告。無法比較者列入 `unresolved_lock_comparisons`；manifest 列舉失敗則標示 incomplete。套件名稱可能涉及敏感資訊，分享前請檢查。

尚未完整涵蓋傳遞依賴、已移除的 manifest、其他套件管理器的 lockfile、semver 範圍相容性及所有 workspace 模式。未列出變更並不代表安全。

變更的 npm v2/v3 lockfile 也會逐項比較 `node_modules` 項目，包括巢狀項目，列出新增、移除或版本變更。程式根據 lockfile 的依賴宣告關係，標記直接、傳遞、兩者或未知，並記錄父項與宣告區段；這不是實際安裝或部署可達性的證明。無法解析的關聯會計入摘要。移動或重複的套件可能顯示為新增與移除；link、別名、非 npm 官方 registry 和無法解析的項目另行標示。若執行 OSV，會查詢變更後可辨識的版本；被移除的版本不查詢。查詢結果不代表可被利用，或相較基準版本新增了漏洞。

## 選擇性 OSV 查詢

`node cli.mjs osv scan.json osv-report.json` 將已解析的 npm 套件名稱與版本送往 OSV，並另存結果；不會自動連網或覆寫原檔。版本未解析、查詢失敗或公告命中都需要人工確認。

2026-12-19 以公開套件 `lodash@4.17.21` 實際查詢 OSV，成功收到公告識別碼；這只確認連線與單筆解析，並不驗證所有套件或公告的適用性。

## GitHub Actions 初始化

Action 須先發布到可供目標儲存庫使用的位置，取得其完整 commit SHA。從目標儲存庫執行 `node <Aegis絕對路徑>/cli.mjs init owner/repository@完整40位commit SHA`，會建立 `.github/workflows/aegis-pr.yml`，已有檔案時拒絕覆寫。模板使用 pull_request 事件、唯讀 contents 權限、固定 Action 版本與不保留 checkout 憑證。

模板在 job 暫存目錄產生 JSON、SARIF、Markdown，並在 job summary 顯示候選數量與人工審查提示；完整報告不會自動上傳或保留，也不會發布 PR 評論或建立阻擋合併的規則。本地測試不能代替 GitHub runner 實際測試。此專案尚未發布為 npm 套件或 GitHub Action，不能直接使用 `npx aegis-pr init`。

## 實驗性 AI 候選說明

`node cli.mjs ai-preview scan.json 0` 可預覽第 0 筆候選將送出的訊息及雜湊；索引由 0 開始。預覽不連網。

要實際查詢時，由使用者自行設定 `AEGIS_AI_ENDPOINT`（完整 chat completions URL）、`AEGIS_AI_MODEL` 及需要時的 `AEGIS_AI_KEY`，再執行 `node cli.mjs ai-explain scan.json 0 explanation.json`。遠端僅接受 HTTPS，本機 localhost 可使用 HTTP；命令不會覆寫輸出、不跟隨重導向、不自動重試。不要把 API 金鑰放進版控或分享檔案。

目前只傳送規則代號及固定指示，不傳送程式碼或路徑，但規則代號仍可能透露檢查內容。輸出保留模型名稱、服務來源、時間、請求雜湊與候選內容雜湊。模型必須回傳指定 JSON 格式，欄位格式驗證失敗時不產生說明檔；格式通過也不代表內容事實正確。可執行 `node cli.mjs ai-markdown explanation.json review.md` 產生人工審查報告。模型文字是不可信的輔助說明，不改變原始候選的 needs_context 狀態，也不產生或套用修補。現階段以模擬服務測試，尚未驗證特定真實模型供應商或回覆品質。

使用 `node cli.mjs ai-verify scan.json explanation.json` 比對候選內容、規則及目前提示詞的雜湊；不一致時回傳非零狀態。此功能只能比較紀錄，不能證明來源真實、阻止惡意竄改或驗證模型回答；提示詞版本變更也可能導致不一致。
