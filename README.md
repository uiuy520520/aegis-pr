# Aegis PR

Aegis PR 是協助人工審查 Git 變更的研究原型。它產生待確認的候選、相關路徑與檢查建議，不能判定程式安全，也不能取代人工審查。

## 本機使用

需求：Node.js 20 以上、Git，以及可在本機讀取的 base 和 head commit。

開發者執行 ESLint 時需要 Node.js 20.19 以上的 20.x、22.13 以上的 22.x，或 24 以上。執行 `npm run lint` 和 `npm run format:check` 可檢查程式品質。

```sh
git clone https://github.com/uiuy520520/aegis-pr.git
cd aegis-pr
npm ci --ignore-scripts
npm test
node cli.mjs doctor
node cli.mjs review BASE HEAD review-output --lang zh
```

在要審查的儲存庫執行 CLI，或以絕對路徑呼叫 Aegis 的 `cli.mjs`。`review-output` 必須是不存在的新目錄；將 `BASE`、`HEAD` 換成可用的 Git 版本。`--lang zh` 為繁體中文，`--lang en` 為英文，預設中文。結果包含 `report.md`、`report.json` 和 `report.sarif`：Markdown 以文字、路徑與建議說明，不列出程式碼；JSON 和 SARIF 供工具處理。分享前請檢查所有輸出，檔名和路徑仍可能包含敏感資訊。

已有 JSON 報告時，可執行 `node cli.mjs markdown scan.json report.md --lang en`；輸出檔不得已存在。

## GitHub Action

Action 接受 `base`、`head` 與可選的 `language`（`zh` 或 `en`），輸出 `json-path`、`sarif-path` 和 `markdown-path`。報告留在執行環境，不會自動上傳或發布。使用前需以完整 commit SHA 固定 Action 版本，並確保 checkout 包含要比較的 commits。可用 `node cli.mjs init owner/repo@FULL_COMMIT_SHA` 產生範例 workflow；檢查後再提交。儲存庫的 verification workflow 會實際執行 Action 和測試；GitHub Code Scanning 的 SARIF 上傳與匯入仍須另行驗證。

## 脈絡與限制

程式會從變更檔案追蹤可解析的相對匯入，最多 200 個檔案、深度 2。部分解析、未解析的匯入和略過的檔案會標示；別名、外部套件、動態路徑、執行環境、權限與實際資料流不一定能取得。引用關係不證明程式執行或漏洞存在；沒有候選也不代表安全。

偵測規則是啟發式且可能漏報或誤報；偏向特定研究樣本的付款規則已獨立，預設掃描不啟用。依賴清單並非完整漏洞分析，OSV 查詢為獨立、明確呼叫的網路功能。資料集、雙人標註和真實模型驗證不包含在此軟體發行中。研究資料的來源、快照完整性與授權需另外確認；歷史研究腳本及資料集不屬於本儲存庫的發行內容。變更 patch 一次讀取，超出 32 MiB 緩衝限制時掃描會失敗，不會假稱已完整分析。

手動執行 verification workflow 時，另一個 job 會將明確標為合成測試的結果上傳 GitHub Code Scanning；此結果不是安全漏洞，也不是對真實專案的安全結論。

## 授權

軟體採用 [MIT License](LICENSE)。第三方依賴和另外收集的資料仍受其各自授權約束。
