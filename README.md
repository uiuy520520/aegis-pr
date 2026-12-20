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

## 雙人審查與仲裁

對有候選的掃描 JSON 執行 `node cli.mjs review-packet review-output/report.json reviewer_a reviewer_b review-packet`。新目錄會包含 `manifest.json` 和兩份空白 JSONL 範本。清單記錄 Git 版本、候選路徑和行號，不包含程式片段；路徑本身仍可能敏感。範本不包含另一位審查者的判斷，請分別交給兩人獨立填寫，並各自取得需要的程式及執行環境脈絡。

每筆記錄需填入 `annotator_kind` 為 `human`、`verdict`（`true_positive`、`false_positive`、`noise` 或 `needs_context`）、`verdict_reason`、至少一個 HTTPS `evidence_urls` 與有效 `reachability`（`reachable`、`unreachable`、`unknown`）；`severity` 和 `exploitability` 可為 null。`true_positive` 和 `noise` 另有必要欄位；驗證未通過時程式會列出缺少的欄位。不要將兩人的結果預先互相揭露。

完成後執行 `node cli.mjs packet-reference review-packet/manifest.json first.jsonl second.jsonl - reference.json`。輸出會列出意見不一致、僅一人審查及兩人都未審查的項目。若有分歧，第三人需以相同 `packet_id`、不同 `annotator_id` 填寫僅含分歧項目的 JSONL，再以該檔案取代上述 `-` 執行並使用新的輸出檔名。所有結果均為暫定參考；指紋僅檢查清單是否一致，不能證明標註者身分、獨立性或真實性。離線或非公開證據目前需另行管理，驗證器仍要求 HTTPS 證據連結。

### 研究資料集審查包

使用 `node cli.mjs research-packet prs.jsonl candidates.jsonl snapshot-audit.json reviewer_a reviewer_b new-directory`，可將 PR 清單、候選及本機快照檢查結果納入同一份清單，再沿用 `packet-reference`。每個候選須有唯一 ID，且其 PR 的 base、head 必須和 PR 清單一致；快照檢查需涵蓋同一批 PR。缺少證據行號時標示為僅有 hunk 起點或僅有檔案，不把 hunk 起點當作證據行號。沒有候選的 PR 仍列在清單中，但不代表它已經過人工審查。快照狀態只反映輸入報告所做的本機中繼資料檢查，不代表檔案內容完整或已與 GitHub 比對。

## GitHub Action

Action 接受 `base`、`head` 與可選的 `language`（`zh` 或 `en`），輸出 `json-path`、`sarif-path` 和 `markdown-path`。報告留在執行環境，不會自動上傳或發布。使用前需以完整 commit SHA 固定 Action 版本，並確保 checkout 包含要比較的 commits。可用 `node cli.mjs init owner/repo@FULL_COMMIT_SHA` 產生範例 workflow；檢查後再提交。儲存庫的 verification workflow 會實際執行 Action 和測試；GitHub Code Scanning 的 SARIF 上傳與匯入仍須另行驗證。

## 脈絡與限制

程式會從變更檔案追蹤可解析的相對匯入，最多 200 個檔案、深度 2。部分解析、未解析的匯入和略過的檔案會標示；別名、外部套件、動態路徑、執行環境、權限與實際資料流不一定能取得。引用關係不證明程式執行或漏洞存在；沒有候選也不代表安全。

偵測規則是啟發式且可能漏報或誤報；偏向特定研究樣本的付款規則已獨立，預設掃描不啟用。依賴清單並非完整漏洞分析，OSV 查詢為獨立、明確呼叫的網路功能。資料集、雙人標註和真實模型驗證不包含在此軟體發行中。研究資料的來源、快照完整性與授權需另外確認；歷史研究腳本及資料集不屬於本儲存庫的發行內容。變更 patch 一次讀取，超出 32 MiB 緩衝限制時掃描會失敗，不會假稱已完整分析。

手動執行 verification workflow 時，另一個 job 會將明確標為合成測試的結果上傳 GitHub Code Scanning；此結果不是安全漏洞，也不是對真實專案的安全結論。

## 授權

軟體採用 [MIT License](LICENSE)。第三方依賴和另外收集的資料仍受其各自授權約束。
