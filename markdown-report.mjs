const translatedLimitations = {
  "No vulnerability advisory lookup is performed.": "未查詢漏洞公告。",
  "Only direct dependencies in npm v2/v3 lockfiles are compared; version-range compatibility and transitive changes are not analyzed.":
    "僅比較 npm v2/v3 lockfile 的直接依賴；未分析版本範圍相容性及間接依賴變化。",
  "Dependencies removed or relocated in a renamed manifest are not analyzed as removals.":
    "重新命名的套件清單中，已移除或移動的依賴不會被分析為移除。",
  "Roles derive only from lockfile declarations; deployment reachability, installation, aliases and version-range compatibility are not established.":
    "依賴角色僅根據 lockfile 宣告，尚未確認部署可達性、安裝狀態、別名或版本範圍相容性。",
  "A moved or duplicated package may appear as an addition or removal.":
    "移動或重複的套件可能顯示為新增或移除。",
  "Lockfile formats other than npm v2/v3 are not analyzed.":
    "未分析 npm v2/v3 以外的 lockfile 格式。",
  "No dependency or security conclusions are established.":
    "無法據此確立依賴或安全結論。",
  "Relative static import references only; extension substitutions are inferred, and aliases, external packages and dynamic expressions are not resolved.":
    "僅分析相對靜態匯入；副檔名替換為推測，未解析別名、外部套件及動態表達式。",
  "An import is not proof of execution, data flow, authorization or a vulnerability.":
    "匯入關係不能證明執行、資料流、授權或漏洞。",
};
const translateLimitation = (value) => translatedLimitations[value] ?? value;
const safe = (value) =>
  String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(
      /[&\\`|<>\[\]()!*~#]/g,
      (ch) =>
        ({
          "&": "&amp;",
          "\\": "&#92;",
          "`": "&#96;",
          "|": "&#124;",
          "<": "&lt;",
          ">": "&gt;",
          "[": "&#91;",
          "]": "&#93;",
          "(": "&#40;",
          ")": "&#41;",
          "!": "&#33;",
          "*": "&#42;",
          _: "&#95;",
          "~": "&#126;",
          "#": "&#35;",
        })[ch],
    );
function originalMarkdown(report) {
  if (
    !report ||
    report.analysis_status !== "heuristic_candidates_only" ||
    !Array.isArray(report.findings) ||
    !Array.isArray(report.skipped_files)
  )
    throw Error("Invalid Aegis scan report");
  const out = [
    "# Aegis PR 審查報告",
    "",
    "> 以下為待人工查證的候選，並非已確認的漏洞；沒有命中不代表安全。",
    "",
    `- 基準版本：${safe(report.base_sha)}`,
    `- 比較起點：${safe(report.merge_base_sha)}`,
    `- 目標版本：${safe(report.head_sha)}`,
    `- 變更檔案：${Number(report.changed_files) || 0}；已掃描：${Number(report.scanned_files) || 0}`,
    `- 候選數：${report.findings.length}；略過檔案：${report.skipped_files.length}`,
    "",
    "## 待確認候選",
    "",
  ];
  if (!report.findings.length)
    out.push("沒有產生候選；未涵蓋的程式路徑仍可能存在問題。", "");
  for (const [i, row] of report.findings.entries()) {
    const f = row.finding ?? {};
    const line = f.evidence_lines?.[0];
    out.push(
      `### ${i + 1}. ${safe(f.rule_id || "未提供規則")}`,
      "",
      `- 檔案：${safe(row.hunk?.file_path || "未知")}`,
      `- 行號：${Number.isInteger(line) && line > 0 ? line : "未知"}`,
      "- 狀態：需要更多脈絡，尚未確認",
      "",
    );
  }
  const dep = report.dependency_inventory;
  if (dep) {
    out.push("## 直接依賴變更", "", `- 清單狀態：${safe(dep.status)}`, "");
    for (const d of dep.changed_direct_dependencies ?? [])
      out.push(
        `- ${safe(d.manifest)} / ${safe(d.package)}：${safe(d.old_resolved_version ?? d.old_declared ?? "新增")} → ${safe(d.resolved_version ?? "未解析")}；公告查詢：${safe(d.advisory_status)}`,
      );
    if (!dep.changed_direct_dependencies?.length)
      out.push("- 未辨識到變更；未涵蓋範圍仍需檢查。");
    for (const d of dep.unresolved_lock_comparisons ?? [])
      out.push(
        `- 未解析：${safe(d.manifest)} / ${safe(d.package)}（${safe(d.base_status)} → ${safe(d.head_status)}）`,
      );
    for (const m of dep.manifests ?? [])
      if (m.status !== "compared")
        out.push(`- manifest ${safe(m.path)}：${safe(m.status)}`);
    out.push(
      `- lockfile manifest 清查：${safe(dep.lockfile_manifest_enumeration ?? "未知")}`,
      "",
    );
  }
  const lockEntries = dep?.lock_entry_inventory;
  if (lockEntries) {
    out.push(
      "## Lockfile 套件項目變更",
      "",
      "分類依 lockfile 宣告，尚未驗證實際安裝與部署可達性。",
      "",
    );
    for (const d of lockEntries.changes ?? []) {
      out.push(
        `- ${safe(d.lockfile)} / ${safe(d.entry)}：${safe(d.old_version ?? "新增")} → ${safe(d.resolved_version ?? "移除")}；分類：${safe(d.dependency_role)}；公告：${safe(d.advisory_status)}${d.osv_ids?.length ? "（" + d.osv_ids.map(safe).join(", ") + "）" : ""}`,
      );
      for (const kind of ["direct", "transitive"])
        for (const e of d.role_evidence?.[kind] ?? [])
          out.push(
            `  - ${safe(kind)}：${safe(e.from || "根目錄")} / ${safe(e.section)}`,
          );
    }
    for (const x of lockEntries.lockfiles ?? []) {
      if (x.status !== "compared")
        out.push(
          `- 未完成比較：${safe(x.path)}（${safe(x.base)} → ${safe(x.head)}）`,
        );
      if (x.unresolved_graph_edges)
        out.push(
          `- ${safe(x.path)}：${Number(x.unresolved_graph_edges)} 條依賴關係未解析`,
        );
    }
    for (const x of lockEntries.unresolved ?? [])
      out.push(`- 未解析：${safe(x.lockfile)} / ${safe(x.entry)}`);
    out.push("");
  }
  const cross = report.cross_file_context;
  if (cross) {
    out.push(
      "## 跨檔案匯入脈絡",
      "",
      `- 狀態：${safe(cross.status)}；已讀取檔案：${Array.isArray(cross.files) ? cross.files.length : 0}；未解析關係：${Array.isArray(cross.unresolved) ? cross.unresolved.length : 0}`,
      "",
    );
    for (const e of cross.edges ?? [])
      out.push(`- ${safe(e.from)} → ${safe(e.to)}`);
    out.push("");
  }
  out.push("## 覆蓋與限制", "");
  for (const item of Array.isArray(report.limitations)
    ? report.limitations
    : [])
    out.push(`- ${safe(translateLimitation(item))}`);
  for (const item of Array.isArray(dep?.limitations) ? dep.limitations : [])
    out.push(`- ${safe(translateLimitation(item))}`);
  for (const item of Array.isArray(lockEntries?.limitations)
    ? lockEntries.limitations
    : [])
    out.push(`- ${safe(translateLimitation(item))}`);
  for (const item of Array.isArray(cross?.limitations) ? cross.limitations : [])
    out.push(`- ${safe(translateLimitation(item))}`);
  if (report.skipped_files.length) {
    out.push("", "### 未掃描檔案", "");
    for (const x of report.skipped_files)
      out.push(`- ${safe(x.path)}：${safe(x.reason)}`);
  }
  return out.join("\n") + "\n";
}

const guidance = {
  payment_confirmation_candidate: [
    "付款狀態可能需要額外驗證。",
    "確認付款提供者回應、驗證與狀態轉換是否一致。",
    "A payment state transition needs review.",
    "Check provider verification and state transitions.",
  ],
  public_data_scope_candidate: [
    "公開資料的篩選範圍需要確認。",
    "確認資料權限、租戶範圍與回傳欄位。",
    "The scope of public data needs review.",
    "Check permissions, tenant boundaries and returned fields.",
  ],
  sensitive_data_logging: [
    "紀錄可能包含敏感資料。",
    "確認輸入與日誌內容，必要時移除或遮蔽敏感資料。",
    "Logs may contain sensitive data.",
    "Review inputs and logs; remove or redact sensitive data where needed.",
  ],
  verbose_error_response: [
    "回應可能包含內部錯誤資訊。",
    "檢查實際回應與錯誤處理，避免向外暴露內部細節。",
    "A response may disclose internal error details.",
    "Review actual responses and error handling; avoid exposing internals.",
  ],
  command_injection_candidate: [
    "外部輸入可能影響命令執行。",
    "追蹤輸入來源與驗證方式，確認執行介面的參數安全。",
    "External input may affect command execution.",
    "Trace input and validation; verify the execution interface handles arguments safely.",
  ],
  sql_injection_candidate: [
    "外部輸入可能影響資料庫查詢。",
    "追蹤輸入與查詢組合方式，確認使用參數化查詢。",
    "External input may affect a database query.",
    "Trace input and query construction; verify parameterization.",
  ],
  ssrf_candidate: [
    "外部輸入可能影響伺服器請求的目的地。",
    "確認目的地限制、重新導向處理與網路邊界。",
    "External input may affect a server request destination.",
    "Check destination restrictions, redirects and network boundaries.",
  ],
  open_redirect_candidate: [
    "外部輸入可能影響重新導向目的地。",
    "確認目的地是否符合允許清單與應用程式需求。",
    "External input may affect a redirect destination.",
    "Check destination allowlists and application requirements.",
  ],
  hardcoded_credential: [
    "程式中可能存在憑證類字串。",
    "確認是否為真實憑證；若已暴露，依團隊程序撤銷並輪替。",
    "A credential-like string may be present.",
    "Determine whether it is a real credential; revoke and rotate exposed credentials according to your process.",
  ],
};

export function toMarkdown(report, language = "zh") {
  if (!["zh", "en"].includes(language))
    throw Error("Unsupported report language");
  // Validate through the existing renderer, which also preserves detailed inventory for Chinese readers.
  const original = originalMarkdown(report);
  const zh = language === "zh";
  const out = zh
    ? [original, "## 審查建議", ""]
    : [
        "# Aegis PR review report",
        "",
        "> These are unreviewed heuristic candidates, not confirmed vulnerabilities. No findings does not mean the change is safe.",
        "",
        `- Base: ${safe(report.base_sha)}`,
        `- Merge base: ${safe(report.merge_base_sha)}`,
        `- Head: ${safe(report.head_sha)}`,
        `- Changed files: ${Number(report.changed_files) || 0}; scanned: ${Number(report.scanned_files) || 0}`,
        `- Candidates: ${report.findings.length}; skipped files: ${report.skipped_files.length}`,
        "",
        "## Review guidance",
        "",
      ];
  if (!report.findings.length)
    out.push(
      zh
        ? "沒有候選；仍須檢查未涵蓋的部分。"
        : "No candidates; review uncovered areas too.",
      "",
    );
  for (const [i, row] of report.findings.entries()) {
    const f = row.finding ?? {},
      rule = String(f.rule_id ?? "").replace(/^ts_ast\./, ""),
      line = f.evidence_lines?.[0];
    const g = guidance[rule] ?? [
      "此候選需要人工確認。",
      "檢查相關路徑、資料來源與既有控制。",
      "This candidate needs human review.",
      "Check the relevant paths, data sources and existing controls.",
    ];
    out.push(
      `### ${i + 1}. ${safe(f.rule_id || "unknown")}`,
      "",
      `- ${zh ? "路徑" : "Path"}: ${safe(row.hunk?.file_path || (zh ? "未知" : "unknown"))}`,
      `- ${zh ? "行號" : "Line"}: ${Number.isInteger(line) && line > 0 ? line : zh ? "未知" : "unknown"}`,
      `- ${zh ? "說明" : "Explanation"}: ${g[zh ? 0 : 2]}`,
      `- ${zh ? "如何做" : "What to do"}: ${g[zh ? 1 : 3]}`,
      "",
    );
  }
  const cross = report.cross_file_context;
  out.push(
    zh
      ? "## 自動取得的脈絡與限制"
      : "## Automatically collected context and limitations",
    "",
    zh
      ? "依變更檔案追蹤可解析的相對匯入，最多 200 個檔案、深度 2；匯入不代表實際執行或漏洞。別名、外部套件、動態路徑與執行環境可能未涵蓋，須人工補查。"
      : "Relative imports reachable from changed files are followed up to 200 files and depth 2. Imports do not prove execution or a vulnerability. Aliases, external packages, dynamic paths and runtime context may be missing and require manual review.",
    "",
    `${zh ? "狀態" : "Status"}: ${safe(cross?.status ?? (zh ? "未取得" : "unavailable"))}; ${zh ? "無法解析" : "unresolved"}: ${Array.isArray(cross?.unresolved) ? cross.unresolved.length : 0}`,
    "",
  );
  for (const e of cross?.edges ?? [])
    out.push(`- ${safe(e.from)} → ${safe(e.to)}`);
  if (!zh) {
    out.push("", "## Skipped files and dependency coverage", "");
    for (const item of report.skipped_files)
      out.push(`- ${safe(item.path)}: ${safe(item.reason)}`);
    const dep = report.dependency_inventory;
    if (dep) {
      out.push(`- Dependency inventory status: ${safe(dep.status)}`);
      for (const d of dep.changed_direct_dependencies ?? [])
        out.push(
          `- ${safe(d.manifest)} / ${safe(d.package)}: ${safe(d.old_resolved_version ?? d.old_declared ?? "unknown")} → ${safe(d.resolved_version ?? "unknown")}; advisory status: ${safe(d.advisory_status)}`,
        );
      for (const d of dep.unresolved_lock_comparisons ?? [])
        out.push(
          `- Unresolved: ${safe(d.manifest)} / ${safe(d.package)}: ${safe(d.base_status)} → ${safe(d.head_status)}`,
        );
    }
    out.push(
      "",
      "The JSON report contains the full machine-readable inventory, skipped-file reasons and analysis limitations. No source snippets are included in this Markdown report.",
    );
  }
  return out.join("\n") + "\n";
}
