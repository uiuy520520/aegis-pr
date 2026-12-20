import { collectImportContext } from "./cross-file.mjs";
import { inspectLockEntries } from "./lock-entries.mjs";
import { inspectDependencies } from "./dependency-local.mjs";
import { execFileSync } from "node:child_process";
import { scanHunk } from "./ast-scan.mjs";
import { scanSecrets } from "./secret-scan.mjs";
import { role } from "./core.mjs";
function git(cwd, args) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    windowsHide: true,
  });
}
function commit(cwd, ref) {
  if (typeof ref !== "string" || ref.startsWith("-") || !ref)
    throw Error("Invalid git revision");
  const s = git(cwd, ["rev-parse", "--verify", `${ref}^{commit}`]).trim();
  if (!/^[0-9a-f]{40,64}$/.test(s)) throw Error("Invalid commit");
  return s;
}
export function scanGit(cwd, baseRef, headRef = "HEAD") {
  const base = commit(cwd, baseRef),
    head = commit(cwd, headRef),
    mergeBase = git(cwd, ["merge-base", base, head]).trim();
  const names = git(cwd, [
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--name-only",
    "-z",
    mergeBase,
    head,
    "--",
  ])
    .split("\0")
    .filter(Boolean);
  let findings = [],
    skipped = [],
    scanned = 0;
  // Both commands use the same revision pair and diff options. Git emits one
  // diff header per changed path, in the same order as --name-only, including
  // names that require Git quoting; never parse a filename from a patch header.
  const completePatch = names.length
    ? git(cwd, [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--no-color",
        "--unified=3",
        mergeBase,
        head,
        "--",
      ])
    : "";
  const patches = completePatch
    ? completePatch.split(/^diff --git /m).slice(1)
    : [];
  if (patches.length !== names.length)
    throw Error(
      "Could not match every changed file to its patch; analysis stopped",
    );
  for (const [index, path] of names.entries()) {
    if (!/\.[cm]?[jt]sx?$/i.test(path)) {
      skipped.push({ path, reason: "unsupported_file_type" });
      continue;
    }
    const patch = patches[index];
    if (/Binary files .* differ|GIT binary patch/.test(patch)) {
      skipped.push({ path, reason: "binary" });
      continue;
    }
    scanned++;
    const sections = patch
      .split(/(?=^@@ )/m)
      .filter((x) => x.startsWith("@@ "));
    for (let i = 0; i < sections.length; i++) {
      const diff = sections[i],
        m = diff.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/);
      if (!m) throw Error(`Unable to parse hunk: ${path}`);
      const h = {
        repo: "local/repository",
        pr_number: 0,
        head_sha: head,
        file_path: path,
        hunk_id: `local:${path}#${i + 1}`,
        start_line: Number(m[1]),
        end_line: Number(m[1]) + Math.max(0, Number(m[2] ?? 1) - 1),
        code_role: role(path),
        diff,
      };
      for (const f of [...scanHunk(h), ...scanSecrets(h)]) {
        f.finding.evidence_urls = [];
        f.finding.evidence_snippets = [];
        f.pr = {
          repo: "local/repository",
          pr_number: null,
          pr_url: null,
          head_sha: head,
        };
        findings.push(f);
      }
    }
  }
  const cross_file_context = collectImportContext(cwd, head, names);
  const dependency_inventory = inspectDependencies(cwd, mergeBase, head, names);
  dependency_inventory.lock_entry_inventory = inspectLockEntries(
    cwd,
    mergeBase,
    head,
    names,
  );
  return {
    cross_file_context,
    dependency_inventory,
    schema_version: "0.1",
    analysis_status: "heuristic_candidates_only",
    base_sha: base,
    merge_base_sha: mergeBase,
    head_sha: head,
    changed_files: names.length,
    scanned_files: scanned,
    skipped_files: skipped,
    findings,
    limitations: [
      "不分析完整程式資料流、授權架構或可達性",
      "不執行 OSV 或 Semgrep；密鑰規則僅檢查部分 JS/TS 字面值",
      "無候選不代表安全",
      "不自動留言或修改程式",
    ],
  };
}
