import ts from "typescript";
import { createHash } from "node:crypto";
const keyPattern =
  /(?:password|passwd|passphrase|api[_-]?key|client[_-]?secret|private[_-]?key|secret|token)/i;
const placeholders =
  /^(?:test(?:ing)?|dummy|mock|fake|example|sample|placeholder|changeme|change[_-]?me|your[_-]|replace[_-]?me|<[^>]+>|\$\{|\*+|x+|redacted)/i;
function build(h) {
  let lines = [],
    added = new Set(),
    n = h.start_line;
  for (const s of h.diff.split("\n").slice(1)) {
    if (s.startsWith("+")) {
      lines.push(s.slice(1));
      added.add(n++);
    } else if (s.startsWith(" ")) {
      lines.push(s.slice(1));
      n++;
    } else if (!s.startsWith("-") && !s.startsWith("\\")) break;
  }
  return { source: lines.join("\n"), added };
}
function role(path) {
  if (
    /(^|\/)(__tests__|tests?|fixtures?|mocks?)(\/|\.)|\.(?:test|tests|spec)\./i.test(
      path,
    )
  )
    return "test";
  if (/(^|\/)(?:examples?|samples?|docs?)(\/|\.)/i.test(path))
    return "example_or_docs";
  if (/(^|\/)\.github\//i.test(path)) return "ci";
  return "production_or_unknown";
}
export function scanSecrets(h) {
  if (!/\.[cm]?[jt]sx?$/i.test(h.file_path)) return [];
  const { source, added } = build(h);
  const sf = ts.createSourceFile(
    h.file_path,
    source,
    ts.ScriptTarget.Latest,
    true,
    /\.tsx$/i.test(h.file_path)
      ? ts.ScriptKind.TSX
      : /\.jsx$/i.test(h.file_path)
        ? ts.ScriptKind.JSX
        : ts.ScriptKind.TS,
  );
  const out = [];
  function add(name, value, node) {
    if (!keyPattern.test(name) || !ts.isStringLiteralLike(value) || !value.text)
      return;
    let start =
        sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + h.start_line,
      end = sf.getLineAndCharacterOfPosition(node.getEnd()).line + h.start_line;
    const changed = [...added].filter((n) => n >= start && n <= end);
    if (!changed.length) return;
    let id =
      "SECRET-" +
      createHash("sha256")
        .update(`${h.repo}#${h.pr_number}:${h.hunk_id}:${start}:${name}`)
        .digest("hex")
        .slice(0, 16);
    out.push({
      finding_id: id,
      pr: {
        repo: h.repo,
        pr_number: h.pr_number,
        head_sha: h.head_sha,
        pr_url: `https://github.com/${h.repo}/pull/${h.pr_number}`,
      },
      hunk: {
        hunk_id: h.hunk_id,
        file_path: h.file_path,
        code_role: h.code_role,
      },
      finding: {
        finding_id: id,
        hunk_id: h.hunk_id,
        vulnerability_class: "hardcoded_credential_candidate",
        rule_id: "ts_ast.hardcoded_credential",
        evidence_files: [h.file_path],
        evidence_lines: [changed[0]],
        expression_start_line: start,
        evidence_urls: [
          `https://github.com/${h.repo}/blob/${h.head_sha}/${h.file_path.split("/").map(encodeURIComponent).join("/")}#L${changed[0]}`,
        ],
        evidence_snippets: ["[字面值已遮蔽]"],
        identifier: name,
        context_role: role(h.file_path),
        placeholder_pattern_match: placeholders.test(value.text),
        fragment_parse_diagnostic_count: sf.parseDiagnostics.length,
        source: null,
        sink: null,
        attack_scenario: null,
        missing_control: null,
        impact: null,
        severity: null,
        exploitability: null,
        reachability: "unknown",
        verdict: "needs_context",
        verdict_reason:
          "字面值與憑證相關名稱同時出現，尚未確認為真實可用秘密、實際環境與部署方式。",
        annotation_status: "unreviewed",
        annotator_confidence: null,
      },
      remediation: null,
      noise: null,
    });
  }
  function visit(node) {
    if (
      ts.isVariableDeclaration(node) &&
      node.initializer &&
      ts.isIdentifier(node.name)
    )
      add(node.name.text, node.initializer, node);
    else if (ts.isPropertyAssignment(node) && node.initializer) {
      const n =
        ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name)
          ? node.name.text
          : "";
      add(n, node.initializer, node);
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      add(node.left.getText(sf), node.right, node);
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return out;
}
