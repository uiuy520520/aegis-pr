import ts from "typescript";
import { createHash } from "node:crypto";
import { isPaymentConfirmationSample } from "./research-rules.mjs";
const requestInput =
  /\b(?:req|request)\s*\.\s*(?:body|params|query|headers)\b|\b(?:searchParams|formData)\b/i;
const sensitive =
  /\b(?:password|passwd|secret|token|credential|cookie|authorization|api[_-]?key)\b/i;
function reconstruct(h) {
  const lines = [],
    added = new Set();
  let n = h.start_line;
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
export function scanHunk(h, { researchPaymentRule = false } = {}) {
  if (!/\.[cm]?[jt]sx?$/i.test(h.file_path)) return [];
  const { source, added } = reconstruct(h);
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
  function visit(node) {
    if (ts.isCallExpression(node)) {
      const expression = node.expression.getText(sf);
      const args = [...node.arguments];
      const dynamic = args.filter((a) => !ts.isStringLiteralLike(a));
      const argText = dynamic.map((x) => x.getText(sf)).join(" ");
      let rule = null;
      const publicFilter = args.some(
        (a) =>
          ts.isObjectLiteralExpression(a) &&
          a.properties.some(
            (p) =>
              ts.isPropertyAssignment(p) &&
              (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)) &&
              p.name.text === "isPublic" &&
              p.initializer.kind === ts.SyntaxKind.TrueKeyword,
          ),
      );
      if (
        researchPaymentRule &&
        isPaymentConfirmationSample(expression, h.file_path)
      )
        rule = "payment_confirmation_candidate";
      else if (/\.find$/.test(expression) && publicFilter)
        rule = "public_data_scope_candidate";
      else if (
        /^(console|logger)\.(log|warn|error|debug|info)$/.test(expression) &&
        sensitive.test(argText)
      )
        rule = "sensitive_data_logging";
      else if (
        /^(?:res|response)(?:\.status\([^)]*\))?\.(?:json|send)$/.test(
          expression,
        ) &&
        /\b(?:error|err)\s*\.\s*(?:stack|message)\b/i.test(argText)
      )
        rule = "verbose_error_response";
      else if (
        /^(?:(?:child_process|cp)\.)?(?:exec|execSync|spawn|execFile)$/.test(
          expression,
        ) &&
        requestInput.test(argText)
      )
        rule = "command_injection_candidate";
      else if (
        /(?:^|\.)(?:query|queryRawUnsafe|executeRawUnsafe|\$queryRawUnsafe|\$executeRawUnsafe)$/.test(
          expression,
        ) &&
        requestInput.test(argText)
      )
        rule = "sql_injection_candidate";
      else if (
        (expression === "fetch" ||
          /^(?:axios|got)\.(?:get|post|request)$/.test(expression)) &&
        args[0] &&
        requestInput.test(args[0].getText(sf))
      )
        rule = "ssrf_candidate";
      else if (
        /(?:^|\.)(?:redirect)$/.test(expression) &&
        requestInput.test(argText)
      )
        rule = "open_redirect_candidate";
      if (rule) {
        const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf)),
          end = sf.getLineAndCharacterOfPosition(node.getEnd()),
          startLine = h.start_line + pos.line,
          endLine = h.start_line + end.line;
        const changed = [...added].filter(
          (x) => x >= startLine && x <= endLine,
        );
        if (changed.length) {
          const id = createHash("sha256")
            .update(
              `${h.repo}#${h.pr_number}:${h.hunk_id}:${startLine}:${rule}`,
            )
            .digest("hex")
            .slice(0, 16);
          out.push({
            finding_id: `AST-${id}`,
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
              finding_id: `AST-${id}`,
              hunk_id: h.hunk_id,
              vulnerability_class: rule,
              rule_id: `ts_ast.${rule}`,
              title: `待檢查：${rule}`,
              evidence_files: [h.file_path],
              evidence_lines: [changed[0]],
              call_start_line: startLine,
              evidence_urls: [
                `https://github.com/${h.repo}/blob/${h.head_sha}/${h.file_path.split("/").map(encodeURIComponent).join("/")}#L${changed[0]}`,
              ],
              evidence_snippets: [],
              source: null,
              sink: null,
              attack_scenario: null,
              missing_control: null,
              existing_control: null,
              impact: null,
              severity: null,
              exploitability: null,
              reachability: "unknown",
              verdict: "needs_context",
              verdict_reason:
                "語法樹模式命中；尚未證實資料流、呼叫目標、執行環境、現有控制或實際影響。",
              annotation_status: "unreviewed",
              annotator_confidence: null,
              fragment_parse_diagnostic_count: sf.parseDiagnostics.length,
            },
            remediation: null,
            noise: null,
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return out;
}
