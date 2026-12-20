import { createHash } from "node:crypto";
const hash = (value) => createHash("sha256").update(value).digest("hex");
export function buildRequest(report, index) {
  if (
    report?.analysis_status !== "heuristic_candidates_only" ||
    !Array.isArray(report.findings) ||
    !Number.isInteger(index) ||
    index < 0 ||
    index >= report.findings.length
  )
    throw Error("Invalid candidate selection");
  const candidate = report.findings[index],
    rule = candidate?.finding?.rule_id;
  if (typeof rule !== "string" || !/^[A-Za-z0-9_.-]{1,120}$/.test(rule))
    throw Error("Invalid rule ID");
  const messages = [
    {
      role: "system",
      content:
        "Explain an unverified security rule for a human reviewer in Traditional Chinese. Respond with exactly one JSON object and only these fields: summary (string), review_questions (array of 1 to 5 strings), limitations (array of 1 to 5 strings). Do not assert a vulnerability exists, invent facts, provide exploitation steps, or output code or patches.",
    },
    {
      role: "user",
      content: `Unverified candidate rule ID: ${rule}. No code, path, or deployment context is supplied.`,
    },
  ];
  return {
    rule_id: rule,
    messages,
    sha256: hash(JSON.stringify(messages)),
    candidate_sha256: hash(
      JSON.stringify({ head_sha: report.head_sha ?? null, candidate }),
    ),
  };
}
export function validateExplanation(text) {
  let x;
  try {
    x = JSON.parse(text);
  } catch {
    throw Error("Provider output must be a JSON object");
  }
  if (
    !x ||
    typeof x !== "object" ||
    Array.isArray(x) ||
    Object.keys(x).sort().join(",") !== "limitations,review_questions,summary"
  )
    throw Error("Invalid explanation fields");
  const validString = (s) =>
    typeof s === "string" && s.trim().length > 0 && s.length <= 2000;
  if (!validString(x.summary)) throw Error("Invalid summary");
  for (const key of ["review_questions", "limitations"])
    if (
      !Array.isArray(x[key]) ||
      x[key].length < 1 ||
      x[key].length > 5 ||
      !x[key].every(validString)
    )
      throw Error(`Invalid ${key}`);
  return x;
}
export function verifyExplanation(report, record) {
  if (
    record?.schema_version !== "2" ||
    record.type !== "ai_explanation_unverified" ||
    record.verdict !== "needs_context"
  )
    throw Error("Invalid explanation record");
  validateExplanation(JSON.stringify(record.explanation));
  const request = buildRequest(report, record.candidate_index);
  const checks = {
    rule_matches: record.rule_id === request.rule_id,
    candidate_matches: record.candidate_sha256 === request.candidate_sha256,
    prompt_matches: record.request_sha256 === request.sha256,
  };
  return {
    matches: Object.values(checks).every(Boolean),
    checks,
    limitations: [
      "Checks compare stored values only; they do not prove authorship, integrity against a malicious editor, or model output accuracy.",
      "Prompt matching uses the current prompt version; historical prompt changes may cause a mismatch.",
    ],
  };
}
export async function explainCandidate(report, index, config, fetcher = fetch) {
  const request = buildRequest(report, index);
  let url;
  try {
    url = new URL(config.endpoint);
  } catch {
    throw Error("Invalid provider endpoint");
  }
  if (url.username || url.password || url.search || url.hash)
    throw Error("Endpoint must not contain credentials, query, or fragment");
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local))
    throw Error("Provider requires HTTPS or local HTTP");
  if (
    typeof config.model !== "string" ||
    !config.model.trim() ||
    config.model.length > 200
  )
    throw Error("Model is required");
  if (!local && !config.apiKey)
    throw Error("API key is required for remote provider");
  const headers = { "content-type": "application/json" };
  if (config.apiKey) headers.authorization = `Bearer ${config.apiKey}`;
  const res = await fetcher(url.toString(), {
    method: "POST",
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(60000),
    body: JSON.stringify({
      model: config.model,
      messages: request.messages,
      temperature: 0,
    }),
  });
  if (!res.ok) throw Error(`Provider HTTP ${res.status}`);
  const data = await res.json();
  const content = data?.choices?.[0]?.message?.content;
  if (typeof content !== "string" || content.length > 20000)
    throw Error("Invalid provider response");
  const explanation = validateExplanation(content);
  return {
    schema_version: "2",
    type: "ai_explanation_unverified",
    rule_id: request.rule_id,
    candidate_index: index,
    candidate_sha256: request.candidate_sha256,
    model: config.model,
    provider_origin: url.origin,
    request_sha256: request.sha256,
    created_at: new Date().toISOString(),
    explanation,
    verdict: "needs_context",
    limitations: [
      "AI output is untrusted and cannot change candidate verdict.",
      "JSON format validation does not establish factual accuracy.",
      "No source code or deployment context was sent.",
      "Provider-side logs and policies are outside this tool.",
    ],
  };
}
const safe = (s) =>
  String(s)
    .replace(/[\r\n\t]+/g, " ")
    .replace(
      /[&<>\[\]()!*~#`\\]/g,
      (x) =>
        ({
          "&": "&amp;",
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
          "`": "&#96;",
          "\\": "&#92;",
        })[x],
    );
export function explanationMarkdown(record) {
  if (
    record?.schema_version !== "2" ||
    record.type !== "ai_explanation_unverified" ||
    record.verdict !== "needs_context"
  )
    throw Error("Invalid explanation record");
  const x = validateExplanation(JSON.stringify(record.explanation));
  const rows = [
    "# AI 輔助說明（未驗證）",
    "",
    "> 此內容由 AI 產生，格式檢查不代表事實正確；請人工審查。",
    "",
    `- 規則：${safe(record.rule_id)}`,
    `- 模型：${safe(record.model)}`,
    `- 候選識別雜湊：${safe(record.candidate_sha256)}`,
    "",
    "## 說明",
    "",
    safe(x.summary),
    "",
    "## 審查問題",
    "",
    ...x.review_questions.map((q) => "- " + safe(q)),
    "",
    "## 限制",
    "",
    ...x.limitations.map((q) => "- " + safe(q)),
    "",
    "- 未提供原始程式碼或部署脈絡。",
  ];
  return rows.join("\n") + "\n";
}
