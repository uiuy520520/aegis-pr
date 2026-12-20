import { createPacketFromContent, writePacketFiles } from "./review-packet.mjs";

const revision = (value) =>
  typeof value === "string" && /^[0-9a-f]{40,64}$/.test(value);
const key = (repo, number) => `${repo.toLowerCase()}#${number}`;
const idPattern = /^[A-Za-z0-9_-]{1,40}$/;
const statuses = new Set([
  "metadata_consistent",
  "needs_review",
  "missing",
  "not_recorded",
  "invalid_path",
  "outside_allowed_root",
  "not_file",
  "too_large",
  "invalid_structure",
  "invalid_json",
  "unreadable_or_blocked",
]);

export function createResearchPacket(prs, findings, audit, reviewers) {
  if (
    !Array.isArray(prs) ||
    !prs.length ||
    !Array.isArray(findings) ||
    !Array.isArray(audit?.records)
  )
    throw Error("Invalid research inputs");
  if (
    !Array.isArray(reviewers) ||
    reviewers.length !== 2 ||
    reviewers.some((x) => !idPattern.test(x)) ||
    reviewers[0] === reviewers[1]
  )
    throw Error("Two different reviewer IDs are required");
  const auditByKey = new Map();
  for (const item of audit.records) {
    if (typeof item.repo !== "string" || !Number.isInteger(item.pr_number))
      throw Error("Invalid snapshot audit entry");
    const k = key(item.repo, item.pr_number);
    if (auditByKey.has(k)) throw Error("Duplicate snapshot audit entry");
    if (!statuses.has(item.raw?.status) || !statuses.has(item.context?.status))
      throw Error("Invalid snapshot audit status");
    auditByKey.set(k, item);
  }
  const byKey = new Map();
  const indexed = prs.map((pr) => {
    if (
      typeof pr.repo !== "string" ||
      !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(pr.repo) ||
      !Number.isInteger(pr.pr_number) ||
      pr.pr_number < 1 ||
      !revision(pr.base_sha) ||
      !revision(pr.head_sha)
    )
      throw Error("Invalid PR identity or Git version");
    const k = key(pr.repo, pr.pr_number),
      snapshot = auditByKey.get(k);
    if (byKey.has(k) || !snapshot)
      throw Error("Duplicate PR or missing snapshot audit entry");
    const item = {
      repo: pr.repo,
      pr_number: pr.pr_number,
      base_sha: pr.base_sha,
      head_sha: pr.head_sha,
      raw_snapshot_metadata: snapshot.raw.status,
      raw_recorded_path:
        typeof snapshot.raw.recorded_path === "string"
          ? snapshot.raw.recorded_path
          : null,
      context_snapshot_metadata: snapshot.context.status,
      context_recorded_path:
        typeof snapshot.context.recorded_path === "string"
          ? snapshot.context.recorded_path
          : null,
      candidate_count: 0,
    };
    byKey.set(k, item);
    return item;
  });
  if (auditByKey.size !== byKey.size)
    throw Error("Snapshot audit and PR list do not match");
  const seen = new Set();
  const candidates = findings.map((row) => {
    const id = row?.finding?.finding_id,
      p = row?.pr,
      h = row?.hunk,
      f = row?.finding;
    if (typeof id !== "string" || !id.trim() || seen.has(id))
      throw Error("Missing or duplicate finding ID");
    if (typeof p?.repo !== "string" || !Number.isInteger(p.pr_number))
      throw Error("Invalid candidate PR identity");
    const pr = byKey.get(key(p.repo, p.pr_number));
    if (!pr || p.head_sha !== pr.head_sha || p.base_sha !== pr.base_sha)
      throw Error("Candidate PR version mismatch");
    const path = h?.file_path;
    if (
      typeof path !== "string" ||
      !path ||
      path.startsWith("/") ||
      path.includes("\\") ||
      /^[A-Za-z]:/.test(path) ||
      path.split("/").includes("..")
    )
      throw Error("Invalid candidate path");
    const evidenceLine =
      Number.isInteger(f.evidence_lines?.[0]) && f.evidence_lines[0] > 0
        ? f.evidence_lines[0]
        : null;
    const hunkStart =
      Number.isInteger(h.start_line) && h.start_line > 0 ? h.start_line : null;
    const candidateClass =
      typeof f.vulnerability_class === "string" && f.vulnerability_class
        ? f.vulnerability_class
        : null;
    const rule = typeof f.rule_id === "string" && f.rule_id ? f.rule_id : null;
    seen.add(id);
    pr.candidate_count++;
    return {
      finding_id: id,
      repo: pr.repo,
      pr_number: pr.pr_number,
      head_sha: pr.head_sha,
      path,
      evidence_line: evidenceLine,
      hunk_start_line: hunkStart,
      location_precision: evidenceLine
        ? "recorded_evidence_line"
        : hunkStart
          ? "hunk_start_only"
          : "file_only",
      rule_id: rule,
      candidate_class: candidateClass,
    };
  });
  if (!candidates.length) throw Error("Research dataset has no candidates");
  indexed.sort((a, b) =>
    key(a.repo, a.pr_number).localeCompare(key(b.repo, b.pr_number), "en"),
  );
  candidates.sort((a, b) =>
    a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0,
  );
  return createPacketFromContent({
    schema_version: "research-1",
    reviewers,
    prs: indexed,
    candidates,
    snapshot_audit_created_at:
      typeof audit.created_at === "string" ? audit.created_at : null,
    scope:
      "Snapshot statuses are local metadata checks only. Audit time is not the time a snapshot was lost. Candidate-free PRs are not human reviewed by this packet.",
  });
}

export function writeResearchPacket(
  cwd,
  prs,
  findings,
  audit,
  reviewers,
  destination,
) {
  return writePacketFiles(
    cwd,
    createResearchPacket(prs, findings, audit, reviewers),
    destination,
  );
}
