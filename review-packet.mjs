import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { buildReference } from "./reference-builder.mjs";

const reviewerPattern = /^[A-Za-z0-9_-]{1,40}$/;
const hash = (value) =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");
const revision = (value) =>
  typeof value === "string" && /^[0-9a-f]{40,64}$/.test(value);
const lines = (rows) =>
  rows.map((row) => JSON.stringify(row)).join("\n") + (rows.length ? "\n" : "");

function packetContent(report, reviewers) {
  if (
    !report ||
    report.analysis_status !== "heuristic_candidates_only" ||
    !Array.isArray(report.findings)
  )
    throw Error("Invalid scan report");
  if (
    !revision(report.base_sha) ||
    !revision(report.head_sha) ||
    !revision(report.merge_base_sha)
  )
    throw Error("Scan report must contain full Git commit IDs");
  if (
    !Array.isArray(reviewers) ||
    reviewers.length !== 2 ||
    reviewers.some((x) => !reviewerPattern.test(x)) ||
    reviewers[0] === reviewers[1]
  )
    throw Error("Two different reviewer IDs are required");
  const seen = new Set();
  const candidates = report.findings.map((row) => {
    const id = row?.finding?.finding_id;
    const path = row?.hunk?.file_path;
    const line = row?.finding?.evidence_lines?.[0];
    const rule = row?.finding?.rule_id;
    if (typeof id !== "string" || !id.trim() || seen.has(id))
      throw Error("Missing or duplicate finding ID");
    if (
      typeof path !== "string" ||
      !path ||
      path.startsWith("/") ||
      path.includes("\\") ||
      /^[A-Za-z]:/.test(path) ||
      path.split("/").includes("..")
    )
      throw Error("Invalid candidate path");
    if (
      !Number.isInteger(line) ||
      line < 1 ||
      typeof rule !== "string" ||
      !rule
    )
      throw Error("Invalid candidate location or rule");
    seen.add(id);
    return { finding_id: id, path, line, rule_id: rule };
  });
  if (!candidates.length) throw Error("The scan has no candidates to review");
  candidates.sort((a, b) =>
    a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0,
  );
  return {
    schema_version: "1",
    base_sha: report.base_sha,
    merge_base_sha: report.merge_base_sha,
    head_sha: report.head_sha,
    reviewers,
    candidates,
  };
}

export function createPacket(report, reviewers) {
  const content = packetContent(report, reviewers);
  return createPacketFromContent(content);
}

export function createPacketFromContent(content) {
  const reviewers = content.reviewers;
  const packet_id = hash(content);
  const manifest = {
    ...content,
    packet_id,
    integrity_note:
      "SHA-256 detects accidental mismatch only; it does not authenticate reviewers or content.",
  };
  const templates = Object.fromEntries(
    reviewers.map((reviewer) => [
      reviewer,
      content.candidates.map((candidate) => ({
        packet_id,
        finding_id: candidate.finding_id,
        annotator_id: reviewer,
        annotator_kind: null,
        verdict: null,
        verdict_reason: null,
        evidence_urls: [],
        severity: null,
        exploitability: null,
        reachability: "unknown",
        source: null,
        security_decision: null,
        sink: null,
        missing_control: null,
        existing_control: null,
        attack_scenario: null,
        preconditions: null,
        impact: null,
        noise_type: null,
      })),
    ]),
  );
  return { manifest, templates };
}

export function writePacket(cwd, report, reviewers, destination) {
  if (typeof destination !== "string" || !destination)
    throw Error("A new output directory is required");
  return writePacketFiles(cwd, createPacket(report, reviewers), destination);
}

export function writePacketFiles(cwd, { manifest, templates }, destination) {
  if (typeof destination !== "string" || !destination)
    throw Error("A new output directory is required");
  const reviewers = manifest.reviewers;
  const dir = resolve(cwd, destination);
  mkdirSync(dir);
  writeFileSync(
    join(dir, "manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
    { encoding: "utf8", flag: "wx" },
  );
  for (const reviewer of reviewers)
    writeFileSync(
      join(dir, `${reviewer}.template.jsonl`),
      lines(templates[reviewer]),
      { encoding: "utf8", flag: "wx" },
    );
  return {
    directory: dir,
    packet_id: manifest.packet_id,
    candidates: manifest.candidates.length,
  };
}

export function buildPacketReference(manifest, first, second, decisions = []) {
  if (
    !manifest ||
    !["1", "research-1"].includes(manifest.schema_version) ||
    !Array.isArray(manifest.reviewers) ||
    !Array.isArray(manifest.candidates)
  )
    throw Error("Invalid packet manifest");
  const content =
    manifest.schema_version === "1"
      ? {
          schema_version: manifest.schema_version,
          base_sha: manifest.base_sha,
          merge_base_sha: manifest.merge_base_sha,
          head_sha: manifest.head_sha,
          reviewers: manifest.reviewers,
          candidates: manifest.candidates,
        }
      : {
          schema_version: manifest.schema_version,
          reviewers: manifest.reviewers,
          prs: manifest.prs,
          candidates: manifest.candidates,
          snapshot_audit_created_at: manifest.snapshot_audit_created_at,
          scope: manifest.scope,
        };
  if (manifest.schema_version === "research-1" && !Array.isArray(manifest.prs))
    throw Error("Invalid research packet PRs");
  if (hash(content) !== manifest.packet_id)
    throw Error("Packet manifest integrity mismatch");
  if (
    manifest.reviewers.length !== 2 ||
    manifest.reviewers.some((x) => !reviewerPattern.test(x)) ||
    manifest.reviewers[0] === manifest.reviewers[1]
  )
    throw Error("Invalid manifest reviewers");
  const ids = new Set(manifest.candidates.map((x) => x.finding_id));
  if (!ids.size || ids.size !== manifest.candidates.length)
    throw Error("Invalid manifest candidates");
  for (const group of [first, second, decisions]) {
    if (!Array.isArray(group)) throw Error("Annotations must be arrays");
    for (const record of group) {
      if (
        record.packet_id !== manifest.packet_id ||
        !ids.has(record.finding_id)
      )
        throw Error("Annotation does not belong to this packet");
    }
  }
  if (
    first.some((x) => x.annotator_id !== manifest.reviewers[0]) ||
    second.some((x) => x.annotator_id !== manifest.reviewers[1])
  )
    throw Error("Annotation reviewer does not match the packet");
  const result = buildReference(first, second, decisions);
  const reviewed = new Set([...first, ...second].map((x) => x.finding_id));
  return {
    ...result,
    packet_id: manifest.packet_id,
    ...(manifest.schema_version === "1"
      ? { base_sha: manifest.base_sha, head_sha: manifest.head_sha }
      : { pr_count: manifest.prs.length }),
    not_reviewed_by_either: manifest.candidates
      .filter((x) => !reviewed.has(x.finding_id))
      .map((x) => x.finding_id),
    limitations: [
      ...result.limitations,
      "Packet integrity is not authentication; reviewer identity and independence remain unverified.",
    ],
  };
}
