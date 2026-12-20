#!/usr/bin/env node
import { search, collect, saveJsonl } from "./core.mjs";
import { writeFileSync, readFileSync, existsSync } from "node:fs";
import { toSarif } from "./sarif.mjs";
import {
  buildRequest,
  explainCandidate,
  explanationMarkdown,
  verifyExplanation,
} from "./ai-explain.mjs";
import { initWorkflow } from "./init-workflow.mjs";
import { queryOsv } from "./osv-local.mjs";
import { toMarkdown } from "./markdown-report.mjs";
import { evaluate } from "./evaluate.mjs";
import { buildReference } from "./reference-builder.mjs";
import { writePacket, buildPacketReference } from "./review-packet.mjs";
import { writeResearchPacket } from "./research-packet.mjs";
import { scanGit } from "./local-scan.mjs";
import { createReview } from "./review.mjs";
import { diagnose } from "./doctor.mjs";
function reportLanguage(args, required) {
  if (args.length === required) return "zh";
  if (
    args.length === required + 2 &&
    args[required] === "--lang" &&
    ["zh", "en"].includes(args[required + 1])
  )
    return args[required + 1];
  throw Error("Use --lang zh or --lang en after the required arguments");
}
try {
  const [cmd, ...a] = process.argv.slice(2);
  if (cmd === "doctor") {
    if (a.length) throw Error("Usage: doctor");
    const result = diagnose(process.cwd());
    console.log(JSON.stringify(result, null, 2));
    if (result.ready_for_local_scan !== true) process.exitCode = 1;
  } else if (cmd === "review") {
    const language = reportLanguage(a, 3);
    console.log(
      JSON.stringify(
        createReview(process.cwd(), a[0], a[1], a[2], language),
        null,
        2,
      ),
    );
  } else if (cmd === "research-packet") {
    if (a.length !== 6)
      throw Error(
        "Usage: research-packet prs.jsonl candidates.jsonl snapshot-audit.json reviewer1 reviewer2 new-directory",
      );
    const read = (p) =>
      readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
    const audit = JSON.parse(readFileSync(a[2], "utf8"));
    console.log(
      JSON.stringify(
        writeResearchPacket(
          process.cwd(),
          read(a[0]),
          read(a[1]),
          audit,
          [a[3], a[4]],
          a[5],
        ),
        null,
        2,
      ),
    );
  } else if (cmd === "review-packet") {
    if (a.length !== 4)
      throw Error(
        "Usage: review-packet scan.json reviewer1 reviewer2 new-directory",
      );
    const scan = JSON.parse(readFileSync(a[0], "utf8"));
    console.log(
      JSON.stringify(
        writePacket(process.cwd(), scan, [a[1], a[2]], a[3]),
        null,
        2,
      ),
    );
  } else if (cmd === "packet-reference") {
    if (a.length !== 5)
      throw Error(
        "Usage: packet-reference manifest.json first.jsonl second.jsonl decisions.jsonl|- output.json",
      );
    const read = (p) =>
      readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
    const manifest = JSON.parse(readFileSync(a[0], "utf8"));
    const result = buildPacketReference(
      manifest,
      read(a[1]),
      read(a[2]),
      a[3] === "-" ? [] : read(a[3]),
    );
    writeFileSync(a[4], JSON.stringify(result, null, 2) + "\n", {
      encoding: "utf8",
      flag: "wx",
    });
    console.log(
      "Provisional packet reference saved; human independence is not verified.",
    );
  } else if (cmd === "reference") {
    if (a.length !== 4)
      throw Error(
        "Usage: reference first.jsonl second.jsonl decisions.jsonl|- output.json",
      );
    const read = (p) =>
      readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
    const ref = buildReference(
      read(a[0]),
      read(a[1]),
      a[2] === "-" ? [] : read(a[2]),
    );
    writeFileSync(a[3], JSON.stringify(ref, null, 2), {
      encoding: "utf8",
      flag: "wx",
    });
    console.log("Provisional reference saved; independence not verified.");
  } else if (cmd === "ai-verify") {
    if (a.length !== 2)
      throw Error("Usage: ai-verify scan.json explanation.json");
    const result = verifyExplanation(
      JSON.parse(readFileSync(a[0], "utf8")),
      JSON.parse(readFileSync(a[1], "utf8")),
    );
    console.log(JSON.stringify(result, null, 2));
    if (!result.matches) process.exitCode = 1;
  } else if (cmd === "ai-markdown") {
    if (a.length !== 2)
      throw Error("Usage: ai-markdown explanation.json output.md");
    writeFileSync(
      a[1],
      explanationMarkdown(JSON.parse(readFileSync(a[0], "utf8"))),
      { encoding: "utf8", flag: "wx" },
    );
    console.log("Human review report saved.");
  } else if (cmd === "ai-preview") {
    if (a.length !== 2 || !/^\d+$/.test(a[1]))
      throw Error("Usage: ai-preview scan.json index");
    console.log(
      JSON.stringify(
        buildRequest(JSON.parse(readFileSync(a[0], "utf8")), Number(a[1])),
        null,
        2,
      ),
    );
  } else if (cmd === "ai-explain") {
    if (a.length !== 3 || !/^\d+$/.test(a[1]))
      throw Error("Usage: ai-explain scan.json index output.json");
    if (existsSync(a[2])) throw Error("Output already exists");
    const result = await explainCandidate(
      JSON.parse(readFileSync(a[0], "utf8")),
      Number(a[1]),
      {
        endpoint: process.env.AEGIS_AI_ENDPOINT,
        model: process.env.AEGIS_AI_MODEL,
        apiKey: process.env.AEGIS_AI_KEY,
      },
    );
    writeFileSync(a[2], JSON.stringify(result, null, 2), {
      encoding: "utf8",
      flag: "wx",
    });
    console.log("AI explanation saved; it is unverified.");
  } else if (cmd === "init") {
    if (a.length !== 1)
      throw Error("Usage: init owner/repository@full-commit-sha");
    console.log(initWorkflow(process.cwd(), a[0]));
  } else if (cmd === "osv") {
    if (a.length !== 2) throw Error("Usage: osv <scan.json> <output.json>");
    if (existsSync(a[1])) throw Error("Output already exists");
    const result = await queryOsv(JSON.parse(readFileSync(a[0], "utf8")));
    writeFileSync(a[1], JSON.stringify(result, null, 2), {
      encoding: "utf8",
      flag: "wx",
    });
    console.log(
      "OSV query completed; review coverage and errors in the output.",
    );
  } else if (cmd === "evaluate") {
    if (a.length !== 3)
      throw Error(
        "Usage: evaluate <reference.jsonl> <predictions.jsonl> <output.json>",
      );
    const read = (p) =>
      readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
    const referenceText = readFileSync(a[0], "utf8");
    let reference;
    try {
      const obj = JSON.parse(referenceText);
      reference = Array.isArray(obj.records) ? obj.records : null;
    } catch {}
    if (!reference) reference = read(a[0]);
    writeFileSync(
      a[2],
      JSON.stringify(evaluate(reference, read(a[1])), null, 2),
      { encoding: "utf8", flag: "wx" },
    );
    console.log("Evaluation created; annotation provenance is not verified.");
  } else if (cmd === "markdown") {
    const language = reportLanguage(a, 2);
    const report = JSON.parse(readFileSync(a[0], "utf8"));
    writeFileSync(a[1], toMarkdown(report, language), {
      encoding: "utf8",
      flag: "wx",
    });
    console.log("Markdown report created; not published.");
  } else if (cmd === "sarif") {
    if (a.length !== 2) throw Error("用法：sarif <scan.json> <output.sarif>");
    const report = JSON.parse(readFileSync(a[0], "utf8"));
    writeFileSync(a[1], JSON.stringify(toSarif(report), null, 2), {
      encoding: "utf8",
      flag: "wx",
    });
    console.log("已產生 SARIF 候選報告；尚未發布。");
  } else if (cmd === "scan") {
    if (!a[0]) throw Error("用法：scan <base> [head] [output.json]");
    const result = scanGit(process.cwd(), a[0], a[1] || "HEAD");
    const body = JSON.stringify(result, null, 2);
    if (a[2]) writeFileSync(a[2], body, { encoding: "utf8", flag: "wx" });
    else console.log(body);
  } else if (cmd === "search") {
    const n = Number(a[0] || 70);
    if (!Number.isInteger(n) || n < 1 || n > 300)
      throw Error("數量須介於 1 至 300");
    const rows = search(n);
    saveJsonl(a[1] || "discovery.jsonl", rows);
    console.log(
      `找到 ${rows.length} 筆有明確文字證據的候選；未完成篩選或安全標註。`,
    );
  } else if (cmd === "collect") {
    if (!a[0] || !a[1] || a.length > 3)
      throw Error("Usage: collect owner/repo number [output.json]");
    const output = a[2] || "pr.json";
    if (existsSync(output)) throw Error("Output already exists");
    const data = collect(a[0], a[1]);
    writeFileSync(output, JSON.stringify(data, null, 2), {
      encoding: "utf8",
      flag: "wx",
    });
    console.log(
      `Collected ${data.hunks.length} hunks and ${data.findings.length} unreviewed candidates.`,
    );
  } else
    console.log(
      "用法：node cli.mjs doctor\n       node cli.mjs review <base> <head> <new-output-directory>\n       node cli.mjs research-packet <prs.jsonl> <candidates.jsonl> <snapshot-audit.json> <reviewer1> <reviewer2> <new-directory>\n       node cli.mjs review-packet <scan.json> <reviewer1> <reviewer2> <new-directory>\n       node cli.mjs packet-reference <manifest.json> <first.jsonl> <second.jsonl> <decisions.jsonl|-> <output.json>\n       node cli.mjs reference <first.jsonl> <second.jsonl> <decisions.jsonl|-> <output.json>\n       node cli.mjs ai-verify <scan.json> <explanation.json>\n       node cli.mjs ai-preview <scan.json> <index>\n       node cli.mjs ai-explain <scan.json> <index> <output.json>\n       node cli.mjs ai-markdown <explanation.json> <output.md>\n       node cli.mjs init <owner/repo@sha>\n       node cli.mjs osv <scan.json> <output.json>\n       node cli.mjs evaluate <reference.jsonl> <predictions.jsonl> <output.json>\n       node cli.mjs markdown <scan.json> <output.md>\n       node cli.mjs sarif <scan.json> <output.sarif>\n       node cli.mjs scan <base> [head] [output.json]\n       node cli.mjs search [數量] [output.jsonl]\n       node cli.mjs collect owner/repo number [output.json]",
    );
} catch (e) {
  console.error(`錯誤：${e.message}`);
  process.exitCode = 1;
}
