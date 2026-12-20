import { mkdirSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
export function initWorkflow(cwd, actionRef) {
  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+@[0-9a-f]{40}$/.test(actionRef ?? ""))
    throw Error("A published owner/repository@full-commit-sha is required");
  const directory = join(cwd, ".github", "workflows"),
    out = join(directory, "aegis-pr.yml");
  if (existsSync(out))
    throw Error("Workflow already exists; refusing to overwrite");
  mkdirSync(directory, { recursive: true });
  const text = `name: Aegis PR research\non:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  analyze:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Checkout pull request\n        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n          fetch-depth: 0\n          persist-credentials: false\n      - name: Generate review artifacts\n        id: aegis\n        uses: ${actionRef}\n        with:\n          base: \${{ github.event.pull_request.base.sha }}\n          head: \${{ github.event.pull_request.head.sha }}\n      - name: Confirm reports exist\n        env:\n          AEGIS_JSON: \${{ steps.aegis.outputs.json-path }}\n          AEGIS_SARIF: \${{ steps.aegis.outputs.sarif-path }}\n          AEGIS_MARKDOWN: \${{ steps.aegis.outputs.markdown-path }}\n        run: |\n          test -f "$AEGIS_JSON"\n          test -f "$AEGIS_SARIF"\n          test -f "$AEGIS_MARKDOWN"\n          node -e 'const fs=require("fs"),r=JSON.parse(fs.readFileSync(process.env.AEGIS_JSON,"utf8"));if(!Array.isArray(r.findings))throw Error("Invalid findings");fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,"## Aegis PR\\n\\nUnreviewed candidates: "+r.findings.length+". Manual review required. Reports stay in the job workspace.\\n");'\n`;
  writeFileSync(out, text, { encoding: "utf8", flag: "wx" });
  return out;
}
