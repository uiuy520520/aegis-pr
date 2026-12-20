import test from 'node:test';
import assert from 'node:assert/strict';
import {toMarkdown} from './markdown-report.mjs';

const report={analysis_status:'heuristic_candidates_only',base_sha:'base',merge_base_sha:'base',head_sha:'head',changed_files:1,scanned_files:1,skipped_files:[],findings:[{hunk:{file_path:'src/handler.ts'},finding:{rule_id:'ts_ast.verbose_error_response',evidence_lines:[12],evidence_snippets:['DO_NOT_PUBLISH']}}],cross_file_context:{status:'partial_static',edges:[{from:'src/handler.ts',to:'src/error.ts'}],unresolved:[]}};
test('reports guidance and bounded context in both languages without snippets',()=>{
  for(const [language,expected] of [['zh','如何做'],['en','What to do']]) {
    const output=toMarkdown(report,language);
    assert.match(output,new RegExp(expected));
    assert.match(output,/src\/handler\.ts/);
    assert.match(output,/src\/error\.ts/);
    assert.doesNotMatch(output,/DO_NOT_PUBLISH/);
  }
});
test('rejects unsupported language and malformed reports',()=>{
  assert.throws(()=>toMarkdown(report,'fr'));
  assert.throws(()=>toMarkdown({},'en'));
});
test('translates known limitation descriptions in Chinese reports',()=>{
  const withLimitation={...report,limitations:['No vulnerability advisory lookup is performed.']};
  assert.match(toMarkdown(withLimitation,'zh'),/未查詢漏洞公告/);
});
