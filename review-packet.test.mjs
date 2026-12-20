import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { createPacket, writePacket, buildPacketReference } from './review-packet.mjs';

const report={analysis_status:'heuristic_candidates_only',base_sha:'a'.repeat(40),merge_base_sha:'a'.repeat(40),head_sha:'b'.repeat(40),findings:[{hunk:{file_path:'src/a.ts',diff:'private source'},finding:{finding_id:'one',rule_id:'ts_ast.example',evidence_lines:[4],evidence_snippets:['sensitive-data']}},{hunk:{file_path:'src/b.ts'},finding:{finding_id:'two',rule_id:'ts_ast.example',evidence_lines:[7]}}]};
const completed = (row,verdict='needs_context')=>({...row,annotator_kind:'human',verdict,verdict_reason:'Requires manual context.',evidence_urls:['https://example.invalid/evidence'],severity:null,exploitability:null,reachability:'unknown'});

test('packets are bound to versions and omit source and sensitive fragments',()=>{
  const {manifest,templates}=createPacket(report,['alice','bob']);
  assert.equal(manifest.candidates.length,2);
  assert.doesNotMatch(JSON.stringify({manifest,templates}),/private source|sensitive-data/);
  assert.equal(templates.alice[0].verdict,null);
  assert.notEqual(createPacket({...report,head_sha:'c'.repeat(40)},['alice','bob']).manifest.packet_id,manifest.packet_id);
  assert.throws(()=>createPacket(report,['same','same']));
});
test('reference excludes unresolved and missing records and rejects packet or reviewer mismatch',()=>{
  const {manifest,templates}=createPacket(report,['alice','bob']);
  const a=[completed(templates.alice[0])], b=[completed(templates.bob[0],'false_positive')];
  const result=buildPacketReference(manifest,a,b);
  assert.equal(result.status,'provisional_not_golden');
  assert.deepEqual(result.unresolved_disagreements,['one']);
  assert.deepEqual(result.not_reviewed_by_either,['two']);
  assert.throws(()=>buildPacketReference(manifest,[{...a[0],packet_id:'wrong'}],b));
  assert.throws(()=>buildPacketReference({...manifest,head_sha:'c'.repeat(40)},a,b));
  assert.throws(()=>buildPacketReference(manifest,[{...a[0],finding_id:'unknown'}],b));
  assert.throws(()=>buildPacketReference(manifest,b,a));
  const judge=[completed({...templates.alice[0],annotator_id:'judge'},'false_positive')];
  assert.equal(buildPacketReference(manifest,a,b,judge).records[0].source,'adjudicated_self_reported');
});
test('packet creation refuses to overwrite an existing directory',()=>{
  const root=mkdtempSync(join(tmpdir(),'aegis-packet-'));
  writePacket(root,report,['alice','bob'],'packet');
  assert.match(readFileSync(join(root,'packet','manifest.json'),'utf8'),/packet_id/);
  assert.throws(()=>writePacket(root,report,['alice','bob'],'packet'));
});
test('CLI creates packets and builds provisional references without overwriting',()=>{
  const dir=mkdtempSync(join(tmpdir(),'aegis-packet-cli-'));
  const cli=join(process.cwd(),'cli.mjs');
  const scan=join(dir,'scan.json');
  writeFileSync(scan,JSON.stringify(report));
  execFileSync(process.execPath,[cli,'review-packet',scan,'alice','bob',join(dir,'packet')]);
  const manifest=join(dir,'packet','manifest.json');
  for(const name of ['alice','bob']) {
    const rows=readFileSync(join(dir,'packet',`${name}.template.jsonl`),'utf8').trim().split('\n').map(JSON.parse).map(x=>completed(x));
    writeFileSync(join(dir,`${name}.jsonl`),rows.map(x=>JSON.stringify(x)).join('\n')+'\n');
  }
  const args=[cli,'packet-reference',manifest,join(dir,'alice.jsonl'),join(dir,'bob.jsonl'),'-',join(dir,'reference.json')];
  execFileSync(process.execPath,args);
  const reference=JSON.parse(readFileSync(join(dir,'reference.json'),'utf8'));
  assert.equal(reference.records.length,2);
  assert.equal(reference.status,'provisional_not_golden');
  assert.throws(()=>execFileSync(process.execPath,args,{stdio:'pipe'}));
});
