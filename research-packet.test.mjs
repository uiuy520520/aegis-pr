import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createResearchPacket } from './research-packet.mjs';
import { buildPacketReference } from './review-packet.mjs';

const pr={repo:'owner/repo',pr_number:1,base_sha:'a'.repeat(40),head_sha:'b'.repeat(40)};
const other={...pr,pr_number:2};
const audit={created_at:'2026-12-20T00:00:00Z',records:[{repo:pr.repo,pr_number:1,raw:{status:'needs_review'},context:{status:'metadata_consistent'}},{repo:pr.repo,pr_number:2,raw:{status:'missing',recorded_path:'dataset/raw/missing.json'},context:{status:'metadata_consistent'}}]};
const findings=[{pr,hunk:{file_path:'src/a.ts',start_line:2,diff:'private source'},finding:{finding_id:'one',rule_id:null,vulnerability_class:'sample',evidence_lines:null,evidence_snippets:['private content']}},{pr,hunk:{file_path:'binary.lockb'},finding:{finding_id:'two',evidence_lines:[],vulnerability_class:'dependency'}}];
const complete=(x)=>({...x,annotator_kind:'human',verdict:'needs_context',verdict_reason:'Needs context',evidence_urls:['https://example.invalid/evidence']});

test('research packet retains every PR and accurately describes missing evidence',()=>{
  const {manifest,templates}=createResearchPacket([pr,other],findings,audit,['a','b']);
  assert.equal(manifest.prs.length,2);
  assert.equal(manifest.prs.find(x=>x.pr_number===2).candidate_count,0);
  assert.equal(manifest.prs.find(x=>x.pr_number===2).raw_snapshot_metadata,'missing');
  assert.equal(manifest.prs.find(x=>x.pr_number===2).raw_recorded_path,'dataset/raw/missing.json');
  assert.equal(manifest.snapshot_audit_created_at,audit.created_at);
  assert.equal(manifest.candidates[0].location_precision,'hunk_start_only');
  assert.equal(manifest.candidates[0].evidence_line,null);
  assert.equal(manifest.candidates[0].rule_id,null);
  assert.equal(manifest.candidates[1].location_precision,'file_only');
  assert.doesNotMatch(JSON.stringify({manifest,templates}),/private source|private content/);
  const result=buildPacketReference(manifest,[complete(templates.a[0])],[complete(templates.b[0])]);
  assert.equal(result.pr_count,2);
  assert.deepEqual(result.not_reviewed_by_either,['two']);
});
test('rejects inconsistent PR versions, missing IDs, missing audits and manifest modifications',()=>{
  assert.throws(()=>createResearchPacket([pr,other],[{...findings[0],pr:{...pr,head_sha:'c'.repeat(40)}}],audit,['a','b']));
  assert.throws(()=>createResearchPacket([pr,other],[{...findings[0],finding:{...findings[0].finding,finding_id:null}}],audit,['a','b']));
  assert.throws(()=>createResearchPacket([pr,other],findings,{records:[audit.records[0]]},['a','b']));
  const {manifest,templates}=createResearchPacket([pr,other],findings,audit,['a','b']);
  const changed={...manifest,prs:[{...manifest.prs[0],head_sha:'d'.repeat(40)},manifest.prs[1]]};
  assert.throws(()=>buildPacketReference(changed,[complete(templates.a[0])],[complete(templates.b[0])]));
});
