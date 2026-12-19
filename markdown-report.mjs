const safe = value => String(value ?? '').replace(/[\r\n\t]+/g,' ').replace(/[&\\`|<>\[\]()!*~#]/g, ch => ({'&':'&amp;','\\':'&#92;','`':'&#96;','|':'&#124;','<':'&lt;','>':'&gt;','[':'&#91;',']':'&#93;','(':'&#40;',')':'&#41;','!':'&#33;','*':'&#42;','_':'&#95;','~':'&#126;','#':'&#35;'}[ch]));
export function toMarkdown(report){
 if (!report || report.analysis_status !== 'heuristic_candidates_only' || !Array.isArray(report.findings) || !Array.isArray(report.skipped_files)) throw Error('Invalid Aegis scan report');
 const out=['# Aegis PR 審查報告','','> 以下為待人工查證的候選，並非已確認的漏洞；沒有命中不代表安全。','',`- 基準版本：${safe(report.base_sha)}`,`- 比較起點：${safe(report.merge_base_sha)}`,`- 目標版本：${safe(report.head_sha)}`,`- 變更檔案：${Number(report.changed_files) || 0}；已掃描：${Number(report.scanned_files) || 0}`,`- 候選數：${report.findings.length}；略過檔案：${report.skipped_files.length}`,'','## 待確認候選',''];
 if (!report.findings.length) out.push('沒有產生候選；未涵蓋的程式路徑仍可能存在問題。','');
 for(const [i,row] of report.findings.entries()) {const f=row.finding ?? {}; const line=f.evidence_lines?.[0];out.push(`### ${i+1}. ${safe(f.rule_id || '未提供規則')}`,'',`- 檔案：${safe(row.hunk?.file_path || '未知')}`,`- 行號：${Number.isInteger(line)&&line>0?line:'未知'}`,'- 狀態：需要更多脈絡，尚未確認','');}
 const dep=report.dependency_inventory;
 if(dep){out.push('## 直接依賴變更','',`- 清單狀態：${safe(dep.status)}`,'');for(const d of (dep.changed_direct_dependencies??[]))out.push(`- ${safe(d.manifest)} / ${safe(d.package)}：${safe(d.old_resolved_version??d.old_declared??'新增')} → ${safe(d.resolved_version??'未解析')}；公告查詢：${safe(d.advisory_status)}`);if(!dep.changed_direct_dependencies?.length)out.push('- 未辨識到變更；未涵蓋範圍仍需檢查。');for(const d of (dep.unresolved_lock_comparisons??[]))out.push(`- 未解析：${safe(d.manifest)} / ${safe(d.package)}（${safe(d.base_status)} → ${safe(d.head_status)}）`);for(const m of (dep.manifests??[]))if(m.status!=='compared')out.push(`- manifest ${safe(m.path)}：${safe(m.status)}`);out.push(`- lockfile manifest 清查：${safe(dep.lockfile_manifest_enumeration??'未知')}`,'');}
 const lockEntries=dep?.lock_entry_inventory;
 if(lockEntries){out.push('## Lockfile 套件項目變更','','分類依 lockfile 宣告，尚未驗證實際安裝與部署可達性。','');for(const d of lockEntries.changes??[]){out.push(`- ${safe(d.lockfile)} / ${safe(d.entry)}：${safe(d.old_version??'新增')} → ${safe(d.resolved_version??'移除')}；分類：${safe(d.dependency_role)}；公告：${safe(d.advisory_status)}${d.osv_ids?.length?'（'+d.osv_ids.map(safe).join(', ')+'）':''}`);for(const kind of ['direct','transitive'])for(const e of d.role_evidence?.[kind]??[])out.push(`  - ${safe(kind)}：${safe(e.from||'根目錄')} / ${safe(e.section)}`);}for(const x of lockEntries.lockfiles??[]){if(x.status!=='compared')out.push(`- 未完成比較：${safe(x.path)}（${safe(x.base)} → ${safe(x.head)}）`);if(x.unresolved_graph_edges)out.push(`- ${safe(x.path)}：${Number(x.unresolved_graph_edges)} 條依賴關係未解析`);}for(const x of lockEntries.unresolved??[])out.push(`- 未解析：${safe(x.lockfile)} / ${safe(x.entry)}`);out.push('');}
 const cross=report.cross_file_context;
 if(cross){out.push('## 跨檔案匯入脈絡','',`- 狀態：${safe(cross.status)}；已讀取檔案：${Array.isArray(cross.files)?cross.files.length:0}；未解析關係：${Array.isArray(cross.unresolved)?cross.unresolved.length:0}`,'');for(const e of cross.edges??[])out.push(`- ${safe(e.from)} → ${safe(e.to)}`);out.push('');}
 out.push('## 覆蓋與限制','');
 for(const item of (Array.isArray(report.limitations)?report.limitations:[])) out.push(`- ${safe(item)}`);
 for(const item of (Array.isArray(dep?.limitations)?dep.limitations:[])) out.push(`- ${safe(item)}`);
 for(const item of (Array.isArray(lockEntries?.limitations)?lockEntries.limitations:[])) out.push(`- ${safe(item)}`);
 for(const item of (Array.isArray(cross?.limitations)?cross.limitations:[])) out.push(`- ${safe(item)}`);
 if(report.skipped_files.length){out.push('','### 未掃描檔案','');for(const x of report.skipped_files)out.push(`- ${safe(x.path)}：${safe(x.reason)}`)}
 return out.join('\n')+'\n';
}
