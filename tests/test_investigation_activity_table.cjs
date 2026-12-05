const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const html=fs.readFileSync(path.join(__dirname,'../web/index.html'),'utf8');
const scope={Date,Number,encodeURIComponent,
  esc:s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),
  aiStages:{planning:'AI lập kế hoạch'},investigationToolTitle:x=>x,
  investigationLabel:x=>({completed:'Hoàn thành',running:'Đang chạy',ok:'Có kết quả',error:'Lỗi'}[x]||x),
  date:x=>new Date(x*1000).toISOString(),localTime:x=>x,duration:x=>`${Math.floor(x)} giây`,
  investigationLabels:{ok:'Có kết quả'},toolPurposes:{},
  investigationTextValue:x=>String(x||'Chưa ghi nhận'),investigationRefs:ids=>ids.join(', ')};
const source=html.slice(html.indexOf('    function authenticationPanel('),html.indexOf('    // Phase 10.3:'))+
  html.slice(html.indexOf('    function activityTitle('),html.indexOf('    // Local browser translation'));
vm.runInNewContext(source+'\nthis.render=investigationActivityTable;',scope);
scope.investigationTextValue=x=>scope.esc(x||'Chưa ghi nhận');
scope.socEvidenceButtons=ids=>ids.map(scope.esc).join(', ');
vm.runInNewContext(html.slice(html.indexOf('    const toolPurposes='),html.indexOf('    function shortAssessment('))+'\nthis.toolPurposes=toolPurposes;',scope);
const capabilities=fs.readFileSync(path.join(__dirname,'../agents/investigation_tools.py'),'utf8').split('CAPABILITIES = {')[1].split('\n}')[0];
for(const match of capabilities.matchAll(/^\s*'([^']+)':/gm))assert(scope.toolPurposes[match[1]],'Missing purpose: '+match[1]);
const rows=[
  {kind:'stage',id:'step-1',name:'planning',state:'completed',started:100,finished:179},
  {kind:'model',id:'model-1',name:'v3_planner',state:'completed',started:100,finished:179},
  {kind:'tool',id:'tool-1',name:'search_auth_events',state:'completed',outcome:'ok',started:179,finished:179,result_count:0,
   query:{arguments:{username:'victim',agent_id:'002',since:'2026-12-03T17:39:03+07:00',limit:0}},evidence_ids:['EV-test'],error:'<untrusted>',
   model_explanation:{task_id:'Q4',question:'Có xác thực đáng ngờ không?',reason:'Kiểm tra xác thực.'},
   action_contexts:[{question_id:'Q5',round:2,question:'Có cần đọc lại không?',reason:'Lý do dùng lại riêng.',cache_hit:true}]},
  {kind:'tool',id:'tool-2',name:'search_auth_events',state:'running',started:180},
  {kind:'model',id:'model-2',name:'<script>alert(1)</script>',state:'error',started:181}
];
const out=scope.render(rows,20);
assert.equal((out.match(/class="audit-step-row"/g)||[]).length,5);
assert.equal((out.match(/class="audit-step-detail"/g)||[]).length,5);
assert.match(out,/Đã nhận phản hồi/);
assert.match(out,/Có kết quả/);
assert.match(out,/EV-test/);
assert.match(out,/<dt>Xác minh câu hỏi<\/dt><dd><b>Q4<\/b> — Có xác thực đáng ngờ không\?/);
assert.match(out,/<dt>Agent ID<\/dt><dd>002<\/dd>/);
assert.match(out,/<dt>Mục đích công cụ<\/dt>/);
assert.match(out,/<dt>Giới hạn<\/dt><dd>0<\/dd>/);
assert.doesNotMatch(out,/Kiểm tra xác thực/);
assert.match(out,/Lý do dùng lại riêng/);
assert.match(out,/không thực thi công cụ mới/);
assert.match(out,/&lt;untrusted&gt;/);
assert.doesNotMatch(out,/<script>alert/);
assert.match(out,/&quot;limit&quot;: 0/);
assert.match(out,/aria-expanded="false"/);
assert.match(out,/data-activity-started="180"/);
assert.match(out,/class="audit-brief"/);
assert.doesNotMatch(out,/Thông tin bước điều tra/);
const chosen=scope.render([{kind:'model',id:'chosen',name:'v3_planner',state:'completed',
  selected_tools:[{name:'search_auth_events',question_id:'Q2',reason:'Check <source>',arguments:{limit:0}}]}],null);
assert.match(chosen,/Công cụ AI yêu cầu \(1\)/);
assert.match(chosen,/search_auth_events/);
assert.match(chosen,/Q2/);
assert.doesNotMatch(chosen,/Check &lt;source&gt;/);
assert.match(chosen,/&quot;limit&quot;: 0/);
assert.match(chosen,/<section class="log-group"><h4>Thông tin công cụ AI yêu cầu<\/h4><dl>/);
assert.match(chosen,/<dt>Công cụ<\/dt><dd>search_auth_events<\/dd>/);
assert.match(chosen,/<dt>Giới hạn<\/dt><dd>0<\/dd>/);
assert.match(chosen,/<\/dl><details class="soc-question-technical audit-parameters">/);
assert.doesNotMatch(chosen,/<details class="log-fold">/);
assert.match(out,/<summary>Tham số thực tế đã gửi<\/summary>/);
assert.match(out,/<h4>Thông tin dùng lại kết quả<\/h4><dl>/);
const multi=scope.render([{kind:'model',id:'multi',name:'v3_assessor',state:'completed',selected_tools:[
  {name:'search_auth_events',question_id:'Q1',arguments:{limit:0}},
  {name:'search_process_events',question_id:'Q2',arguments:{agent_id:'002'}}]}],null);
assert.match(multi,/Công cụ AI yêu cầu · 1\/2/);
assert.match(multi,/Công cụ AI yêu cầu · 2\/2/);
assert.match(multi,/<dt>Agent ID<\/dt><dd>002<\/dd>/);
const compact=scope.render([{kind:'tool',id:'compact',name:'search_auth_events',state:'completed',outcome:'ok',result_count:62,
  query:{agent_id:'002',since:'start',until:'end',limit:100},evidence_ids:['EV-62'],
  model_explanation:{task_id:'Q4',question:'Có hoạt động auth bất thường không?',reason:'Xác định hoạt động auth bất thường.'}}],null);
assert.doesNotMatch(compact,/<dt>Lý do chọn truy vấn<\/dt>|<dt>Nhiệm vụ<\/dt>|Lý do AI đã lưu/);
assert.match(compact,/<dt>Mục đích công cụ<\/dt>/);
assert.match(compact,/<dt>Xác minh câu hỏi<\/dt><dd><b>Q4<\/b> — Có hoạt động auth bất thường không\?/);
assert.match(compact,/<dt>Kết quả<\/dt><dd>Có kết quả · 62 bản ghi trả về<\/dd>/);
assert.match(compact,/<dt>ID bằng chứng<\/dt><dd>EV-62<\/dd>/);
assert.match(compact,/&quot;limit&quot;: 100/);
const processHTML=scope.render([{kind:'tool',id:'process',name:'search_process_events',state:'completed',outcome:'empty',result_count:0}],null);
assert.match(processHTML,/log audit đã lưu/);
assert.match(processHTML,/không kiểm tra trực tiếp PID trong \/proc/);
assert.doesNotMatch(processHTML,/Xem kết quả công cụ đã ghi nhận/);
assert.match(chosen,/AI lập kế hoạch và chọn công cụ/);
const conclusion=scope.render([{kind:'model',id:'end',name:'v3_assessor',state:'completed',model_decision:'conclude'}],null);
assert.match(conclusion,/AI đánh giá bằng chứng và quyết định bước tiếp theo/);
assert.match(conclusion,/AI quyết định kết luận điều tra/);
assert.doesNotMatch(conclusion,/Chọn công cụ điều tra|Không có danh sách công cụ/);
assert.match(out,/Xem trạng thái và thời gian đã ghi trong Audit/);
const v3Rows=[
  {kind:'stage',id:'s',name:'planning',state:'completed',investigation_engine:'adaptive_v3'},
  {kind:'v3_plan',id:'b',name:'v3_planner',state:'completed',v3_record:{hypotheses:2,questions:4}},
  {kind:'v3_round',id:'r0',name:'v3_loop',state:'completed',investigation_round:0,v3_record:{executed_tools:4,reused_tools:0,new_evidence:6,added_questions:[]}},
  {kind:'model',id:'m1',name:'v3_assessor',state:'completed',investigation_round:1,model_decision:'conclude'},
  {kind:'v3_round',id:'r1',name:'v3_loop',state:'completed',outcome:'error',error:'invalid_assessment',investigation_round:1,v3_record:{executed_tools:0,reused_tools:0,new_evidence:0,added_questions:[]}},
  {kind:'stage',id:'c',name:'concluding',state:'completed',investigation_engine:'adaptive_v3'}
];
const v3Output=scope.render(v3Rows,null);
assert.match(v3Output,/Lập kế hoạch ban đầu/);
assert.match(v3Output,/Ghi nhận kế hoạch ban đầu/);
assert.match(v3Output,/Ghi nhận kết quả lượt công cụ ban đầu/);
assert.match(v3Output,/quyết định bước tiếp theo · Vòng 1/);
assert.match(v3Output,/Tổng hợp báo cáo điều tra/);
assert.match(v3Output,/class="status failed">Lỗi/);
assert.match(v3Output,/4 lần thực thi công cụ/);
assert.doesNotMatch(v3Output,/v3_loop|task_investigator|PlanPatch/);
assert(v3Output.indexOf('data-audit-step="v3_round:r0"')<v3Output.indexOf('data-audit-step="model:m1"'));
assert.match(scope.render([{kind:'stage',id:'legacy',name:'planning',state:'completed'}],null),/AI lập kế hoạch/);
assert.match(out,/id="dossier-more"/);
assert.doesNotMatch(scope.render([],null),/id="dossier-more"/);
assert.match(scope.render([],null),/Chưa có bản ghi/);
assert.match(html,/workspaceContent=adaptivePlanPanel\(data\)\+investigationActivityTable/);
assert.doesNotMatch(html,/data\.adaptive\?socAuditSummary103\(data\)/);
assert.match(html,/expandedSteps\.get\(button\.dataset\.auditStep\)/);
assert.match(html,/\.audit-step-toggle\{[^}]*color:var\(--text\)/);
scope.socList=x=>Array.isArray(x)?x:[];
scope.socText=scope.esc;
vm.runInNewContext(html.slice(html.indexOf('    function socTaskContext('),html.indexOf('    function socTaskDetail('))+
  '\nthis.taskContext=socTaskContext;',scope);
const taskContext=scope.taskContext({question:'Xác minh tiến trình?',hypotheses:['H1']},
  {adaptive:{engine:'adaptive_v3',hypotheses:[{id:'H1',explanation:'Nguyên nhân <chưa rõ>'}]}});
assert.match(taskContext,/Câu hỏi và giả thuyết liên quan/);
assert.match(taskContext,/Xác minh tiến trình/);
assert.match(taskContext,/Nguyên nhân &lt;chưa rõ&gt;/);
assert.doesNotMatch(taskContext,/Chưa ghi nhận|Tiêu chí hoàn thành|Ưu tiên|Nguồn ứng viên|khoảng trống/);
const historicalContext=scope.taskContext({completion_criteria:'Đối chiếu log',candidate_sources:['auth'],priority:0},{});
assert.match(historicalContext,/Đối chiếu log/);
assert.match(historicalContext,/auth/);
assert.equal(scope.taskContext({},{}),'');
if(process.argv[2]){
  const css=html.match(/<style>([\s\S]*?)<\/style>/)[1];
  const wire=`document.querySelectorAll('[data-audit-step]').forEach(b=>{b.onclick=()=>{const o=b.getAttribute('aria-expanded')!=='true';b.setAttribute('aria-expanded',String(o));document.getElementById(b.getAttribute('aria-controls')).hidden=!o}})`;
  fs.writeFileSync(process.argv[2],`<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>${css}</style><body><main id="investigation-dossier" style="padding:24px"><h2>Nhật ký điều tra — kiểm tra giao diện</h2><p>Dữ liệu minh họa từ bộ kiểm tra giao diện.</p>${out}</main><script>${wire}</script></body></html>`);
}
console.log('Investigation activity table checks passed.');
