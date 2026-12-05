// Small functional render checks using the shipped inline UI, without a browser or backend.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const html = fs.readFileSync(require('node:path').join(__dirname,'../web/index.html'),'utf8');
assert.doesNotMatch(html, /#analyst-queue\s*\{\s*display:\s*none\s*!important;/);
assert.match(html, /if\(name==='investigations'\)loadAnalystQueue\(\)/);
assert.match(html, /\['overview','Tổng quan'\]/);
assert.match(html, /workspaceContent=socOverview\(data,linkedAlert\)/);assert.match(html, /function socOverview\(data,a\)\{[\s\S]*?responsePanel\(data,a\)/);
assert.match(html, /a\.ai_group\?\.representative_alert_id/);
assert.match(html, /\/investigation'/);
assert.match(html, /101200.*101201.*101202/);
assert.match(html, /search_account_events:'Tìm cảnh báo tạo tài khoản hoặc thay đổi nhóm Linux/);
assert.match(html, /data-view="investigations"[^>]*>.*Điều tra &amp; phản ứng/);
assert.doesNotMatch(html, /data-view="response"/);
assert.match(html, /if\(name==='response'\)name='investigations'/);
assert.match(html, /id="investigation-back"[^>]*>← Trở lại cảnh báo/);
assert.match(html, /history\.replaceState\(\{view:initialView/);
assert.match(html, /addEventListener\('popstate'/);
assert.match(html, /history\.replaceState\(history\.state,'',url\)/);
assert.match(html, /\$\('investigation-back'\)\.hidden=!a/);
assert.match(html, /\$\('investigation-back'\)\.onclick=\(\)=>\{const id=selectedInvestigation;showView\('alerts'\);if\(id\)openAlert\(id\)\}/);
const navigationSource=html.slice(html.indexOf('    function showView('),html.indexOf("    document.querySelectorAll('[data-view]').forEach(b=>b.onclick"));
let activeView='dashboard';const navigationPushes=[];
const navButtons=['dashboard','alerts','logs','investigations','intel'].map(view=>({dataset:{view},classList:{toggle(_name,active){if(active)activeView=view}}}));
const navigationElements=new Map();
const navigationScope={views:navButtons.map(button=>button.dataset.view),labels:{alerts:'Cảnh báo',investigations:'Điều tra'},
  pageDescriptions:{alerts:'',investigations:''},location:{href:'http://localhost:8100/'},URL,
  history:{pushState(state,_title,url){navigationPushes.push([state.view,String(url)])}},
  document:{body:{classList:{toggle(){}}},querySelector:()=>({dataset:{view:activeView}}),querySelectorAll:()=>navButtons},
  $:id=>{if(!navigationElements.has(id))navigationElements.set(id,{classList:{toggle(){},remove(){}},textContent:''});return navigationElements.get(id)},
  logsWorkspace:{onView(){}},loadAnalystQueue(){},scrollTo(){},setTimeout(){}};
vm.runInNewContext(navigationSource+'\nthis.navigate=showView;',navigationScope);
navigationScope.navigate('alerts');navigationScope.navigate('investigations');navigationScope.navigate('alerts',false);
assert.deepEqual(navigationPushes.map(([view])=>view),['alerts','investigations']);
assert.equal(activeView,'alerts');
const popstateSource=html.match(/    addEventListener\('popstate'.*?;\r?\n/)[0];
let popstateHandler;
navigationScope.addEventListener=(_name,handler)=>{popstateHandler=handler};
navigationScope.URLSearchParams=URLSearchParams;
vm.runInNewContext(popstateSource,navigationScope);
navigationScope.navigate('investigations');
popstateHandler({state:{view:'alerts'}});
assert.equal(activeView,'alerts');
assert.equal(navigationPushes.length,3);
const backSource=html.match(/    \$\('investigation-back'\)\.onclick=.*?;\r?\n/)[0];
const openedAlerts=[];
const backButton={};
const backScope={selectedInvestigation:'alert-1',showView:view=>navigationScope.navigate(view),openAlert:id=>openedAlerts.push(id),$:()=>backButton};
vm.runInNewContext(backSource,backScope);
backScope.selectedInvestigation='alert-2';
backButton.onclick();
assert.deepEqual(openedAlerts,['alert-2']);
assert.match(html, /\['queued','running'\]\.includes\(a\.ai_status\)/);
assert.match(html, /\['completed','failed'\]\.includes\(a\.ai_status\)\?'Điều tra lại'/);
const source = html.slice(html.indexOf('    const aiStages='),html.indexOf('    function renderProgress(){'));
const scope = {
  icon:()=>'',esc:s=>String(s).replaceAll('<','&lt;').replaceAll('>','&gt;'),
  date:String,localTime:String,state:s=>String(s),duration:s=>String(s),reviewReason:s=>s
};
scope.sev=()=> 'medium';scope.severityName=()=> 'Trung bình';scope.logSource=()=> 'Zeek';
const statusSource=html.slice(html.indexOf('    function badge('),html.indexOf('    function backend('));
const rowSource=html.slice(html.indexOf('    function row('),html.indexOf('    function empty('));
const alertSummarySource=html.slice(html.indexOf('    function alertSummary('),html.indexOf('    async function goInvestigation('));
vm.runInNewContext(statusSource+'\n'+rowSource+'\n'+alertSummarySource+'\nthis.alertRow=row;this.alertSummary=alertSummary;',scope);
const groupedAlert={id:'alert-2',rule:{id:'100181',description:'DNS'},agent:{name:'victim'},
  ai_status:'skipped',ai_group:{representative_alert_id:'alert-1',policy:'active_similarity',match:'Cùng domain'},ai_skip_reason:'Đã gộp'};
assert.match(scope.alertRow(groupedAlert),/Đã gộp/);
assert.match(scope.alertSummary(groupedAlert),/Xem cuộc điều tra liên quan/);
assert.match(scope.alertSummary(groupedAlert),/Cùng domain/);
const exactGroupedAlert={...groupedAlert,ai_group:{...groupedAlert.ai_group,policy:'exact_source_event',
  match:'Cùng Agent, thời điểm, nguồn log và nội dung log gốc.'}};
assert.match(scope.alertSummary(exactGroupedAlert),/Cùng Agent, thời điểm, nguồn log và nội dung log gốc/);
assert.match(scope.alertRow({...groupedAlert,ai_group:null}),/Đã bỏ qua/);
vm.runInNewContext(source+'\nthis.render=progressHTML;',scope);
let out=scope.render({ai_status:'running',ai_progress:{model:'qwen3:8b'},investigation:{
  incident_id:'INV-test',node:'collecting',model_calls:2,tool_calls:3,started_at:Date.now()/1000-5,
  limits:{model_calls:4,tool_calls:6,seconds:900}}});
assert.match(out,/Đang thu thập bằng chứng/);
assert.match(out,/Lượt gọi mô hình: 2\/4/);
assert.match(out,/Lượt gọi công cụ: 3\/6/);
assert.doesNotMatch(out,/Stage \d\/6|%/);
out=scope.render({ai_status:'failed',ai_progress:{},investigation:{incident_id:'INV-test',
  node:'failed',error:'<untrusted log text>',started_at:Date.now()/1000,stop_reason:'invalid_report'}});
assert.match(out,/&lt;untrusted log text&gt;/);
assert.match(out,/invalid_report/);
assert.equal(scope.render({ai_status:'skipped'}),'');
assert.match(scope.render({ai_status:'running',ai_progress:{step:2,stage:'investigating'}}),/Giai đoạn 2\/6/);
console.log('Investigation UI render checks passed.');
const summarySource=html.slice(html.indexOf('    function shortAssessment('),html.indexOf('    function analystPanel('));
scope.verdictName=x=>x;
scope.ACTION_LABEL={increase_monitoring:'Tăng giám sát'};
vm.runInNewContext(summarySource+'\nthis.assessment=assessmentPanel;this.investigationWorkspace=investigationWorkspace;this.shortSummary=shortAssessment;this.assessmentText=assessmentText;this.recordedEvidence=recordedEvidence;',scope);
const longId='WAZUH-'+'a'.repeat(64),ref='EV-'+'b'.repeat(24);
assert.equal(scope.shortSummary(`Cảnh báo ${longId} từ 192.168.1.2. Câu thứ hai. Câu thứ ba.`), 'Cảnh báo từ 192.168.1.2. Câu thứ hai.');
const report={verdict:'inconclusive',confidence:null,reasoning:`Cảnh báo ${longId}. Chưa đủ bằng chứng. Câu thứ ba.`,
  findings:[{statement:'Quan sát <đáng ngờ>',evidence_ids:[ref]}],
  hypotheses:[{statement:'Giả thuyết DNS',status:'open',supporting:[ref],refuting:[],question:'Domain nào được truy vấn?'}],
  unknowns:['Chưa rõ câu trả lời DNS'],recommendations:['Xem thêm log DNS'],
  tool_outcomes:[{tool:'search_zeek_dns',status:'empty'},{tool:'summarize_dns_activity',status:'ok',aggregate_evidence_id:ref,dns_summary:{matched_records:12,unique_queries:8,scope:{window_seconds:60}}}]};
const card=scope.assessment({report,summary:{},status:'completed',finding_evidence:[{evidence_id:ref,event_time:'2026-11-17T01:00:00Z',data:{dns:{query:'example.test'}}}]},{});
const collapsed=scope.investigationWorkspace({report,summary:{},status:'completed'},{});
assert.match(collapsed,/^<details class="investigation-workspace response-workspace" data-overview-workspace="investigation"><summary>Kết quả điều tra/);
assert.match(collapsed,/Đánh giá của AI/);
assert.match(card,/Độ tin cậy: Chưa có/);
assert.doesNotMatch(card,/Phát hiện chính/);
assert.doesNotMatch(card,/Quan sát &lt;đáng ngờ&gt;/);
assert.match(card,/search_zeek_dns: không có kết quả/);
assert.match(card,/Domain nào được truy vấn\?/);
assert.doesNotMatch(card,/Gợi ý bước phản ứng/);
assert.match(card,/12 bản ghi đã lưu · 8 tên query khác nhau/);
assert.match(card,/Phạm vi thời gian chưa được ghi/);
assert.doesNotMatch(card,/Câu thứ ba/);
assert.doesNotMatch(card,new RegExp(longId));
const skippedTool=scope.assessment({report:{...report,tool_outcomes:[{tool:'search_zeek_dns',status:'skipped',error:'tool_already_used'}]},summary:{}},{});
assert.match(skippedTool,/search_zeek_dns: đã bỏ qua vì tool đã được sử dụng/);
assert.doesNotMatch(skippedTool,/tool_already_used/);
const withoutOutcomes=scope.assessment({report:{...report,hypotheses:[],tool_outcomes:[]},summary:{}},{});
assert.match(withoutOutcomes,/Không có trạng thái công cụ được ghi/);
assert.match(scope.assessment({status:'running',summary:{}},{}),/AI đang thu thập và phân tích bằng chứng/);
assert.match(scope.assessment({status:'failed',summary:{error:'<lỗi>'}},{}),/&lt;lỗi&gt;/);
assert.match(scope.assessmentText('**Kiểm tra** `dns`\n<script>alert(1)</script>'),/<strong>Kiểm tra<\/strong> <code>dns<\/code><br>&lt;script&gt;/);
assert.doesNotMatch(scope.assessmentText('<img src=x onerror=alert(1)>'),/<img/);
const metrics=scope.assessment({status:'completed',summary:{},report:{verdict:'inconclusive',tool_outcomes:[
  {tool:'summarize_dns_activity',status:'ok',dns_summary:{matched_records:25,unique_queries:22,query_types:{A:10,NULL:7},scope:{domain:'<lab.test>',agent_id:'001',since:'03:19Z',until:'03:49Z'}}},
  {tool:'search_zeek_connections',status:'truncated',count:10,total_matched:68},
  {tool:'search_process_events',status:'empty'},
  {tool:'search_auth_events',status:'truncated',count:1,total_matched:12,authentication_summary:{scope:{since:'01:00Z',until:'01:30Z'},groups:[{username:'victim',source_ip:'192.0.2.7',failure_count:11,failure_record_count:11,success_count:0,success_record_count:0}]}}
]}},{zeek_data:{qtype_name:'NULL'}});
assert.match(metrics,/25 bản ghi đã lưu · 22 tên query khác nhau · NULL: 7, A: 10/);
assert.match(metrics,/&lt;lab\.test&gt;/);assert.doesNotMatch(metrics,/<lab\.test>/);
assert.match(metrics,/03:19Z → 03:49Z/);
assert.match(metrics,/search_zeek_connections: đã trả 10\/68 bản ghi phù hợp/);
assert.match(metrics,/victim · 192\.0\.2\.7: 11 lần thử xác nhận thất bại · 11 bản ghi thất bại · 0 lần thành công/);
assert.match(metrics,/01:00Z → 01:30Z/);
assert.doesNotMatch(scope.recordedEvidence([{tool:'summarize_dns_activity',status:'error'}],{}),/0 bản ghi/);
const grounded={status:'available',incident_id:'INV-1',knowledge_guidance:{playbook_id:'PB-DNS',title:'DNS',source:'dns.txt',passages:[{id:'G1',section:'RESPONSE',text:'Monitor DNS.'}]},
  actions:[{status:'proposed',action:'increase_monitoring',target:'001',reason:'Theo dõi DNS.',guidance_ids:['G1']}]};
const groundedCard=scope.assessment({report:{...report,incident_id:'INV-1'},summary:{},status:'completed'},{grounded_response:grounded});
assert.doesNotMatch(groundedCard,/PB-DNS/);
assert.doesNotMatch(scope.assessment({report,summary:{}},{}),/Xem thêm log DNS/);
console.log('Investigation summary card checks passed.');
const panels=html.slice(html.indexOf('    function analystPanel('),html.indexOf('    function activityHTML('));
vm.runInNewContext(panels+'\nthis.review=analystPanel;this.hypotheses=hypothesisPanel;',scope);
assert.match(scope.review({summary:{needs_analyst:true,review_reasons:['Need authorization']},report:{analyst_tasks:['Verify owner']},status:'completed'}),/Lưu đánh giá/);
assert.match(scope.review({summary:{needs_analyst:true,review_reasons:['System check']},report:{analyst_tasks:['Kiểm tra cổng 80','Kiểm tra cổng 53']},status:'completed'}),/Kiểm tra cổng 80.*Kiểm tra cổng 53/);
assert.doesNotMatch(scope.review({summary:{needs_analyst:true},report:{analyst_tasks:[]},status:'completed'}),/Nội dung AI đề xuất xác minh/);
assert.match(scope.review({summary:{analyst_review:{decision:'benign',notes:'<untrusted>',created:1}}}),/&lt;untrusted&gt;/);
assert.match(scope.hypotheses({summary:{hypotheses:[{id:'H-001',statement:'Check access',status:'open',supporting:['EV-test'],refuting:[],question:'<verify>'}]}}),/EV-test/);
console.log('Analyst and hypothesis UI render checks passed.');
const responseSource=html.slice(html.indexOf('    function renderResponse('),html.indexOf('    async function loadKnowledge('));
const elements={'response-history':{innerHTML:''}};
scope.alerts=[{id:'alert-1',rule:{description:'SSH brute force'},agent:{name:'host-1'},timestamp:1,
  investigation_report:{verdict:'malicious',incident_id:'INV-1'},
  playbook_proposal:{status:'matched',incident_id:'INV-1',playbook_id:'PB-SSH-001',playbook_name:'SSH Brute Force Response',
    playbook_source:'ssh_bruteforce.txt',playbook_text:'PLAYBOOK ID: PB-SSH-001\n<script>untrusted</script>',
    selection:{method:'ai',reason:'SCOPE khớp <b>SSH</b>'}}}];
scope.responseHistory=[];scope.$=id=>elements[id];scope.goInvestigation=()=>{};
vm.runInNewContext(responseSource+'\nthis.renderResponse=renderResponse;this.responsePlans=responsePlans;this.responsePlaybooks=responsePlaybooks;this.planHTML=planHTML;this.loadPlan=loadPlan;this.selection=selection;this.setPlanChoice=setPlanChoice;this.restoreRemovedChoices=restoreRemovedChoices;this.wirePlans=wirePlans;',scope);
scope.renderResponse([{action:'block_domain',status:'simulated',timestamp:1,name:'<script>x</script>',
  guidance_ids:['G1'],knowledge_guidance:{playbook_id:'PB-DNS'}}]);
assert.match(elements['response-history'].innerHTML,/Chặn domain/);
assert.match(elements['response-history'].innerHTML,/mô phỏng/);
assert.match(elements['response-history'].innerHTML,/PB-DNS · G1/);
const responsePanelSource=html.slice(html.indexOf('    function responsePanel('),html.indexOf('    function analystPanel('));
vm.runInNewContext(responsePanelSource+'\nthis.responsePanel=responsePanel;',scope);
const responseCard=scope.responsePanel({status:'completed',report:scope.alerts[0].investigation_report},scope.alerts[0]);
assert.match(responseCard,/Kế hoạch phản ứng/);
// The AI-chosen playbook for this investigation run is shown with its reason, text escaped.
assert.match(responseCard,/Playbook AI chọn: SSH Brute Force Response/);
assert.match(responseCard,/PB-SSH-001 · Nguồn: ssh_bruteforce\.txt/);
assert.match(responseCard,/Lý do AI chọn: SCOPE khớp &lt;b&gt;SSH&lt;\/b&gt;/);
assert.match(responseCard,/&lt;script&gt;untrusted&lt;\/script&gt;/);
assert.doesNotMatch(responseCard,/<script>untrusted/);
// A choice made for an earlier investigation run is not shown.
assert.doesNotMatch(scope.responsePanel({status:'completed',report:{verdict:'malicious',incident_id:'INV-2'}},
  {...scope.alerts[0],id:'alert-2'}),/Playbook AI chọn/);
scope.responsePlaybooks['alert-3']={status:'not_found',incident_id:'INV-3',selection:{reason:'Không playbook nào khớp'}};
assert.match(scope.planHTML('alert-3'),/AI không tìm thấy playbook phù hợp trong kho tri thức/);
delete scope.responsePlaybooks['alert-3'];
assert.match(responseCard,/AI lập kế hoạch phản ứng/);
assert.doesNotMatch(responseCard,/Duyệt từng đề xuất; hệ thống chỉ ghi nhận mô phỏng/);
assert.doesNotMatch(responseCard,/Gợi ý có sẵn từ điều tra/);
scope.responsePlans['alert-1']={status:'proposed',actions:[],knowledge_guidance:{}};
assert.doesNotMatch(scope.planHTML('alert-1'),/Gợi ý có sẵn từ điều tra/);
delete scope.responsePlans['alert-1'];
assert.equal(scope.responsePanel({status:'running'},{}),'');
assert.doesNotMatch(scope.responsePanel({status:'failed',report:{}},scope.alerts[0]),/data-plan-create/);
console.log('Integrated playbook and response UI rendering checks passed.');
const evidenceSource=html.slice(html.indexOf('    function localizeSyslogLog('),html.indexOf('    function investigate('));
scope.date=value=>`LOCAL(${value})`;
scope.localTime=value=>`LOCAL(${value})`;
const eventTime='2026-11-20T08:00:00Z',collectedAt='2026-11-20T08:01:00Z';
const rawLog='Nov 20 08:00:00 victim sshd[4752]: pam_unix(sshd:auth): authentication failure';
const originalTimezone=process.env.TZ;
process.env.TZ='Asia/Saigon';
try{
  vm.runInNewContext(evidenceSource+'\nthis.renderEvidence=evidenceHTML;',scope);
  const evidence=scope.renderEvidence({event_time:eventTime,collected_at:collectedAt,evidence_id:'EV-time',
    source_record_id:'source-1',source:'wazuh',evidence_type:'observed',
    data:{event_time:eventTime,full_log:rawLog,rule:{description:'Failed login'}}});
  assert.match(evidence,/LOCAL\(2026-11-20T08:00:00Z\)/);
  assert.match(evidence,/LOCAL\(2026-11-20T08:01:00Z\)/);
  assert.match(evidence,/Nov 20 15:00:00 victim sshd/);
  assert.match(evidence,/Đoạn log đã lưu trước quy đổi giờ/);
  assert.match(evidence,/Nov 20 08:00:00 victim sshd/);
  assert.match(evidence,/"event_time": "2026-11-20T08:00:00Z"/);
  assert.match(evidence,/"full_log": "Nov 20 08:00:00 victim/);
  const unmatched=scope.renderEvidence({event_time:'2026-11-20T08:10:00Z',evidence_id:'EV-unmatched',
    data:{full_log:rawLog,rule:{description:'Failed login'}}});
  assert.match(unmatched,/Nov 20 08:00:00 victim sshd/);
  assert.doesNotMatch(unmatched,/Log nguồn nguyên bản \(UTC\)/);
}finally{
  if(originalTimezone===undefined)delete process.env.TZ;else process.env.TZ=originalTimezone;
}
const overviewSource=html.slice(html.indexOf('    function recordedEvidence('),html.indexOf('    function assessmentPanel('));
vm.runInNewContext(overviewSource+'\nthis.recordedEvidence=recordedEvidence;',scope);
const overview=scope.recordedEvidence([{tool:'summarize_dns_activity',status:'ok',
  dns_summary:{scope:{since:eventTime,until:collectedAt},matched_records:1}}],{zeek_data:{}});
assert.match(overview,/LOCAL\(2026-11-20T08:00:00Z\).*LOCAL\(2026-11-20T08:01:00Z\)/);
const activitySource=html.slice(html.indexOf('    function activityHTML('),html.indexOf('    function evidenceHTML('));
scope.state=value=>value;scope.duration=value=>String(value);scope.toolPurposes={};
vm.runInNewContext(activitySource+'\nthis.activity=activityHTML;',scope);
const activity=scope.activity({kind:'tool',name:'search_auth_events',state:'completed',
  started:1,finished:2,query:{since:eventTime,until:collectedAt}},0);
assert.match(activity,/Từ LOCAL\(2026-11-20T08:00:00Z\).*Đến LOCAL\(2026-11-20T08:01:00Z\)/);
const corrected=scope.activity({kind:'tool',name:'search_zeek_connections',state:'completed',outcome:'ok',
  query:{ip:'192.168.19.129'},scope_adjustment:{requested_ip:'10.10.10.10',effective_ip:'192.168.19.129',source:'alert.src_ip'}},0);
assert.match(corrected,/10\.10\.10\.10.*không có trong bằng chứng/);
assert.match(corrected,/192\.168\.19\.129.*không xác minh IP model yêu cầu/);
const localScope=scope.activity({kind:'tool',name:'search_privilege_events',state:'completed',outcome:'ok',
  scope_interpretation:'Bao gồm log sudo cục bộ không có trường IP.'},0);
assert.match(localScope,/Phạm vi:.*không có trường IP/);
console.log('Investigation timestamps use local display; stored evidence JSON remains UTC.');
scope.responsePlans['alert-1']={id:'RP-1',status:'proposed',verdict:'malicious',verdict_source:'model_report',summary:'Plan <b>x</b>',note:'n',
  knowledge_guidance:{playbook_id:'PB-DNS',title:'DNS response',source:'dns.txt',sha256:'abc',passages:[{id:'G1',section:'RESPONSE',text:'Filter the domain <script>x</script>'}],d3fend_references:[{id:'D3-DNSTA',title:'DNS Traffic Analysis',tactic:'Detect',text:'DNS <script>untrusted</script>'}]},
  actions:[{id:'A1',action:'block_domain',target:'tunnel.lab.local',reason:'r',evidence_ids:['EV-1'],guidance_ids:['G1'],phase:'containment',impact:'low',reversible:true,mitigation:'M1037',command:'c',rollback:'rb',status:'proposed',policy_reasons:[]},
           {id:'A2',action:'kill_process',target:'<img src=x>',reason:'r',evidence_ids:[],guidance_ids:['G1'],phase:'eradication',impact:'high',reversible:false,mitigation:null,command:'c',rollback:'rb',status:'rejected',policy_reasons:['Mục tiêu không xuất hiện']}]};
const planOut=scope.planHTML('alert-1');
assert.doesNotMatch(planOut,/Đề xuất phản ứng|Chờ analyst duyệt|Plan &lt;b&gt;x&lt;\/b&gt;/);
assert.doesNotMatch(planOut,/Chờ duyệt/);
assert.match(planOut,/Chặn domain/);assert.match(planOut,/tunnel\.lab\.local/);
assert.match(planOut,/&lt;img src=x&gt;/);assert.doesNotMatch(planOut,/<img src=x>/);
assert.match(planOut,/data-plan-check="A2"[^>]*disabled/);assert.doesNotMatch(planOut,/data-plan-remove/);assert.match(planOut,/Mục tiêu không xuất hiện/);
assert.match(planOut,/<b>G1<\/b>/);assert.match(planOut,/&lt;script&gt;x&lt;\/script&gt;/);
assert.match(planOut,/Tài liệu MITRE tham khảo/);assert.match(planOut,/D3-DNSTA<\/span><\/td><td>DNS Traffic Analysis/);
assert.match(planOut,/<table class="soc-overview-table d3-reference-table"/);
assert.match(planOut,/<th scope="col">Nội dung tham khảo<\/th>/);
assert.match(planOut,/Chưa có định nghĩa tiếng Việt/);assert.doesNotMatch(planOut,/DNS <script>untrusted<\/script>/);
assert.match(html,/<option value="d3fend">MITRE D3FEND<\/option>/);
assert.match(planOut,/data-plan-save="alert-1" +disabled/);assert.doesNotMatch(planOut,/data-plan-exec/);
const d3Text='MITRE D3FEND D3-DNSDL: DNS Denylisting\n\nTactic: Isolate\n\nDefinition: Blocking DNS traffic.\n\nSource: https://d3fend.mitre.org/technique/d3f:DNSDenylisting/\n\nMITRE knowledge-base article:\n## How it works\nFilter queries.\n- Domain name\n- DNS record type\n\n## Considerations\nAvoid over-blocking.\n\nMITRE inferred relationships (not evidence or proof of effectiveness):\n- MITRE ATT&CK Enterprise T1071.004 DNS | defense blocks DNS Network Traffic';
scope.responsePlans['alert-1'].knowledge_guidance.d3fend_references=[{id:'D3-DNSDL',title:'DNS Denylisting',tactic:'Isolate',text:d3Text,source_url:'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/'}];
const readable=scope.planHTML('alert-1');
assert.match(readable,/Chưa có định nghĩa tiếng Việt/);
assert.doesNotMatch(readable,/Blocking DNS traffic|Xem chi tiết trích đoạn|Định nghĩa gốc \(tiếng Anh\)/);
assert.match(readable,/<span class="d3-reference-tactic">Cô lập<\/span>/);
assert.doesNotMatch(readable,/Cô lập · Isolate/);
assert.match(readable,/href="https:\/\/d3fend\.mitre\.org\/technique\/d3f:DNSDenylisting\/"/);
assert.doesNotMatch(readable,/MITRE D3FEND D3-DNSDL: DNS Denylisting/);
const translatedD3Text=d3Text.replace('Definition: Blocking DNS traffic.',
  'Định nghĩa tiếng Việt (dịch tự động): Chặn lưu lượng DNS.\n\n* Dòng bổ sung <script>x</script>\n\nDefinition: Blocking DNS traffic.');
scope.responsePlans['alert-1'].knowledge_guidance.d3fend_references=[{id:'D3-DNSDL',title:'Danh sách chặn DNS (DNS Denylisting)',tactic:'Isolate',text:translatedD3Text,source_url:'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/'}];
const translated=scope.planHTML('alert-1');
assert.match(translated,/<p class="d3-reference-definition">Chặn lưu lượng DNS/);
assert.doesNotMatch(translated,/ĐỊNH NGHĨA · DỊCH TỰ ĐỘNG/);
assert.match(translated,/Dòng bổ sung &lt;script&gt;x&lt;\/script&gt;/);
assert.match(translated,/Danh sách chặn DNS<\/td>/);
assert.doesNotMatch(translated,/Danh sách chặn DNS \(DNS Denylisting\)|Định nghĩa gốc \(tiếng Anh\)|Xem chi tiết trích đoạn|Blocking DNS traffic/);
assert.doesNotMatch(translated,/<script>x<\/script>/);
scope.responsePlans['alert-1'].knowledge_guidance.d3fend_references=[{id:'D3-ID',title:'Identifier Analysis',
  display_title_vi:'Phân tích định danh',display_definition_vi:'Phân tích định danh an toàn.',text:'Definition: old',
  tactic:'Detect',source_url:'https://d3fend.mitre.org/technique/d3f:IdentifierAnalysis/'}];
const oldPlanTranslated=scope.planHTML('alert-1');
assert.match(oldPlanTranslated,/D3-ID<\/span><\/td><td>Phân tích định danh/);
assert.match(oldPlanTranslated,/Phân tích định danh an toàn/);
assert.doesNotMatch(oldPlanTranslated,/Identifier Analysis|Definition: old/);
scope.responsePlans['alert-1'].knowledge_guidance.d3fend_references=[{id:'D3-X',title:'<script>x</script>',tactic:'Isolate',text:'Definition: '+('x'.repeat(920))+'\nMITRE inferred relationships (not evidence or proof of effectiveness):\n- T1',source_url:'javascript:alert(1)'}];
const clippedReference=scope.planHTML('alert-1');
assert.match(clippedReference,/Chưa có định nghĩa tiếng Việt/);
assert.match(clippedReference,/&lt;script&gt;x&lt;\/script&gt;/);assert.doesNotMatch(clippedReference,/href="javascript:/);
const d3Source={kind:'d3fend',source:'MITRE D3FEND',title:'MITRE D3FEND',sha256:'a'.repeat(64),
  passages:[{id:'D3-DNSDL',section:'MITRE D3FEND',title:'DNS Denylisting',text:d3Text,source_url:'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/'}],
  d3fend_references:[{id:'D3-DNSDL',title:'DNS Denylisting',tactic:'Isolate',text:d3Text,source_url:'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/'}]};
scope.responsePlans['alert-1'].knowledge_guidance=d3Source;
scope.responsePlans['alert-1'].actions=[{id:'A1',action:'block_domain',target:'tunnel.lab.local',reason:'r',guidance_ids:['D3-DNSDL'],phase:'containment',impact:'low',reversible:true,status:'proposed',policy_reasons:[]}];
const d3Plan=scope.planHTML('alert-1');
assert.doesNotMatch(d3Plan,/Nguồn: MITRE D3FEND|Chuyên viên đối chiếu trước khi duyệt/);
assert.match(d3Plan,/Tài liệu MITRE tham khảo/);assert.match(d3Plan,/D3-DNSDL · DNS Denylisting/);
assert.match(d3Plan,/data-plan-check="A1"(?![^>]*disabled)/);assert.doesNotMatch(d3Plan,/data-plan-remove/);
assert.match(d3Plan,/data-plan-save="alert-1" +disabled/);assert.doesNotMatch(d3Plan,/data-plan-exec/);
scope.responsePlans['alert-1'].schema_version=2;
scope.responsePlans['alert-1'].actions=[{id:'A1',action:'Rà soát chính sách DNS',target:'tunnel.lab.local',
  reason:'Đối chiếu với domain được ghi nhận.',guidance_ids:['D3-DNSDL'],evidence_ids:['EV-1'],status:'proposed',source_review_reason:'Nguồn mô tả lọc DNS.'}];
scope.responsePlans['alert-1'].source_review='model_reviewed';
scope.responsePlans['alert-1'].source_review_excluded=[{action:'Đề xuất <x>',guidance_ids:['D3-X'],reason:'Nguồn không phù hợp.'}];
const freeformPlan=scope.planHTML('alert-1');
assert.match(freeformPlan,/Rà soát chính sách DNS/);assert.match(freeformPlan,/Đối chiếu với domain được ghi nhận/);
assert.match(freeformPlan,/Nguồn và bằng chứng/);assert.match(freeformPlan,/>Thực hiện<\/button>/);
assert.match(freeformPlan,/AI đối chiếu: Nguồn mô tả lọc DNS/);
assert.doesNotMatch(freeformPlan,/Nguồn AI thấy chưa phù hợp|Đề xuất &lt;x&gt;|Nguồn không phù hợp\./);
assert.doesNotMatch(freeformPlan,/Lệnh mô phỏng|ảnh hưởng low|M1037/);
scope.responsePlans['alert-1'].evidence_context={adjusted_for_model:true,
  factual_evidence_items_in_context:3,factual_evidence_items_available:4};
assert.match(scope.planHTML('alert-1'),/Bằng chứng gửi cho AI đã được rút gọn \(3\/4\)/);
scope.responsePlans['alert-1'].evidence_context={mode:'investigation_report_only',raw_evidence_sent:false};
scope.responsePlans['alert-1'].report_context={truncated:true};
assert.match(scope.planHTML('alert-1'),/Báo cáo điều tra đã được rút gọn cho AI/);
assert.doesNotMatch(scope.planHTML('alert-1'),/Bằng chứng gửi cho AI đã được rút gọn/);
scope.responsePlans['alert-1'].actions.push({id:'A2',action:'Kiểm tra thêm',target:'001',reason:'Xem lại nguồn.',
  guidance_ids:['D3-DNSDL'],evidence_ids:['EV-1'],status:'proposed',source_review_status:'unconfirmed',
  source_review_reason:'Cần chuyên viên kiểm tra.'});
const unconfirmedPlan=scope.planHTML('alert-1');
assert.doesNotMatch(unconfirmedPlan,/Đề xuất cần chuyên viên xác minh/);
assert.equal((unconfirmedPlan.match(/class="soc-overview-table response-actions-table"/g)||[]).length,1);
assert.match(unconfirmedPlan,/<th scope="col">Hành động<\/th>/);
assert.match(unconfirmedPlan,/<th scope="col">Chọn<\/th>/);
assert.match(unconfirmedPlan,/Rà soát chính sách DNS/);
assert.doesNotMatch(unconfirmedPlan,/Nguồn MITRE cần xác minh/);
assert.match(unconfirmedPlan,/Kiểm tra thêm/);assert.match(unconfirmedPlan,/Cần chuyên viên kiểm tra/);
assert.match(unconfirmedPlan,/data-plan-check="A2"(?![^>]*disabled)/);
assert.doesNotMatch(unconfirmedPlan,/Chờ duyệt/);
assert.equal(scope.selection('alert-1').approve.length,0);
assert.equal(scope.selection('alert-1').decline.length,0);
scope.setPlanChoice('alert-1','A2',true);
assert.ok(scope.selection('alert-1').approve.includes('A2'));
assert.ok(!scope.selection('alert-1').decline.includes('A1'));
assert.match(scope.planHTML('alert-1'),/data-plan-save="alert-1"(?![^>]*disabled)/);
assert.match(scope.planHTML('alert-1'),/data-plan-check="A2"[^>]*checked/);
assert.doesNotMatch(scope.planHTML('alert-1'),/<span class="status">Đã chọn<\/span>/);
scope.setPlanChoice('alert-1','A2',true);
assert.equal(scope.selection('alert-1').approve.length,0);
scope.setPlanChoice('alert-1','A2',false);
assert.equal(scope.selection('alert-1').decline.length,0);
assert.match(scope.planHTML('alert-1'),/Kiểm tra thêm/);
assert.doesNotMatch(scope.planHTML('alert-1'),/data-plan-remove/);
scope.restoreRemovedChoices('alert-1');
assert.equal(scope.selection('alert-1').decline.length,0);
assert.match(scope.planHTML('alert-1'),/Kiểm tra thêm/);
scope.responsePlans['alert-1'].actions[1].status='approved';
assert.match(scope.planHTML('alert-1'),/data-plan-check="A2"[^>]*checked/);
assert.match(scope.planHTML('alert-1'),/Ghi nhận mô phỏng/);
scope.setPlanChoice('alert-1','A2',false);
assert.match(scope.planHTML('alert-1'),/data-plan-exec="alert-1" +disabled/);
scope.restoreRemovedChoices('alert-1');
assert.doesNotMatch(scope.planHTML('alert-1'),/Nguồn MITRE cần xác minh/);
scope.responsePlans['alert-1'].actions[1].status='proposed';
const savedPlan=scope.responsePlans['alert-1'];
scope.responsePlans['alert-1']={...savedPlan,actions:[savedPlan.actions[1]]};
const onlyUnconfirmed=scope.planHTML('alert-1');
assert.match(onlyUnconfirmed,/Kiểm tra thêm/);
assert.doesNotMatch(onlyUnconfirmed,/Nguồn MITRE cần xác minh/);
assert.doesNotMatch(onlyUnconfirmed,/Không có đề xuất|Đề xuất cần chuyên viên xác minh/);
scope.responsePlans['alert-1']={...savedPlan,actions:[],source_review:'unavailable'};
const reviewUnavailable=scope.planHTML('alert-1');
assert.match(reviewUnavailable,/Chưa đối chiếu được/);assert.match(reviewUnavailable,/Chưa thể xác minh nguồn/);
assert.doesNotMatch(reviewUnavailable,/data-plan-exec/);
scope.responsePlans['alert-1']=savedPlan;
scope.renderResponse([{action:'block_domain',status:'simulated',knowledge_guidance:d3Source,guidance_ids:['D3-DNSDL']}]);
assert.match(elements['response-history'].innerHTML,/Nguồn: MITRE D3FEND · D3-DNSDL/);
scope.responsePlans['alert-1'].status='executed';
assert.doesNotMatch(scope.planHTML('alert-1'),/data-plan-exec/);
scope.responsePlans['legacy']={...scope.responsePlans['alert-1'],status:'proposed',knowledge_guidance:null};
assert.match(scope.planHTML('legacy'),/Chưa có nguồn hợp lệ/);
assert.doesNotMatch(scope.planHTML('legacy'),/data-plan-exec/);
console.log('Response plan UI checks passed.');

// A missing plan is different from an unavailable API: never offer to replace
// a saved plan while the lookup is still running or has failed.
(async()=>{
  const planBox={innerHTML:'',querySelectorAll:()=>[]};
  scope.CSS={escape:s=>s};scope.document={querySelector:()=>planBox};
  let finish;
  scope.api=()=>new Promise(resolve=>{finish=resolve});
  const pending=scope.loadPlan('alert-load');
  assert.match(planBox.innerHTML,/Đang tải kế hoạch/);
  assert.doesNotMatch(planBox.innerHTML,/data-plan-create/);
  finish({status:'proposed',actions:[],summary:'Kế hoạch đã lưu'});
  await pending;
  assert.equal(scope.responsePlans['alert-load'].summary,'Kế hoạch đã lưu');
  assert.doesNotMatch(planBox.innerHTML,/Kế hoạch đã lưu/);
  assert.match(planBox.innerHTML,/Lập lại kế hoạch \(AI\)/);
  scope.api=async()=>{const e=Error('Không kết nối được');e.status=503;throw e};
  await scope.loadPlan('alert-error');
  assert.match(planBox.innerHTML,/Không thể tải kế hoạch/);
  assert.match(planBox.innerHTML,/data-plan-retry/);
  assert.doesNotMatch(planBox.innerHTML,/data-plan-create/);
  scope.api=async()=>{const e=Error('Chưa có kế hoạch');e.status=404;throw e};
  await scope.loadPlan('alert-new');
  assert.match(planBox.innerHTML,/AI lập kế hoạch phản ứng/);
  console.log('Response plan loading checks passed.');
})().catch(e=>{console.error(e);process.exitCode=1});
