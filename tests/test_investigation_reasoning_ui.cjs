const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(path.join(__dirname,'../web/index.html'),'utf8');
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const key=x=>String(x??'').normalize('NFKC').trim().toLowerCase();
const state={question:null};
const scope={socWorkspaceState:state,socWorkspaceSync:()=>{},socList:x=>Array.isArray(x)?x:[],
  esc,socText:esc,socTextKey:key,socUniqueText:xs=>[...new Set((xs||[]).filter(x=>typeof x==='string'&&x.trim()))],
  investigationToolTitle:x=>x,investigationLabel:x=>x||'Chưa ghi nhận',investigationRefs:xs=>xs.map(esc).join(' '),
  socEvidenceNumber:id=>({'EV-1':1,'EV-2':2}[id]??null)};
const source=html.slice(html.indexOf('    function socTaskStatus('),html.indexOf('    // Reuse the existing typed evidence renderer'));
const refs=html.slice(html.indexOf('    function socEvidenceButtons('),html.indexOf('    function socOverview('));
const wiring=html.slice(html.indexOf('    function socWireWorkspace('),html.indexOf('    async function openInvestigationEvidence('));
vm.runInNewContext(refs+source+wiring+'\nthis.render=adaptivePlanPanel;this.sourcePanel=socQuestionEvidenceSources;this.rows=socTaskRows;',scope);
const action=(reason,extra={})=>({action_id:'A1',tool:'search_rootkit_evidence',rationale:reason,
  arguments:{pid:6778},returned_count:4,status:'ok',executed:true,evidence_ids:['EV-1','EV-2'],...extra});
const data={id:'INV-preview',status:'completed',summary:{investigation_engine:'adaptive_v3'},
  report:{hypotheses:[{id:'H1',status:'open'}]},adaptive:{engine:'adaptive_v3',
  hypotheses:[{id:'H1',explanation:'Tiến trình 6778 có thể bị ẩn.'}],tasks:[
    {id:'Q1',question:'Tiến trình có bị ẩn không?',hypotheses:['H1'],status:'completed',
     assessment:{findings:[{statement:'Có dấu hiệu cần kiểm chứng.',evidence_ids:['EV-1']},
       {statement:'Có dấu hiệu cần kiểm chứng.',evidence_ids:['EV-2']}]},
     batches:[{batch_id:'v3-0-Q1',round:1,actions:[action('Đối chiếu <dấu hiệu>.')]}]},
    {id:'Q2',question:'Có thay đổi tệp không?',hypotheses:['H1'],status:'inconclusive',
     assessment:{findings:[],outcome_reason:'Có thay đổi tệp không?'},batches:[
       {batch_id:'v3-2-Q2',round:3,actions:[action('Kiểm tra lần đầu.',{returned_count:0})]},
       {batch_id:'v3-5-Q2',round:6,actions:[action('Lý do dùng lại khác.',{cache_hit:true,executed:false,status:'duplicate',returned_count:0})]}]},
    {id:'Q3',question:'<Nội dung log không tin cậy>',hypotheses:['H1'],status:'pending',batches:[],assessment:{findings:[]}}
  ]}};
data.adaptive.tasks[0].answer_evidence_sources=[
  {evidence_id:'EV-1',tool:'get_alert',evidence_type:'trigger',source_product:'wazuh',rule_groups:['rootcheck'],retrievals:[]},
  {evidence_id:'EV-2',tool:'search_rootkit_evidence',source_product:'wazuh',rule_groups:['rootcheck'],query:{pid:6778},
   retrievals:[{round:1,question_id:'Q0',reason:'Lý do của truy vấn nguồn.',arguments:{pid:6778},returned_count:4,evidence_ids:['EV-2','EV-3']}]}
];
const original=JSON.stringify(data);
let out=scope.render(data);
assert.equal((out.match(/Có dấu hiệu cần kiểm chứng\./g)||[]).length,1);
assert.equal((out.match(/Tiến trình 6778 có thể bị ẩn\./g)||[]).length,1);
assert.doesNotMatch(out,/Đã trả lời|Kết quả nhiệm vụ|Chọn một hành động/);
assert.match(out,/1\/3 câu hỏi có câu trả lời/);
assert.match(out,/data-investigation-evidence="EV-1"/);
assert.match(out,/data-investigation-evidence="EV-2"/);
assert.match(out,/aria-label="Xem bằng chứng số 2"/);
assert.match(out,/Nguồn bằng chứng AI sử dụng/);
assert.match(out,/Lý do của truy vấn nguồn/);
assert.match(out,/Bằng chứng công cụ trả về/);
assert.match(out,/data-investigation-evidence="EV-3"/);
assert.match(out,/&quot;pid&quot;: 6778/);
const borrowed=JSON.parse(JSON.stringify(data.adaptive.tasks[0]));
borrowed.batches[0].actions[0].evidence_ids=[];
borrowed.batches[0].actions[0].returned_count=0;
const borrowedPanel=scope.sourcePanel(borrowed);
assert.match(borrowedPanel,/Nguồn bằng chứng AI sử dụng/);
assert.match(borrowedPanel,/Công cụ thu thập đã lưu/);
assert.match(borrowedPanel,/Wazuh · Rootcheck/);
assert.match(borrowedPanel,/Cảnh báo gốc được đọc khi khởi tạo hồ sơ/);
assert.match(borrowedPanel,/Có trong kết quả Lượt 1 · Q0/);
borrowed.batches[0].actions[0].evidence_ids=['EV-1'];
const mixedPanel=scope.sourcePanel(borrowed);
assert.match(mixedPanel,/data-investigation-evidence="EV-2"/);
assert.match(mixedPanel,/data-investigation-evidence="EV-1"/);
borrowed.batches[0].actions[0].evidence_ids=['EV-1','EV-2'];
borrowed.batches[0].actions[0].cache_hit=true;
assert.equal(scope.sourcePanel(borrowed),borrowedPanel); // sources don't depend on the question's attempts
borrowed.assessment.findings=[];
assert.equal(scope.sourcePanel(borrowed),'');
assert.doesNotMatch(out,/Các lượt kiểm tra câu hỏi/);
const q1Details=out.slice(out.indexOf('id="soc-question-Q1"'),out.indexOf('data-soc-question="Q2"'));
assert.match(q1Details,/data-investigation-evidence="EV-1"/);
assert.match(q1Details,/data-investigation-evidence="EV-2"/);
assert.doesNotMatch(out,/data-soc-question-close|Cơ sở trả lời/);
assert.doesNotMatch(out,/Lượt 3|Lượt 6|Lý do dùng lại khác|0 mục trả về|Đối chiếu &lt;dấu hiệu&gt;/);
assert.match(out,/không tìm thấy bản ghi phù hợp trong phạm vi đã truy vấn/);
assert.deepEqual(Array.from(scope.rows(data.adaptive.tasks[1]),r=>r.round),[3,6]);
assert.doesNotMatch(out,/<Nội dung log/);
assert.match(out,/Chưa đủ cơ sở trả lời/);
assert.equal(JSON.stringify(data),original);
assert.equal(state.question,null);
assert.doesNotMatch(out,/aria-expanded="true"/);
state.question='Q1';
assert.match(scope.render(data),/data-soc-question="Q1" aria-expanded="true"/);
assert.equal(state.question,'Q1'); // explicit selection survives refresh
state.question=null;
assert.doesNotMatch(scope.render(data),/aria-expanded="true"/); // collapse survives refresh
const multiple=JSON.parse(original);
multiple.adaptive.hypotheses.push({id:'H2',explanation:'Giả thuyết thứ hai.'});
multiple.adaptive.tasks[0].hypotheses.push('H2');
assert.match(scope.render(multiple),/Liên quan: H1 H2/);
assert.equal((scope.render(multiple).match(/data-soc-question="Q1"/g)||[]).length,1);
const origins=JSON.parse(original);
origins.adaptive.hypotheses[0].introduced_round=0;
origins.adaptive.hypotheses.push({id:'H3',explanation:'Additional hypothesis.',introduced_round:2});
origins.adaptive.tasks[0].introduced_round=0;
origins.adaptive.tasks[1].introduced_round=1;
let originOutput=scope.render(origins);
assert.doesNotMatch(originOutput,/Giả thuyết ban đầu|Nguồn hình thành/);
assert.match(originOutput,/Additional hypothesis\. \(Bổ sung sau V2\)<\/p>/);
assert.match(originOutput,/Có thay đổi tệp không\? \(Bổ sung sau V1\)<\/span><\/button>/);
assert.equal((originOutput.match(/Bổ sung sau V1/g)||[]).length,1);
assert.doesNotMatch(originOutput,/Câu hỏi bổ sung/);
assert.doesNotMatch(scope.render(data),/bổ sung|Giả thuyết ban đầu/); // unknown provenance is not guessed
assert.match(scope.render({status:'completed',adaptive:{engine:'legacy',tasks:[],hypotheses:[]}}),/Kế hoạch điều tra/);
if(process.argv[2]){
  state.question=null;out=scope.render(data);
  const css=html.match(/<style>([\s\S]*?)<\/style>/)[1];
  const stub=`const dossierSection='activity',socWorkspaceState={question:null},socList=x=>Array.isArray(x)?x:[],wireSocVietnamese=()=>{},openInvestigationEvidence=(a,id)=>{document.getElementById('preview-evidence').textContent=id};`;
  fs.writeFileSync(process.argv[2],`<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>${css}</style><body><main id="investigation-dossier" style="padding:24px"><p>Mẫu kiểm tra giao diện đã tích hợp · dữ liệu giả lập</p>${out}<p id="preview-evidence"></p></main><script>${stub}${wiring}\nsocWireWorkspace(document.getElementById('investigation-dossier'),${JSON.stringify(data).replace(/</g,'\\u003c')},{id:'preview'},[]);</script></body></html>`);
}
console.log('V3 reasoning layout checks passed.');
