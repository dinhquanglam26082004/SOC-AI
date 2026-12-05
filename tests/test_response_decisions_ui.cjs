// Exercise the shipped response controls without touching a real SOC database.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const html = fs.readFileSync(path.join(__dirname, '../web/index.html'), 'utf8');
const source = html.slice(html.indexOf('    function renderResponse('), html.indexOf('    async function loadKnowledge('));
const alertId = 'alert-test';
const planBox = {innerHTML:'', querySelectorAll:()=>[]};
const historyBox = {innerHTML:''};
const calls = [];
const toasts = [];
const clone = value => JSON.parse(JSON.stringify(value));
let saved = {
  id:'RP-test', status:'proposed', schema_version:2, decisions:[],
  knowledge_guidance:{kind:'d3fend', source:'MITRE D3FEND', sha256:'a'.repeat(64),
    passages:[{id:'D3-TEST', text:'Definition: Example.', source_url:'https://d3fend.mitre.org/technique/d3f:Example/'}]},
  actions:[
    {id:'A1',action:'Phân tích',target:'001',reason:'Đối chiếu',status:'proposed',guidance_ids:['D3-TEST'],evidence_ids:[]},
    {id:'A2',action:'Bước cần loại',target:'001',reason:'Trùng',status:'proposed',guidance_ids:['D3-TEST'],evidence_ids:[]},
    {id:'A3',action:'Bước bị chặn',target:'001',reason:'Không hợp lệ',status:'rejected',guidance_ids:['D3-TEST'],evidence_ids:[]},
    {id:'A4',action:'Bước chưa chọn',target:'001',reason:'Đối chiếu',status:'proposed',source_review_status:'unconfirmed',guidance_ids:['D3-TEST'],evidence_ids:[]},
    {id:'A5',action:'Thiếu tài liệu',target:'001',reason:'Không tìm thấy mã nguồn D3FEND được dẫn trong tài liệu đã cấp.',status:'rejected',guidance_ids:[],evidence_ids:[]},
    {id:'A6',action:'Mã không tồn tại',target:'001',reason:'Không khớp.',status:'proposed',guidance_ids:['D3-MISSING'],evidence_ids:[]},
    // The backend keeps valid IDs but rejects an action if any cited ID was invalid.
    {id:'A7',action:'Nguồn chỉ hợp lệ một phần',target:'001',reason:'Không khớp.',status:'rejected',guidance_ids:['D3-TEST'],evidence_ids:[],reference_issues:['Không tìm thấy mã nguồn D3FEND được dẫn trong tài liệu đã cấp.']},
  ],
};
const scope = {
  esc:value=>String(value ?? '').replaceAll('<','&lt;').replaceAll('>','&gt;'),
  date:String, CSS:{escape:value=>value}, document:{querySelector:()=>planBox},
  responseHistory:[], $:()=>historyBox, toast:(...args)=>toasts.push(args),
  api:async (url, options={})=>{
    calls.push({url, options});
    if(url.endsWith('/decision')){
      const {approve=[],decline=[]}=JSON.parse(options.body);
      for(const action of saved.actions){
        if(approve.includes(action.id))action.status='approved';
        if(decline.includes(action.id)&&action.status!=='rejected')action.status='declined';
      }
      saved.decisions.push({approve,decline});saved.status='reviewed';
      return clone(saved);
    }
    if(url==='/api/response/execute'){
      const executed=saved.actions.filter(action=>action.status==='approved');
      executed.forEach(action=>action.status='simulated');saved.status='executed';
      return {plan:clone(saved),executed:clone(executed)};
    }
    if(url==='/api/response/history')return {history:[]};
    throw Error('Unexpected API: '+url);
  },
};
vm.runInNewContext(source+'\nthis.responsePlans=responsePlans;this.responsePlaybooks=responsePlaybooks;this.planHTML=planHTML;this.selection=selection;this.setPlanChoice=setPlanChoice;this.wirePlans=wirePlans;',scope);
scope.responsePlans[alertId]=clone(saved);

// Missing or invalid citations are never displayed or submitted for decision.
const initial=scope.planHTML(alertId);
assert.match(initial,/Phân tích/);assert.match(initial,/Bước chưa chọn/);
assert.doesNotMatch(initial,/Thiếu tài liệu|Mã không tồn tại|Nguồn chỉ hợp lệ một phần|Không tìm thấy mã nguồn D3FEND/);
scope.setPlanChoice(alertId,'A5',false);
assert.deepEqual(clone(scope.selection(alertId)), {approve:[],decline:[]});
scope.responsePlans[alertId]._sel={A5:false,A6:true,A7:false};
assert.deepEqual(clone(scope.selection(alertId)), {approve:[],decline:[]});
delete scope.responsePlans[alertId]._sel;
scope.responsePlans['only-missing']={...clone(saved),actions:[clone(saved.actions[4])]};
const noSources=scope.planHTML('only-missing');
assert.match(noSources,/Chưa có đề xuất có nguồn hợp lệ/);
assert.doesNotMatch(noSources,/Thiếu tài liệu|data-plan-save|data-plan-exec/);
assert.equal(saved.actions[4].status,'rejected'); // Historical record is not changed.

const control=dataset=>({dataset,disabled:false,checked:false,closest:()=>({dataset:{planBox:alertId}})});
const first=control({planCheck:'A1'}),second=control({planCheck:'A2'}),blocked=control({planCheck:'A3'}),
      record=control({planSave:alertId}),simulate=control({planExec:alertId});
const controls={'[data-plan-check]':[first,second,blocked],'[data-plan-save]':[record],'[data-plan-exec]':[simulate]};
scope.wirePlans({querySelectorAll:selector=>controls[selector]||[]});
assert.match(initial,/type="checkbox"/);
assert.doesNotMatch(initial,/data-plan-confirm|data-plan-remove/);
assert.match(initial,/data-plan-check="A3"[^>]*disabled/);
const change=(input,checked)=>{input.checked=checked;input.onchange();};
(async()=>{
  change(first,true);
  assert.deepEqual(clone(scope.selection(alertId)),{approve:['A1'],decline:[]});
  change(first,false);
  assert.deepEqual(clone(scope.selection(alertId)),{approve:[],decline:[]});
  assert.match(scope.planHTML(alertId),/data-plan-check="A1"/); // unchecking never hides the row
  change(blocked,true);
  assert.deepEqual(clone(scope.selection(alertId)),{approve:[],decline:[]});
  change(first,true);change(second,true);
  assert.equal(calls.length,0);
  await record.onclick();
  assert.deepEqual(JSON.parse(calls[0].options.body),{approve:['A1','A2'],decline:[]});
  assert.match(scope.planHTML(alertId),/data-plan-check="A2"[^>]*checked/);
  assert.equal(saved.actions[3].status,'proposed');
  change(second,false);
  assert.deepEqual(clone(scope.selection(alertId)),{approve:[],decline:['A2']});
  assert.match(scope.planHTML(alertId),/data-plan-check="A2"/);
  await simulate.onclick(); // unsaved changes cannot execute
  assert.equal(calls.length,1);
  change(second,true); // undo unchecking an approved action
  assert.deepEqual(clone(scope.selection(alertId)),{approve:[],decline:[]});
  change(second,false);
  await record.onclick();
  assert.equal(saved.actions[1].status,'declined');
  assert.match(scope.planHTML(alertId),/data-plan-check="A2"/); // declined action can be selected again
  change(second,true);
  assert.deepEqual(clone(scope.selection(alertId)),{approve:['A2'],decline:[]});
  change(second,false);
  assert.deepEqual(clone(scope.selection(alertId)),{approve:[],decline:[]});
  await simulate.onclick();
  assert.equal(saved.actions[0].status,'simulated');
  assert.equal(saved.actions[1].status,'declined');
  assert.equal(saved.actions[2].status,'rejected');
  assert.equal(saved.actions[3].status,'proposed');
  assert.match(scope.planHTML(alertId),/data-plan-check="A1"[^>]*disabled/);
  const flowId='alert-playbook-flow',create=control({planCreate:flowId}),flowCalls=[];
  const flowPlan=clone(saved);flowPlan.id='RP-flow';flowPlan.status='proposed';
  flowPlan.actions[0].status='proposed';flowPlan.decisions=[];
  scope.api=async url=>{
    flowCalls.push(url);
    if(url.endsWith('/playbook'))return {status:'matched',incident_id:'INV-flow',playbook_id:'PB-flow',
      playbook_name:'Playbook thử nghiệm',playbook_source:'example.txt',playbook_text:'REFERENCE ONLY',
      selection:{reason:'Khớp hoạt động đã ghi nhận'}};
    if(url.endsWith('/plan')){
      assert.match(planBox.innerHTML,/Playbook AI chọn: Playbook thử nghiệm/); // visible before plan returns
      return clone(flowPlan);
    }
    throw Error('Unexpected flow endpoint '+url);
  };
  scope.wirePlans({querySelectorAll:s=>s==='[data-plan-create]'?[create]:[]});
  await create.onclick();
  assert.deepEqual(flowCalls,[`/api/alerts/${flowId}/response/playbook`,`/api/alerts/${flowId}/response/plan`]);
  assert.equal(scope.responsePlaybooks[flowId].playbook_id,'PB-flow');
  assert.match(scope.planHTML(flowId),/type="checkbox"/);
  assert.doesNotMatch(scope.planHTML(flowId),/data-plan-confirm|data-plan-remove/);
  assert.match(scope.planHTML(flowId),/>Thực hiện<\/button>/);
  console.log('Response checkbox selection, undo, persistence and simulation checks passed.');
  console.log('AI playbook -> response plan ordering and retained checkbox UI passed.');
})().catch(error=>{console.error(error);process.exitCode=1});
