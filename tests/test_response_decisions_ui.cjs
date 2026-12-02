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
vm.runInNewContext(source+'\nthis.responsePlans=responsePlans;this.planHTML=planHTML;this.selection=selection;this.setPlanChoice=setPlanChoice;this.wirePlans=wirePlans;',scope);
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

const button = dataset => ({dataset, disabled:false, closest:()=>({dataset:{planBox:alertId}})});
const confirm=button({planConfirm:'A1'}),remove=button({planRemove:'A2'}),
      removeRejected=button({planRemove:'A3'}),restore=button({planRestore:alertId}),
      record=button({planSave:alertId}),simulate=button({planExec:alertId});
const controls={
  '[data-plan-confirm]':[confirm], '[data-plan-remove]':[remove,removeRejected],
  '[data-plan-restore]':[restore], '[data-plan-save]':[record], '[data-plan-exec]':[simulate],
};
scope.wirePlans({querySelectorAll:selector=>controls[selector]||[]});

(async()=>{
  confirm.onclick();remove.onclick();
  assert.deepEqual(clone(scope.selection(alertId)), {approve:['A1'],decline:['A2']});
  assert.equal(calls.length,0); // Staging choices is not a server decision.
  assert.doesNotMatch(scope.planHTML(alertId),/Bước cần loại/);
  assert.match(scope.planHTML(alertId),/Đã chọn xóa 1 đề xuất/);
  restore.onclick();
  assert.match(scope.planHTML(alertId),/Bước cần loại/);
  assert.deepEqual(clone(scope.selection(alertId)), {approve:['A1'],decline:[]});
  remove.onclick();
  await record.onclick();
  assert.equal(calls.length,1);
  assert.match(calls[0].url,/\/decision$/);
  assert.deepEqual(JSON.parse(calls[0].options.body), {approve:['A1'],decline:['A2']});
  assert.equal(saved.actions[3].status,'proposed'); // Unselected actions are untouched.
  assert.doesNotMatch(scope.planHTML(alertId),/Bước cần loại/);
  assert.match(scope.planHTML(alertId),/Bước chưa chọn/);
  assert.match(scope.planHTML(alertId),/data-plan-exec/);

  // An already blocked action can be removed without approving it. Its
  // original status is kept in the audit, but it is hidden after recording.
  removeRejected.onclick();
  assert.match(scope.planHTML(alertId),/data-plan-exec="alert-test" +disabled/);
  await record.onclick();
  assert.equal(saved.actions[2].status,'rejected');
  assert.deepEqual(saved.decisions[1].decline,['A3']);
  assert.doesNotMatch(scope.planHTML(alertId),/Bước bị chặn/);
  await simulate.onclick();
  assert.deepEqual(calls.map(call=>call.url),[
    '/api/response/plans/RP-test/decision', '/api/response/plans/RP-test/decision',
    '/api/response/execute', '/api/response/history']);
  assert.equal(saved.actions[0].status,'simulated');
  assert.equal(saved.actions[3].status,'proposed');
  console.log('Response decision controls passed.');
})().catch(error=>{console.error(error);process.exitCode=1});
