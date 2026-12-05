const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const html=fs.readFileSync(require('node:path').join(__dirname,'../web/index.html'),'utf8');
const source=html.slice(html.indexOf('    async function socPrepareEvidenceIndex('),html.indexOf('    function socEvidenceNumber('));
const state={incident:'INV-1',index:new Map(),indexTotal:null,indexTerminal:false,indexRevision:null};
let calls=0,revision='v1',order=['EV-B','EV-A','EV-C'];
const scope={socWorkspaceState:state,socWorkspaceSync:()=>state,socList:x=>x||[],dossierRequest:1,
  api:async()=>{calls++;return {total:3,next_offset:null,evidence_order_revision:revision,items:order.map(evidence_id=>({evidence_id}))}}};
vm.runInNewContext(source+'\nthis.prepare=socPrepareEvidenceIndex;',scope);
(async()=>{
  const data={status:'running',evidence_total:3,evidence_order_revision:'v1'};
  await scope.prepare(data,'INV-1',[],'activity',1);
  assert.equal(state.index.get('EV-B'),1);assert.equal(state.index.get('EV-A'),2);
  await scope.prepare(data,'INV-1',[],'activity',1);
  assert.equal(calls,1);
  // A tool can finish without adding records: total alone cannot validate numbering.
  revision='v2';order=['EV-A','EV-B','EV-C'];data.evidence_order_revision=revision;
  await scope.prepare(data,'INV-1',[],'activity',1);
  assert.equal(calls,2);assert.equal(state.index.get('EV-A'),1);assert.equal(state.index.get('EV-B'),2);
  data.evidence_order_revision='v3'; // response belongs to a different snapshot
  await scope.prepare(data,'INV-1',[],'activity',1);
  assert.equal(state.index.size,0);assert.equal(state.indexTotal,null);
  assert.equal(state.indexRevision,null);
  console.log('Evidence numbering follows tool-return snapshots.');
})().catch(e=>{console.error(e);process.exitCode=1});
