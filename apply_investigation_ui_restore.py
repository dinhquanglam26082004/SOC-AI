"""Presentation-only patch for SOC-AI Restore 3326310. Run --check before --apply."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

BASE = {
    'agents/investigation_dashboard.py': '7433d6256f4f3141b9c77744c5a0470310d3cf2d',
    'web/index.html': 'dfdb25c55bc1872f357cd9650e6c200bf68cc900',
}

def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError('Expected exactly one anchor: ' + old[:100])
    return source.replace(old, new, 1)

def replace_function(source, name, next_name, code):
    start = '    function ' + name + '('
    end = '    function ' + next_name + '('
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError('Ambiguous function: ' + name)
    a = source.index(start)
    b = source.index(end, a)
    return source[:a] + code.rstrip() + '\n' + source[b:]

def dashboard(s):
    s = replace_once(s, '    batches_by_task = defaultdict(list)', '    batches_by_task = defaultdict(list)\n    assessment_by_model = {}')
    s = replace_once(s, "            item.update(_pick(v, ('proposed_outcome','outcome_reason')))", "            assessment_by_model[(v.get('plan_version'), v['task_id'], v.get('model_call_id'))] = _pick(v, ('findings','hypotheses','open_questions','proposed_outcome','outcome_reason','model_call_id','completion_evidence_ids','discover_sources','replan_reason'))\n            item.update(_pick(v, ('proposed_outcome','outcome_reason')))")
    s = replace_once(s, '    current_tasks, hypotheses = [], []', '''    # Preserve decision chronology and link the assessment from the same model call.
    # An assessment precedes its own tool results; it is not a post-query assessment.
    for (version, task_id), batches in batches_by_task.items():
        batches.sort(key=lambda b: (b['started'], b['batch_id']))
        for batch in batches:
            assessment = assessment_by_model.get((version, task_id, batch.get('model_call_id')))
            if assessment is not None:
                batch['assessment'] = assessment
    current_tasks, hypotheses = [], []''')
    s = replace_once(s, "('id','objective','question','gap','hypotheses','candidate_sources','completion_criteria','dependencies','priority')", "('id','objective','question','gap','hypotheses','candidate_sources','completion_criteria','dependencies','priority','rationale','required_evidence','origins')")
    return s

BATCHES = r'''    function investigationReason(reason){
      const code=String(reason||'');
      const labels={insufficient_time_for_next_inference:'Không đủ thời gian dự kiến cho lượt suy luận tiếp theo',time_reserved_for_conclusion:'Dành thời gian cho báo cáo cuối',time_budget:'Hết ngân sách thời gian',model_budget_reserved:'Dành lượt mô hình cho báo cáo',model_budget:'Hết ngân sách lượt mô hình',tool_budget:'Hết ngân sách công cụ',ollama_timeout:'Mô hình vượt thời gian chờ',invalid_task_decision:'Quyết định AI không hợp lệ',decision_truncated:'Đầu ra mô hình bị cắt',task_batch_limit:'Đạt giới hạn batch của nhiệm vụ',no_new_information:'Không ghi nhận tiến triển mới theo điều phối',plan_completed:'Đã xử lý kế hoạch',insufficient_time_for_conclusion:'Không đủ thời gian dự kiến cho kết luận'};
      return code.startsWith('workflow_stopped:')?'Dừng quy trình: '+investigationReason(code.slice(17)):labels[code]||code||'Chưa ghi lý do';
    }
    function taskAssessmentView(a,label){
      if(!a)return '';
      const statuses={open:'Chưa xác minh',supported:'Được ủng hộ',refuted:'Bị phản bác',inconclusive:'Chưa đủ kết luận'};
      const outcomes={continue:'Tiếp tục',completed:'Đề xuất hoàn thành',inconclusive:'Chưa đủ kết luận'};
      return `<section class="assessment-section"><h3>${esc(label)}</h3>
        ${a.proposed_outcome?`<p><b>Đề xuất:</b> ${esc(outcomes[a.proposed_outcome]||a.proposed_outcome)}${a.outcome_reason?' · '+esc(a.outcome_reason):''}</p>`:''}
        ${(a.findings||[]).map(f=>`<p><small>${f.grounding?.status==='unverified_interpretation'?'Diễn giải chưa xác minh':'Nhận định AI'}</small> · ${esc(f.statement)} ${evidenceLinks(f.evidence_ids)}</p>`).join('')}
        ${(a.hypotheses||[]).map(h=>`<p><b>${esc(h.hypothesis_id)}</b> · ${esc(statuses[h.status]||h.status||'—')} ${esc(h.rationale||'')}${h.supporting?.length?' · Ủng hộ: '+evidenceLinks(h.supporting):''}${h.refuting?.length?' · Phản bác: '+evidenceLinks(h.refuting):''}</p>`).join('')}
        ${(a.open_questions||[]).map(q=>`<p><small>Chưa xác minh:</small> ${esc(q)}</p>`).join('')}</section>`;
    }
    function taskBatches(batches){
      const ordered=[...(batches||[])].sort((a,b)=>(a.started||0)-(b.started||0));
      const render=(batch,i)=>{
        const actions=batch.actions||[], later=ordered.slice(i+1).some(b=>b.assessment&&b.model_call_id!==batch.model_call_id);
        return `<details class="ai-action" data-activity-id="${esc('batch:'+batch.batch_id)}"${actions.length?' open':''}><summary><b>Lượt ${i+1} · ${esc(actionStatus(batch.status))}</b>${actions.length?' · '+actions.length+' yêu cầu công cụ':''}${batch.started?' · '+esc(date(batch.started)):''}${batch.decision_reused?' · Quyết định dùng lại':''}</summary>
          ${batch.reason?`<p><b>Quyết định AI:</b> ${esc(batch.reason)}</p>`:''}${batch.error?`<p><b>Lý do:</b> ${esc(investigationReason(batch.error))}</p>`:''}
          ${batch.assessment?taskAssessmentView(batch.assessment,actions.length?'Đánh giá trước truy vấn':'Đánh giá dữ liệu hiện có'):''}
          ${actions.map(a=>`<section class="assessment-section"><b>${esc(a.tool)}</b> · ${esc(actionStatus(a.status))}${a.cache_hit?' · Kết quả dùng lại':''}
            ${a.question?`<p><b>Câu hỏi:</b> ${esc(a.question)}</p>`:''}${a.rationale?`<p><b>Lý do lựa chọn:</b> ${esc(a.rationale)}</p>`:''}
            <p><b>Kết quả:</b> ${Number.isFinite(a.returned_count)?esc(a.returned_count)+' bản ghi':'Chưa ghi số bản ghi'}${a.error?' · '+esc(investigationReason(a.error)):''}${a.hypothesis_ids?.length?' · Giả thuyết '+a.hypothesis_ids.map(esc).join(', '):''}</p>
            ${a.evidence_ids?.length?`<details><summary>Xem bằng chứng (${a.evidence_ids.length})</summary>${evidenceLinks(a.evidence_ids)}</details>`:''}
            ${a.guidance_ids?.length?`<details><summary>Tài liệu tham khảo (${a.guidance_ids.length})</summary>${evidenceLinks(a.guidance_ids)}</details>`:''}
            <details><summary>Tham số công cụ</summary><pre class="detail">${esc(JSON.stringify(a.arguments||{},null,2))}</pre></details></section>`).join('')}
          ${actions.some(a=>a.evidence_ids?.length)&&!later?'<p><small>Chưa ghi nhận lượt đánh giá của Investigator sau khi thu thập các bằng chứng này.</small></p>':''}</details>`;
      };
      const result=[];
      for(let i=0;i<ordered.length;){
        const b=ordered[i];let end=i+1;
        if(b.error&&!(b.actions||[]).length&&!b.assessment){while(end<ordered.length&&ordered[end].error===b.error&&!(ordered[end].actions||[]).length&&!ordered[end].assessment)end++;}
        if(end-i>1)result.push(`<details class="ai-action"><summary>${end-i} lượt không thực thi công cụ · ${esc(investigationReason(b.error))}</summary>${ordered.slice(i,end).map((x,j)=>render(x,i+j)).join('')}</details>`);
        else result.push(render(b,i));
        i=end;
      }
      return result.join('');
    }'''

PLAN = r'''    function adaptivePlanPanel(data){
      const v=data.adaptive;if(!v)return '';
      const perf=v.performance||{},summary=data.summary||{},num=x=>Number.isFinite(x)?esc(x):'—';
      const statuses={pending:'Chờ',in_progress:'Đang thực hiện',completed:'Hoàn thành',inconclusive:'Chưa đủ kết luận',blocked:'Bị chặn',superseded:'Đã thay thế'};
      const tasks=[...(v.tasks||[])];
      const first=t=>Math.min(Infinity,...(t.batches||[]).map(b=>Number.isFinite(b.started)?b.started:Infinity));
      tasks.sort((a,b)=>first(a)-first(b));
      const hypotheses=(v.hypotheses||[]).map(h=>`<p><b>${esc(h.id)}</b> · ${esc({malicious:'Khả năng độc hại',benign:'Khả năng hợp lệ',uncertain:'Chưa xác định'}[h.kind]||h.kind)}: ${esc(h.explanation)}</p>`).join('');
      const taskViews=tasks.map(t=>{
        const batches=t.batches||[],a=t.assessment||null,actions=batches.flatMap(b=>b.actions||[]);
        const noQuery=!actions.length&&batches.some(b=>b.error);
        const status=statuses[t.status]||t.status||'Chưa ghi';
        return `<details class="ai-action" data-activity-id="${esc('task:'+v.plan_version+':'+t.id)}"${actions.length?' open':''}><summary><b>${esc(t.id)} · ${esc(t.question||t.objective||'')}</b> <span class="status">${esc(status)}</span>${noQuery?' · Chưa thực thi công cụ':''}</summary>
          ${t.objective&&t.objective!==t.question?`<p><b>Mục tiêu:</b> ${esc(t.objective)}</p>`:''}
          ${t.rationale?`<p><b>Lý do lập nhiệm vụ:</b> ${esc(t.rationale)}</p>`:''}
          <p><b>Ưu tiên:</b> ${esc({high:'Cao',medium:'Vừa',low:'Thấp'}[t.priority]||'—')} · <b>Giả thuyết:</b> ${(t.hypotheses||[]).map(esc).join(', ')||'—'}</p>
          ${(t.required_evidence||[]).length?`<p><b>Bằng chứng cần tìm:</b> ${t.required_evidence.map(esc).join('; ')}</p>`:''}
          <p><b>Tiêu chí hoàn thành:</b> ${esc(t.completion_criteria||'—')}</p><p><b>Nguồn ứng viên:</b> ${(t.candidate_sources||[]).map(esc).join(', ')||'—'}</p>
          ${taskBatches(batches)}${a&&!batches.some(b=>b.assessment)?taskAssessmentView(a,'Đánh giá AI đã lưu'):''}
          ${t.reason?`<p><b>Lý do trạng thái:</b> ${esc(investigationReason(t.reason))}</p>`:''}${t.replacement_task_id?`<p>Nhiệm vụ thay thế: ${esc(t.replacement_task_id)}</p>`:''}</details>`;
      }).join('');
      const revisions=(v.patches||[]).map(r=>`<section class="assessment-section"><b>${r.version?'Kế hoạch '+esc(r.version)+' · ':''}${esc(actionStatus(r.status))}</b><p>${esc(investigationReason(r.reason))}</p>${r.status==='applied'?`<p>Thêm ${(r.added||[]).map(esc).join(', ')||'—'} · Sửa ${(r.updated||[]).map(esc).join(', ')||'—'} · Bỏ ${(r.removed||[]).map(esc).join(', ')||'—'}</p>`:''}${(r.changes||[]).map(t=>`<p>${esc(t.id)} · ${esc(t.question||t.objective||'')}</p>`).join('')}</section>`).join('');
      const history=(v.history||[]).map(t=>`<details class="ai-action" data-activity-id="${esc('task:'+t.version+':'+t.task_id)}"><summary>Kế hoạch ${esc(t.version)} · ${esc(t.task_id)}</summary>${taskBatches(t.batches)}${t.assessment&&!(t.batches||[]).some(b=>b.assessment)?taskAssessmentView(t.assessment,'Đánh giá AI đã lưu'):''}</details>`).join('');
      const r=data.report||{};
      return `<section class="investigation-extra"><h3>Kế hoạch điều tra của AI${v.plan_version?' · Phiên bản '+esc(v.plan_version):''}</h3><p>Lượt model ghi nhận ${num(perf.model_calls??summary.model_calls)} · Tool ${num(perf.tool_calls??summary.tool_calls)} · Token vào/ra ${num(perf.prompt_tokens)} / ${num(perf.output_tokens)}</p>
        ${hypotheses?`<details class="ai-action" data-activity-id="plan-hypotheses"><summary><b>1. Phân tích cảnh báo · ${v.hypotheses.length} giả thuyết</b></summary>${hypotheses}</details>`:''}
        <section class="assessment-section"><h3>2. Lập kế hoạch</h3>${v.objective?`<p>${esc(v.objective)}</p>`:''}<p>${tasks.length} nhiệm vụ · ${tasks.filter(t=>t.status==='completed').length} hoàn thành</p></section>
        <h3>3. Thực hiện và đánh giá nhiệm vụ</h3>${taskViews||'<p>Chưa có kế hoạch được xác thực.</p>'}
        ${revisions||history?`<details class="ai-action" data-activity-id="plan-revisions"><summary>Lịch sử điều chỉnh kế hoạch</summary>${revisions}${history}</details>`:''}
        ${r.verdict?`<section class="assessment-section"><h3>4. Kết luận</h3><p>${esc(verdictName(r.verdict))}${r.assessment_status==='partial'?' · Báo cáo bán phần':''}</p>${r.stop_reason?`<p><b>Lý do dừng:</b> ${esc(investigationReason(r.stop_reason))}</p>`:''}</section>`:''}</section>`;
    }'''

EVIDENCE = r'''    function evidenceGroupsHTML(items){
      const groups=new Map();
      for(const item of items){
        const group=item.evidence_type==='trigger'?'trigger':item.workspace?.group||'other';
        if(!groups.has(group))groups.set(group,[]);
        groups.get(group).push(item);
      }
      const roles={detector_claim:'Tín hiệu phát hiện',observed_fact:'Quan sát',derived_observation:'Dữ liệu tổng hợp',command_request:'Yêu cầu lệnh',reference_guidance:'Tham khảo'};
      return [...groups].map(([group,records])=>`<details class="ai-action" data-activity-id="${esc('evidence-group:'+group)}"${group==='trigger'?' open':''}><summary><b>${esc(group==='trigger'?'Cảnh báo khởi tạo':evidenceGroups[group]||group)}</b> · ${records.length} bản ghi trên trang đang tải</summary>${records.map(item=>{
        const d=item.data||{},m=item.workspace||{},refs=[...new Set((m.links||[]).map(l=>l.task_id).filter(Boolean))];
        const name=d.rule?.description||d.dns?.query||d.file_path||d.process?.name||item.tool||item.evidence_type||'Bản ghi';
        return `<section class="assessment-section"><p><b>${esc(typeof name==='string'?name:'Bản ghi')}</b> · ${esc(roles[m.role]||m.role||item.evidence_type||'—')}</p><small>${esc(item.event_time?date(item.event_time):'Chưa ghi thời điểm')}${refs.length?' · Nhiệm vụ '+refs.map(esc).join(', '):''}</small><p><button type="button" class="link" data-evidence-ref="${esc(item.evidence_id)}">Xem chi tiết bằng chứng</button> <small>${esc(item.evidence_id)}</small></p></section>`;
      }).join('')}</details>`).join('');
    }'''

STAGES = r'''    function stageTimeline(data){
      if(!data.adaptive)return '';
      const actual=data.adaptive.stages||[];
      const stages=[['triage','Thu thập cảnh báo'],['planning','Lập kế hoạch'],['select_task','Chọn nhiệm vụ'],['investigating','Điều tra'],['reviewing','Đánh giá'],['replanning','Điều chỉnh kế hoạch'],['concluding','Kết luận'],['verifying','Kiểm tra tham chiếu'],['saving','Lưu báo cáo']];
      const terminal=['completed','failed'].includes(data.status);
      return `<details class="investigation-extra"><summary>Các giai đoạn kỹ thuật</summary><p><small>Trạng thái node chỉ phản ánh thực thi chương trình, không xác nhận nhiệm vụ đã thành công.</small></p>${stages.map(([name,label])=>{
        const entries=actual.filter(s=>s.name===name);if(!entries.length)return '';
        const counts={};for(const s of entries){const k=s.state==='running'&&terminal?'Dừng sớm':s.state==='completed'?'Đã chạy':actionStatus(s.state);counts[k]=(counts[k]||0)+1;}
        return `<p><b>${esc(label)}</b> · ${Object.entries(counts).map(([k,n])=>esc(k)+' × '+n).join(' · ')}</p>`;
      }).join('')}</details>`;
    }'''

def frontend(s):
    s=replace_function(s,'taskBatches','investigationRunSummary',BATCHES)
    s=replace_function(s,'adaptivePlanPanel','investigationWorkspace',PLAN)
    s=replace_function(s,'evidenceGroupsHTML','stageTimeline',EVIDENCE)
    s=replace_function(s,'stageTimeline','wireEvidenceWorkspace',STAGES)
    # Separate unchecked AI interpretations from the displayed main findings. Legacy unchanged.
    s=replace_once(s,"        ${findings.slice(0,3).map(f=>`<p>${esc(f.statement)} ${evidenceLinks(f.evidence_ids)}${f.grounding?.status==='unverified_interpretation'?' <small>Cần xác minh diễn giải</small>':''}</p>`).join('')}","""        ${findings.filter(f=>f.grounding?.status!=='unverified_interpretation').slice(0,3).map(f=>`<p>${esc(f.statement)} ${evidenceLinks(f.evidence_ids)}</p>`).join('')}
        ${findings.some(f=>f.grounding?.status==='unverified_interpretation')?`<details><summary>Nhận định AI chưa xác minh (${findings.filter(f=>f.grounding?.status==='unverified_interpretation').length})</summary>${findings.filter(f=>f.grounding?.status==='unverified_interpretation').map(f=>`<p>${esc(f.statement)} ${evidenceLinks(f.evidence_ids)}</p>`).join('')}</details>`:''}""")
    s=replace_once(s,"'Bước xử lý đã ghi nhận.'","'Nhật ký thực thi kỹ thuật; xem nhiệm vụ để biết kết quả điều tra.'")
    return s

def git_blob(b):
    return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()

def validate_js(s):
    node=shutil.which('node')
    if not node:
        raise RuntimeError('Node.js is required for JavaScript syntax preflight; no files written.')
    scripts=re.findall(r'<script\b[^>]*>(.*?)</script\s*>',s,re.S|re.I)
    if not scripts: raise ValueError('No inline script found')
    with tempfile.TemporaryDirectory() as d:
        for i,script in enumerate(scripts):
            p=Path(d)/f'script{i}.js';p.write_text(script,encoding='utf-8')
            subprocess.run([node,'--check',str(p)],check=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check',action='store_true');mode.add_argument('--apply',action='store_true')
    parser.add_argument('--root',default='.')
    args=parser.parse_args();root=Path(args.root).resolve();changes={}; originals={}
    try:
        for path,expected in BASE.items():
            p=root/path;original=p.read_bytes();b=original.replace(b'\r\n',b'\n')
            if git_blob(b)!=expected: raise ValueError(f'{path}: not the pinned Restore source. No changes applied. Review local changes first.')
            s=b.decode('utf-8');new=dashboard(s) if path.endswith('.py') else frontend(s)
            if path.endswith('.py'): compile(new,path,'exec')
            else: validate_js(new)
            encoded=new.encode('utf-8');changes[p]=encoded.replace(b'\n',b'\r\n') if b'\r\n' in original else encoded;originals[p]=original
        if args.apply:
            # Validate both files again immediately before writing; never overwrite concurrent edits.
            if any(p.read_bytes()!=old for p,old in originals.items()):raise ValueError('Source changed during preflight; retry after review.')
            done=[]
            try:
                for p,new in changes.items():
                    p.write_bytes(new);done.append(p)
            except OSError:
                for p in done:p.write_bytes(originals[p])
                raise
        print('APPLIED' if args.apply else 'CHECK OK — no files changed')
        for p in changes:print(p.relative_to(root))
        print('No workflow, DB, configuration or Docker changes. Review git diff and run repository tests.')
    except (OSError,ValueError,RuntimeError,subprocess.CalledProcessError) as exc:
        parser.exit(1,f'ERROR: {exc}\n')
if __name__=='__main__':main()
