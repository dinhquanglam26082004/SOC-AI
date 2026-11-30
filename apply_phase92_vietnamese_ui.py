#!/usr/bin/env python3
"""Display-only English→Vietnamese translation for Phase 9.2 investigation tool explanations."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

BASE_BLOB = '82d5f17a7ade03515b86b0d29f73070c2c0cd3c1'
OLD_QUESTION = "${esc(why.question||'Không được model cung cấp hoặc đây là tool hệ thống tự gọi.')}"
OLD_REASON = "${esc(why.reason||'Không được model cung cấp hoặc đây là tool hệ thống tự gọi.')}"
ANCHOR = '    function localizeSyslogLog(fullLog,eventTime){'
WIRE = "        box.querySelectorAll('[data-dossier-tab]').forEach(b=>b.onclick=()=>{dossierSection=b.dataset.dossierTab;loadDossier(a,false,true)});"
HELPERS = r'''    // Phase 9.2: translate only displayed AI tool explanations; never modify the dossier.
    const socViState={translator:null,initializing:null,availability:null,cache:new Map(),pending:new Map()};
    function socViText(value){
      const fallback='Không được model cung cấp hoặc đây là tool hệ thống tự gọi.';
      if(typeof value!=='string'||!value.trim())return esc(fallback);
      // Already Vietnamese (including mixed technical vocabulary): preserve it.
      if(!/[a-z]{2}/i.test(value)||/[ăâđêôơưáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ]/i.test(value))return esc(value);
      return `<span data-soc-vi>${esc(value)}</span>`;
    }
    function socViCreate(){
      if(socViState.translator)return Promise.resolve(socViState.translator);
      if(!socViState.initializing){
        // Call create directly from a click when a language pack needs installation.
        socViState.initializing=Promise.resolve(globalThis.Translator.create({sourceLanguage:'en',targetLanguage:'vi'}))
          .then(t=>{socViState.translator=t;return t}).finally(()=>{socViState.initializing=null});
      }
      return socViState.initializing;
    }
    function socViTranslate(source,translator){
      if(socViState.cache.has(source))return Promise.resolve(socViState.cache.get(source));
      if(socViState.pending.has(source))return socViState.pending.get(source);
      const p=Promise.resolve().then(()=>translator.translate(source)).then(value=>{
        if(typeof value!=='string'||!value.trim())throw new Error('Empty translation');
        // Keep the original if numeric identifiers / IPs / times are lost.
        const identifiers=source.match(/\b\d+(?:[.:/-]\d+)*\b/g)||[];
        if(identifiers.some(id=>!value.includes(id)))throw new Error('Identifier changed');
        if(socViState.cache.size>=256)socViState.cache.delete(socViState.cache.keys().next().value);
        socViState.cache.set(source,value);return value;
      }).finally(()=>socViState.pending.delete(source));
      socViState.pending.set(source,p);return p;
    }
    function wireSocVietnamese(box){
      const nodes=[...box.querySelectorAll('[data-soc-vi]')];
      if(!nodes.length)return;
      const control=document.createElement('div'),button=document.createElement('button'),note=document.createElement('small');
      control.className='buttons';button.className='btn';button.type='button';button.textContent='Dịch câu hỏi và lý do sang tiếng Việt';
      note.setAttribute('role','status');control.append(button,note);
      const content=box.querySelector('.investigation-tab-content');
      if(!content)return;
      content.prepend(control);
      const current=()=>control.isConnected&&box.contains(control);
      if(!globalThis.Translator||typeof globalThis.Translator.create!=='function'||typeof globalThis.Translator.availability!=='function'){
        button.hidden=true;note.textContent='Trình duyệt chưa hỗ trợ dịch cục bộ; giữ nguyên nội dung gốc.';return;
      }
      async function render(translator){
        if(!current())return;
        button.disabled=true;note.textContent='Đang dịch nội dung hiển thị…';let failed=0;
        for(const node of nodes){
          if(!current())return;
          const source=node.dataset.socViOriginal||node.textContent;
          try{
            const vi=await socViTranslate(source,translator);
            if(current()&&node.isConnected){node.dataset.socViOriginal=source;node.title='Nội dung gốc: '+source;node.textContent=vi;node.lang='vi'}
          }catch(_){failed++}
        }
        if(!current())return;
        button.disabled=false;button.hidden=failed===0;
        note.textContent=failed?'Một số nội dung chưa dịch được; giữ nguyên bản gốc.':'Đã dịch trên thiết bị. Rê chuột để xem nguyên văn.';
        button.textContent='Thử dịch lại';
      }
      button.onclick=async()=>{
        if(!current())return;
        button.disabled=true;note.textContent='Đang chuẩn bị bộ dịch cục bộ…';
        try{await render(await socViCreate())}
        catch(_){if(current()){note.textContent='Không thể khởi tạo bộ dịch; giữ nguyên nội dung gốc.';button.disabled=false}}
      };
      if(socViState.translator){void render(socViState.translator);return}
      Promise.resolve().then(()=>globalThis.Translator.availability({sourceLanguage:'en',targetLanguage:'vi'})).then(async status=>{
        if(!current()||button.disabled)return;
        if(status==='available')await render(await socViCreate());
        else if(status==='downloadable'||status==='downloading')note.textContent='Bấm dịch để tải bộ ngôn ngữ nếu cần.';
        else{button.hidden=true;note.textContent='Bộ dịch Anh–Việt chưa khả dụng; giữ nguyên nội dung gốc.'}
      }).catch(()=>{if(current()){button.hidden=false;note.textContent='Chưa kiểm tra được bộ dịch; có thể thử nút dịch.'}});
    }
'''

def blob_hash(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def transform(source):
    changes = [(OLD_QUESTION, '${socViText(why.question)}'),
               (OLD_REASON, '${socViText(why.reason)}'),
               (ANCHOR, HELPERS+ANCHOR),
               (WIRE, WIRE+'\n        if(dossierSection===\'activity\')wireSocVietnamese(box);')]
    for old, new in changes:
        if source.count(old) != 1:
            raise ValueError('Expected exactly one anchor: '+old[:100])
        source = source.replace(old, new, 1)
    return source


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--apply', action='store_true')
    parser.add_argument('--root', default='.')
    args=parser.parse_args()
    root=Path(args.root).resolve(); path=root/'web'/'index.html'
    raw=path.read_bytes(); normalized=raw.replace(b'\r\n',b'\n')
    if blob_hash(normalized)!=BASE_BLOB and blob_hash(raw)!=BASE_BLOB:
        raise ValueError('web/index.html differs from Phase 9.2 baseline; no files changed.')
    patched=transform(normalized.decode('utf-8'))
    node=shutil.which('node')
    if node:
        scripts=re.findall(r'<script\b[^>]*>(.*?)</script\s*>',patched,re.S|re.I)
        if not scripts: raise ValueError('No inline script found')
        with tempfile.TemporaryDirectory() as tmp:
            for i,script in enumerate(scripts):
                file=Path(tmp)/f'check{i}.js';file.write_text(script,encoding='utf-8')
                subprocess.run([node,'--check',str(file)],check=True)
        print('JavaScript syntax OK')
    else:
        print('Node.js not installed: full JavaScript syntax check skipped.')
    if args.check:
        print('CHECK OK: only web/index.html would change.');return
    # Back up outside the project so the backup cannot be copied into a Docker image.
    with tempfile.NamedTemporaryFile(prefix='soc-phase92-index-',suffix='.html',delete=False) as backup:
        backup.write(raw);print('Original backup:',backup.name)
    out=patched.encode('utf-8')
    if b'\r\n' in raw:out=out.replace(b'\n',b'\r\n')
    # Same filesystem atomic replacement; original remains available in backup.
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.soc-vi-',delete=False) as f:
        f.write(out);temp=Path(f.name)
    try: temp.replace(path)
    finally:
        if temp.exists():temp.unlink()
    print('APPLY OK: web/index.html only. Rebuild the app with your existing Compose options.')

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,subprocess.CalledProcessError) as e:
        print('STOP:',e,file=sys.stderr);sys.exit(1)
