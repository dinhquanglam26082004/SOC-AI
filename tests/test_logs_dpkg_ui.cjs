const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const html = fs.readFileSync(require('node:path').join(__dirname, '../web/index.html'), 'utf8');
const source = html.slice(html.indexOf('    const hasLogValue='), html.indexOf('    function logSubtitle('));
const scope = {};
vm.runInNewContext(source + '\nthis.logTitle=logTitle;', scope);
const event = {log_type:'/var/log/dpkg.log', rule:{description:'New dpkg (Debian Package) installed.'},
  raw_event:{location:'/var/log/dpkg.log',full_log:'2026-11-27 14:42:23 status installed iodine:amd64 0.7.0-10',
    data:{package:'iodine',arch:'amd64',version:'0.7.0-10',dpkg_status:'status installed'}}};
assert.equal(scope.logTitle(event),'Gói iodine:amd64 · status installed · Phiên bản 0.7.0-10');
assert.match(scope.logTitle({...event,raw_event:{...event.raw_event,data:{...event.raw_event.data,dpkg_status:'status half-configured'}}}),/status half-configured/);
assert.equal(scope.logTitle({...event,raw_event:{...event.raw_event,data:{}}}),event.raw_event.full_log);
assert.equal(scope.logTitle({rule:{description:'Other Wazuh event'}}),'Other Wazuh event');
assert.equal(scope.logTitle({source_product:'zeek',zeek_data:{query:'example.test'}}),'example.test');
assert.match(html,/this\.fields\('Thông tin gói phần mềm'/);
console.log('dpkg log summary checks passed');
