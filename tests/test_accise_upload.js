const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');

function setup() {
    const listeners = {};
    const listen = (type, handler) => {listeners[type] = handler;};
    const input = {files: [], addEventListener: listen};
    const drop = {addEventListener:listen, classList:{add(){},remove(){}}};
    const button = {};
    const status = {};
    const bar = {};
    const panel = {dataset:{pending:1},querySelector:()=>bar,querySelectorAll:()=>[]};
    let uploads = 0, reloads = 0, poll;
    const form = {
        elements:{documents:input}, dataset:{limit:50}, addEventListener:listen,
        querySelector:s=>s==='button'?button:drop,
        contains:target=>target===input, matches:()=>false,
        requestSubmit(){
            let blocked = false;
            listeners.submit({preventDefault(){blocked=true;}});
            if (!blocked) uploads++;
        }
    };
    const elements = {'acc-upload':form,'acc-selection':status,'acc-progress':panel,'acc-refresh':{}};
    vm.runInNewContext(fs.readFileSync('static/accise.js','utf8'),{
        document:{getElementById:id=>elements[id],addEventListener:listen,querySelector:()=>null},
        window:{addEventListener:listen},location:{reload(){reloads++;}},
        setTimeout:fn=>{poll=fn;},
        fetch:async()=>({ok:true,json:async()=>({total:4,restant:0})})
    });
    return {input,bar,status,listeners,poll,uploads:()=>uploads,reloads:()=>reloads,
        drop:files=>listeners.drop({preventDefault(){},dataTransfer:{files}})};
}

test('Drop starts one batch and blocks duplicate submissions',()=>{
    const ui=setup();
    ui.drop([{size:100},{size:50}]);
    ui.listeners.change();
    assert.equal(ui.uploads(),1);
});
test('Selection starts upload and oversized lots are rejected',()=>{
    const ui=setup();
    ui.drop([{size:51*1024*1024}]);
    assert.equal(ui.uploads(),0);
    ui.input.files=[{size:1024}];
    ui.listeners.change();
    assert.equal(ui.uploads(),1);
});
test('Progress refresh preserves changes in the review form',async()=>{
    const ui=setup();
    ui.listeners.input({target:{}});
    ui.drop([{size:10}]);
    await ui.poll();
    assert.equal(ui.bar.value,4);
    assert.equal(ui.uploads(),0);
    assert.equal(ui.reloads(),0);
});
