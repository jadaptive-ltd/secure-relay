// SPDX-License-Identifier: Apache-2.0
const {test}=require('node:test')
const assert=require('node:assert/strict')
const {SCHEMA,session,compile,action,when}=require('../src/forms/engine.cjs')
const certificate=require('../examples/certificate.json')
test('only submit decides, each direction requires an explicit scope',()=>{
  for(const verb of ['allow','block'])for(const scope of ['ssh_account','node','global']){
    const s=session({schema:SCHEMA,preset:'command-review'})
    assert.deepEqual(s.act(verb),{result:verb})
    assert.deepEqual(s.act('save_'+verb),{})
    assert.equal(s.current().id,verb)
    assert.equal(s.act(verb).field,verb+'_scope')
    s.change(verb+'_scope',scope)
    assert.equal(s.act(verb).result,verb+'_'+scope)
    s.act('back')
    assert.equal(s.data[verb+'_scope'],undefined)
    assert.equal(s.data.$decision,undefined)
  }
})
test('skip, go back, change route, discard abandoned answers',()=>{
  const s=session(certificate)
  assert.equal(s.act('next').field,'cn')
  s.change('cn','not valid')
  assert.equal(s.act('next').field,'cn')
  s.change('cn','example.org')
  s.change('extra','true')
  s.act('next')
  s.change('san','www.example.org')
  s.act('next')
  s.act('back')
  s.act('back')
  s.change('extra','false')
  s.act('next')
  assert.equal(s.current().id,'confirm')
  assert.deepEqual({...s.act('finish').result.values},{cn:'example.org'})
  s.act('back')
  assert.equal(s.act('cancel').result,null)
})
test('conditional validation, omission, reset and schema rejection',()=>{
  const yes=when('protect','true')
  const fields=[{type:'checkbox',id:'protect',label:'Protect'},
    {type:'password',id:'key',label:'Key',visibleWhen:yes,requiredWhen:yes},
    {type:'password',id:'copy',label:'Repeat',enabledWhen:yes,submit:false,
      validation:{required:true,matchesField:'key'}}]
  const schema={schema:SCHEMA,pages:[{id:'start',title:'Example',fields,
    actions:[action('reset','reset','Reset'),action('submit','finish','Finish',{enabledWhen:yes})]}]}
  const s=session(schema)
  assert.throws(()=>s.act('finish'))
  s.change('protect','true')
  assert.equal(s.act('finish').field,'key')
  s.change('key','abc')
  s.change('copy','ab')
  assert.equal(s.act('finish').field,'copy')
  s.change('copy','abc')
  assert.deepEqual(Object.keys(s.act('finish').result.values),['protect','key'])
  s.change('protect','false')
  assert.equal(s.data.key,undefined)
  s.act('reset')
  assert.equal(s.data.protect,'false')
  for(const f of [{type:'summary',fields:['key']},{type:'note',text:'Bad',visibleWhen:when('key','abc')},
    {type:'script'},fields[0],{type:'note',text:'Bad',visibleWhen:when('future','1')}]){
    fields.push(f)
    assert.throws(()=>compile(schema))
    fields.pop()
  }
  assert.throws(()=>compile({...schema,preset:'command-review'}))
})
