// SPDX-License-Identifier: Apache-2.0
'use strict'
const SCHEMA='secure-relay/form/1'
const identifier=/^[a-z][a-z0-9_-]{0,31}$/
const inputs=['text','textarea','password','number','email','date','select','radio','checkbox']
const formats={
  email:/^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  hostname:/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i,
  ipv4:/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/,
  number:/^-?\d{1,15}(?:\.\d{1,15})?$/,
  date:/^\d{4}-\d{2}-\d{2}$/
}
function check(ok){ if(!ok) throw new TypeError('Invalid Secure Relay form') }
function text(s,max=256){check(typeof s==='string' && s.length<=max && s.trim().length>0)}
function keys(object,names){
  check(object && typeof object==='object' && !Array.isArray(object))
  for(const k of Object.keys(object)) check(names.includes(k))
}
const when=(field,equals)=>({field,equals})
const action=(type,id,label,attrs={})=>({type,id,label,...attrs})
function review(){
  const pages=[{
    id:'decision',title:'Review this command',fields:[],
    actions:[
      action('submit','allow','Approve once'),
      action('submit','block','Block once',{danger:true}),
      action('next','save_allow','Always approve',{section:'Permanent rule options'}),
      action('next','save_block','Always block',{section:'Permanent rule options',danger:true})
    ]
  }]
  for(const [verb,noun] of [['allow','approval'],['block','block']]){
    const id=verb+'_scope', danger=verb==='block'
    pages.push({
      id:verb,title:'Confirm permanent '+noun,visibleWhen:when('$decision','save_'+verb),
      fields:[
        {type:danger?'warning':'note',text:'This will '+(danger?'block':'approve')+
          ' this request and automatically '+(danger?'block':'approve')+' future requests for this exact command.'},
        {id,type:'radio',label:'Apply this rule to',validation:{required:true},options:[
          {value:'ssh_account',label:'This SSH account'},
          {value:'node',label:'This MCP Gateway'},
          {value:'global',label:'All MCP Gateways in this workspace'}
        ]},
        {type:'warning',text:'This affects every MCP Gateway in the workspace.',visibleWhen:when(id,'global')}
      ],
      actions:[action('back','back','Back'),action('submit',verb,'Confirm permanent '+noun,{danger})]
    })
  }
  return {schema:SCHEMA,pages}
}

function compile(source){
  check(source?.schema===SCHEMA)
  if(source.preset!==undefined){
    keys(source,['schema','preset'])
    check(source.preset==='command-review')
    source=review()
  }
  keys(source,['schema','pages'])
  check(Array.isArray(source.pages)&&source.pages.length>=1&&source.pages.length<=12)
  const fields=new Map(), pages=new Set(), references=new Set()
  function condition(c){
    if(c===undefined)return
    keys(c,['field','equals'])
    check(references.has(c.field)&&typeof c.equals==='string'&&c.equals.length<=512)
  }
  let count=0
  for(const p of source.pages){
    keys(p,['id','title','visibleWhen','fields','actions'])
    check(typeof p.id==='string'&&identifier.test(p.id)&&!pages.has(p.id))
    pages.add(p.id)
    text(p.title,100)
    condition(p.visibleWhen)
    check(Array.isArray(p.fields)&&Array.isArray(p.actions)&&p.actions.length>0&&p.actions.length<=10)
    for(const f of p.fields){
      check(++count<=48)
      condition(f.visibleWhen)
      if(['warning','note','command'].includes(f.type)){
        keys(f,['type','text','visibleWhen'])
        text(f.text,2048)
        continue
      }
      if(f.type==='summary'){
        keys(f,['type','fields','visibleWhen'])
        check(Array.isArray(f.fields)&&f.fields.length<=48&&f.fields.every(id=>fields.has(id)&&references.has(id)))
        continue
      }
      keys(f,['type','id','label','default','options','validation','submit','visibleWhen','enabledWhen','requiredWhen','section'])
      check(inputs.includes(f.type)&&typeof f.id==='string'&&identifier.test(f.id)&&!fields.has(f.id))
      text(f.label)
      condition(f.enabledWhen)
      condition(f.requiredWhen)
      if(f.submit!==undefined)check(typeof f.submit==='boolean')
      if(f.section!==undefined)text(f.section,100)
      if(f.default!==undefined)check(typeof f.default==='string'&&f.default.length<=512&&f.type!=='password')
      if(f.type==='checkbox'&&f.default!==undefined)check(['true','false'].includes(f.default))
      if(['radio','select'].includes(f.type)){
        check(Array.isArray(f.options)&&f.options.length>0&&f.options.length<=32)
        const seen=new Set()
        for(const o of f.options){
          keys(o,['label','value']);text(o.label);text(o.value,100)
          check(!seen.has(o.value));seen.add(o.value)
        }
        if(f.default!==undefined)check(seen.has(f.default))
      }else check(!f.options)
      const v=f.validation===undefined?{}:f.validation
      keys(v,['required','minLength','maxLength','min','max','format','matchesField','allowed','message'])
      if(v.required!==undefined)check(typeof v.required==='boolean')
      if(v.matchesField!==undefined)check(fields.has(v.matchesField)&&f.type===fields.get(v.matchesField).type)
      if(v.format!==undefined)check(typeof v.format==='string'&&Object.hasOwn(formats,v.format))
      if(v.message!==undefined)text(v.message)
      if(v.allowed!==undefined)check(Array.isArray(v.allowed)&&v.allowed.length<=32&&v.allowed.every(x=>typeof x==='string'))
      for(const k of ['minLength','maxLength'])if(v[k]!==undefined)check(Number.isInteger(v[k])&&v[k]>=0&&v[k]<=512)
      for(const k of ['min','max'])if(v[k]!==undefined)check(f.type==='number'&&Number.isFinite(v[k]))
      fields.set(f.id,f)
      if(f.type!=='password')references.add(f.id)
    }
    const ids=new Set()
    for(const a of p.actions){
      keys(a,['type','id','label','danger','section','visibleWhen','enabledWhen'])
      check(['next','submit','back','reset','cancel'].includes(a.type))
      check(typeof a.id==='string'&&identifier.test(a.id)&&!ids.has(a.id))
      ids.add(a.id);text(a.label,100)
      if(a.danger!==undefined)check(typeof a.danger==='boolean')
      if(a.section!==undefined)text(a.section,100)
      condition(a.visibleWhen);condition(a.enabledWhen)
    }
    references.add('$'+p.id)
  }
  return {pages:source.pages,fields}
}

function session(schema){
  const {pages,fields}=compile(schema)
  const history=[0], data=Object.create(null)
  const current=()=>pages[history.at(-1)]
  const matches=c=>c===undefined || data[c.field]===c.equals
  const next=()=>pages.findIndex((p,i)=>i>history.at(-1)&&matches(p.visibleWhen))
  const active=f=>matches(f.visibleWhen)&&matches(f.enabledWhen)
  function sync(){
    for(const [i,p] of pages.entries()){
      for(const f of p.fields)if(f.id){
        if(!history.includes(i)||!active(f))delete data[f.id]
        else data[f.id]??=f.default??(f.type==='checkbox'?'false':'')
      }
    }
  }
  function change(id,value){
    check(typeof value==='string'&&value.length<=512&&Object.hasOwn(data,id)&&current().fields.some(f=>f.id===id))
    data[id]=value
    sync()
  }
  function error(f){
    const s=data[f.id], v=f.validation||{}
    const required=v.required||(f.requiredWhen&&matches(f.requiredWhen))
    if(s===''||s===undefined)return required?'This field is required.':''
    if(required&&(!s.trim()||(f.type==='checkbox'&&s!=='true')))return 'This field is required.'
    if(f.type==='checkbox'&&!['true','false'].includes(s))return 'Choose yes or no.'
    if(f.options&&!f.options.some(o=>o.value===s))return 'Choose an option.'
    if(s.length<v.minLength||s.length>v.maxLength)return 'Check the length.'
    if(v.allowed&&!v.allowed.includes(s))return 'Choose an allowed value.'
    if(v.matchesField&&data[v.matchesField]!==s)return 'The values do not match.'
    for(const fmt of [f.type,v.format]){
      if(Object.hasOwn(formats,fmt)&&!formats[fmt].test(s))return 'Check the format.'
      if(fmt==='date'&&(!Number.isFinite(Date.parse(s))||new Date(s).toISOString().slice(0,10)!==s))return 'Enter a valid date.'
    }
    if(Number(s)<v.min||Number(s)>v.max)return 'Check the number range.'
    return ''
  }
  function act(id){
    const page=current(), a=page.actions.find(item=>item.id===id)
    check(a&&active(a))
    if(a.type==='cancel')return {result:null}
    if(a.type==='back'){
      check(history.length>1)
      history.pop()
      delete data['$'+current().id]
      sync()
      return {}
    }
    if(a.type==='reset'){
      for(const k of Object.keys(data))delete data[k]
      history.length=1;sync();return {}
    }
    const values=Object.create(null)
    for(const i of history)for(const f of pages[i].fields)if(f.id&&active(f)){
      const problem=error(f)
      if(problem)return {field:f.id,error:f.validation?.message||problem}
      if(f.submit!==false)values[f.id]=data[f.id]
    }
    if(a.type==='next'){
      data['$'+page.id]=a.id
      const index=next()
      if(index<0){delete data['$'+page.id];return {error:'No matching next page.'}}
      history.push(index);sync()
      return {}
    }
    if(schema.preset==='command-review'){
      const scope=values[id+'_scope']
      return {result:scope?id+'_'+scope:id}
    }
    const result={action:id,values}
    if(new TextEncoder().encode(JSON.stringify(result)).length>6000)
      return {error:'Response too large. Shorten your answers.'}
    return {result}
  }
  sync()
  return {current,matches,active,change,act,data,fields}
}
const Forms={SCHEMA,compile,session,when,action,review}
if(typeof module!=='undefined')module.exports=Forms
