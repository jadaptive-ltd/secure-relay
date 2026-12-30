// SPDX-License-Identifier: GPL-3.0-only
const Forms=require('./engine.cjs')
function mount(root,schema,finish,preview=false){
  const state=Forms.session(schema)
  root.classList.add('wizard')
  if(preview && schema.preset==='command-review')state.act('save_allow')
  function draw(){
    root.replaceChildren()
    const page=state.current(), updates=[], sections=new Map(), controls=new Map()
    function element(parent,tag,text,cls){
      const child=document.createElement(tag)
      if(text!==undefined)child.textContent=text
      if(cls)child.className=cls
      parent.append(child)
      return child
    }
    function area(item){
      if(!item.section)return root
      if(!sections.has(item.section)){
        const details=element(root,'details')
        element(details,'summary',item.section)
        sections.set(item.section,details)
      }
      return sections.get(item.section)
    }
    const title=element(root,'h3',page.title)
    title.tabIndex=-1
    const message=element(root,'p','','problem')
    message.setAttribute('role','alert')
    function refresh(){
      message.textContent=''
      updates.forEach(fn=>fn())
      for(const section of sections.values())section.hidden=Array.from(section.children).slice(1).every(e=>e.hidden)
    }
    for(const f of page.fields){
      const group=element(area(f),'div',undefined,'row '+f.type)
      updates.push(()=>{group.hidden=!state.matches(f.visibleWhen)})
      if(f.type==='summary'){
        updates.push(()=>{
          group.replaceChildren()
          for(const key of f.fields)if(Object.hasOwn(state.data,key)){
            const source=state.fields.get(key),val=state.data[key]
            element(group,'strong',source.label)
            element(group,'div',source.options?.find(o=>o.value===val)?.label??val)
          }
        })
      }else if(!f.id)element(group,'div',f.text)
      else{
        const label=element(group,'label',f.label)
        label.htmlFor='wf-'+f.id
        function bind(input,radio){
          if(!controls.has(f.id)){
            controls.set(f.id,input)
            input.id=label.htmlFor
          }
          input.autocomplete='off'
          input.spellcheck=false
          input.setAttribute('autocapitalize','none')
          input.setAttribute('autocorrect','off')
          input.addEventListener('input',()=>{
            if(input.disabled || (radio&&!input.checked))return
            state.change(f.id,f.type==='checkbox'?String(input.checked):input.value)
            refresh()
          })
          updates.push(()=>{
            input.disabled=!state.active(f)
            const v=state.data[f.id]??''
            if(radio)input.checked=v===input.value
            else if(f.type==='checkbox')input.checked=v==='true'
            else if(input.value!==v)input.value=v
          })
        }
        if(f.type==='radio'){
          for(const opt of f.options){
            const row=element(group,'label',undefined,'option')
            const input=element(row,'input')
            input.type='radio';input.name='wf-'+f.id;input.value=opt.value
            row.append(document.createTextNode(opt.label))
            bind(input,true)
          }
        }else{
          const input=element(group,['textarea','select'].includes(f.type)?f.type:'input')
          if(f.type==='select'){
            element(input,'option','Choose…').value=''
            for(const opt of f.options)element(input,'option',opt.label).value=opt.value
          }else if(f.type!=='checkbox'){
            if(f.type!=='textarea')input.type=f.type==='number'?'text':f.type
            if(f.type==='number')input.inputMode='decimal'
            input.maxLength=f.validation?.maxLength??512
          }else input.type='checkbox'
          bind(input,false)
        }
      }
    }
    for(const a of page.actions){
      const button=element(area(a),'button',a.label,a.danger?'danger':a.type==='back'?'back':'')
      button.type='button'
      updates.push(()=>{button.hidden=!state.matches(a.visibleWhen);button.disabled=!state.active(a)})
      button.addEventListener('click',()=>{
        const out=state.act(a.id)
        if(out.error){
          const field=controls.get(out.field)
          const section=field?.closest('details')
          if(section)section.open=true
          field?.focus()
          message.textContent=out.error
          return
        }
        if(Object.hasOwn(out,'result')){
          finish(out.result)
          return
        }
        draw()
        root.querySelector('h3').focus({preventScroll:true})
      })
    }
    refresh()
  }
  draw()
}
if(typeof module!=='undefined')module.exports=mount
