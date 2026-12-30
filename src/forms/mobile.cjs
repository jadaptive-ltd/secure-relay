// SPDX-License-Identifier: GPL-3.0-only
const mount=require('./render.cjs')
const root=document.getElementById('form')
function send(event){
  const raw=JSON.stringify(event)
  if(window.webkit?.messageHandlers?.relay)window.webkit.messageHandlers.relay.postMessage(raw)
  else window.Relay.post(raw)
}
try {
  const config=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(
    Uint8Array.from(atob(document.body.dataset.config),c=>c.charCodeAt(0))))
  mount(root,config.wizard,result=>send({result}),config.preview===true)
} catch {
  root.textContent='Unsupported form. Cancel and request a new interaction.'
}
new ResizeObserver(()=>send({height:Math.ceil(root.getBoundingClientRect().height)+8})).observe(root)
