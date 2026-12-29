// SPDX-License-Identifier: GPL-3.0-only
import {execFileSync} from 'node:child_process'
import {mkdirSync,readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'

const titles={
  '01-command':'Review each command',
  '02-input':'Keep passwords out of chat',
  '03-host':'Verify SSH host keys',
  '04-rule':'Choose where a rule applies',
  '05-workspace':'See your linked workspace',
  '06-connect':'Connect to your relay'
}
const run=(...args)=>execFileSync('convert',args)
for (const [model,w,h] of [['iPhone',1206,2622],['iPad',2064,2752]]) {
  const dir='store/'+model
  const seen=new Set()
  mkdirSync(dir+'/branded',{recursive:true})
  for(const [name,title] of Object.entries(titles)){
    const src=dir+'/originals/'+name+'.png'
    const [size,dev]=run(src,'-format','%wx%h %[fx:standard_deviation]','info:').toString().split(' ')
    if(size!==w+'x'+h||!(Number(dev)>.04)) throw Error('Check simulator capture '+src)
    run(src,'-colorspace','sRGB','-alpha','off','-strip','PNG24:'+src)
    const hash=createHash('sha256').update(readFileSync(src)).digest('hex')
    if(seen.has(hash)) throw Error('Duplicate screenshot '+src)
    seen.add(hash)
    const tablet=model==='iPad'
    const width=Math.round(w*.824),height=Math.round(h*.824)
    const left=Math.round((w-width)/2),top=348
    run('-size',size,'gradient:#02112B-#004852',
      '-gravity','North','-font','DejaVu-Sans-Bold',
      '-fill','#54F6CC','-pointsize',tablet?'42':'34','-kerning','8','-annotate','+0+76','SECURE RELAY',
      '-fill','white','-pointsize',tablet?'90':'66','-kerning','-1','-annotate','+0+155',title,
      '-fill','#06182A','-stroke','#51D8BF','-strokewidth','3',
      '-draw',`roundrectangle ${left-12},${top-12} ${left+width+11},${top+height+11} 54,54`,
      '(',src,'-resize',width+'x'+height+'!',
        '(','-size',width+'x'+height,'xc:none','-stroke','none','-fill','white',
          '-draw',`roundrectangle 0,0 ${width-1},${height-1} 43,43`,')',
        '-compose','CopyOpacity','-composite',')',
      '-gravity','North','-geometry','+0+'+top,'-compose','Over','-composite',
      '-strip','PNG24:'+dir+'/branded/'+name+'.png')
  }
}
