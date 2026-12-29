// SPDX-License-Identifier: GPL-3.0-only
import {execFileSync} from 'node:child_process'
import {mkdirSync,readdirSync} from 'node:fs'
const titles=['Review each command','Keep passwords out of chat','Verify SSH host keys','Choose where a rule applies','See your linked workspace','Connect to your relay']
const run=(...args)=>execFileSync('convert',args)
mkdirSync('store/branded',{recursive:true})
const files=readdirSync('store/originals').filter(f=>f.endsWith('.png')).sort()
if(files.length!==titles.length) throw Error('Missing screen')
for(const [i,file] of files.entries()){
  const src='store/originals/'+file
  const [size,dev]=run(src,'-format','%wx%h %[fx:standard_deviation]','info:').toString().split(' ')
  if(size!=='1080x1920'||!(Number(dev)>.045)) throw Error('Invalid screen '+file)
  run(src,'-alpha','off','-strip','PNG24:'+src)
  run('-size','1080x1920','gradient:#02112B-#004852',
      '-fill','#54F6CC','-gravity','North','-font','DejaVu-Sans-Bold',
      '-pointsize','30','-kerning','7','-annotate','+0+58','SECURE RELAY',
      '-fill','white','-kerning','-1','-pointsize','60','-annotate','+0+118',titles[i],
      '-fill','#06182a','-stroke','#51D8BF','-strokewidth','3',
      '-draw','roundrectangle 89,263 991,1853 42,42',
      '(' ,src,'-resize','882x1568',
        '(' ,'-size','882x1568','xc:none','-stroke','none','-fill','white',
        '-draw','roundrectangle 0,0 881,1567 33,33',')','-compose','CopyOpacity','-composite',')',
      '-gravity','North','-geometry','+0+274','-compose','Over','-composite',
      '-strip','PNG24:store/branded/'+file)
}
