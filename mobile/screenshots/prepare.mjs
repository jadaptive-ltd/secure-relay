// SPDX-License-Identifier: GPL-3.0-only
import {readFileSync,writeFileSync,mkdtempSync,cpSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'

// No production source or APK is modified. Fail on drift in the injection points.
const root = mkdtempSync(join(tmpdir(),'store-preview-'))
cpSync('mobile/android',root,{recursive:true,filter:p=>!/(^|\/)(build|\.gradle|google-services\.json|local.properties)$/.test(p)})
function patch(file,pairs) {
  const path=join(root,'app',file)
  let source=readFileSync(path,'utf8')
  for(const [pattern,replacement] of pairs){
    const next=source.replace(pattern,()=>replacement)
    if(next===source) throw Error('Check preview anchor: '+pattern)
    source=next
  }
  writeFileSync(path,source)
}
patch('build.gradle.kts', [['applicationId = "com.jadaptive.relay"','applicationId = "com.jadaptive.relay.preview"']])
patch('src/main/AndroidManifest.xml',[
  ['<manifest ','<manifest xmlns:tools="http://schemas.android.com/tools" '],
  ['android.permission.INTERNET"','android.permission.INTERNET" tools:node="remove"'],
  [/<intent-filter android:autoVerify[\s\S]*?<\/intent-filter>/,'']
])
const dir='src/main/java/com/jadaptive/relay/'
patch(dir+'MainActivity.kt',[
  ['private val vault by lazy',readFileSync('mobile/screenshots/Scenes.kt.inc','utf8')+'\n    private val vault by lazy'],
  ['window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)','showScene()'],
  ['mutableLongStateOf(System.currentTimeMillis())','mutableLongStateOf((task?.exp ?: 300000L)-258000L)'],
  ['mutableStateOf(vault.pins())','mutableStateOf(listOf(demoWorkspace))'],
  [/LaunchedEffect\(active,pins,linked\)[\s\S]*?(?=        fun connect\(root:Pin\))/, `LaunchedEffect(Unit) {
            val id=demoWorkspace.channel
            states[id]=LinkState.CONNECTED
            phones[id]="Pixel 9"
            nodesByWorkspace[id]=listOf("Operations","Staging")
            identities[id]="alex@example.org"
            titles[id]="Engineering"
        }

`]
])
patch(dir+'RelayWizard.kt',[
  ['put("preview",false)','put("preview",task.id=="04-rule")'],
  ['if(event.has("height"))height=',`if(event.has("height"))evaluateJavascript("document.getElementById('form').innerText") { text -> contentDescription=text }
                        if(event.has("height"))height=`]
])
patch(dir+'PushSettings.kt',[
  ['if(FirebaseApp.getApps(this).isEmpty()) return','// Offline preview'],
  ['if(!active) return@LaunchedEffect','return@LaunchedEffect']
])
console.log(root)
