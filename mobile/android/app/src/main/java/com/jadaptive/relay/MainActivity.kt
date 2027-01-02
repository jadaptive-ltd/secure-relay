// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import android.os.Bundle
import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.compose.BackHandler
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricPrompt
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.fragment.app.FragmentActivity
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.*
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.*
import com.journeyapps.barcodescanner.*
import kotlinx.coroutines.*

private const val inputReminder="SECURITY WARNING: The command can read and disclose your input. Verify the destination and command before continuing. Client-supplied descriptions and links may be misleading."
private val mint=Color(0xff48deac)
private val bg=Color(0xff101314)
private val panel=Color(0xff1c2223)
private val muted=Color(0xffa2b1ad)
private val shape=RoundedCornerShape(20.dp)
private val colors=darkColorScheme(primary=mint,onPrimary=bg,background=bg,surface=panel)

internal enum class LinkState(val title:String) {
    CHECKING("Checking connection…"), CONNECTED("Connected"), EMPTY("Registered"),
    SETUP("Finish setup"), UNAVAILABLE("Relay unavailable"), UNKNOWN("Unable to verify connection"),
    PARTIAL("Node unavailable")
}

// Only a preflight finding of absent hardware or enrolment can skip the prompt.
internal fun responseAuthenticator(check:(Int)->Int):Int? {
    for (kind in listOf(BIOMETRIC_STRONG, BIOMETRIC_WEAK)) {
        when (check(kind)) {
            BiometricManager.BIOMETRIC_SUCCESS -> return kind
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> continue
            else -> return null
        }
    }
    return 0
}

class MainActivity:FragmentActivity() {
    private var linked by mutableStateOf<String?>(null)
    private fun openLink(input:android.content.Intent) {
        if(input.action!=android.content.Intent.ACTION_VIEW)return
        val url=input.dataString.orEmpty()
        input.data=null
        if(task!=null || connecting || offer!=null) {
            message="Finish the current action, then open the link again."
            return
        }
        linked=Regex("https://activation[.]jadaptive[.]com/relay/request#([A-Za-z0-9_-]{43})(?:[.][A-Za-z0-9_-]{43})?").matchEntire(url)?.groupValues?.get(1) ?: ""
    }
    override fun onNewIntent(input:android.content.Intent) {
        super.onNewIntent(input)
        openLink(input)
    }
    private val vault by lazy { Vault(this) }
    private var active by mutableStateOf(false)
    private var task by mutableStateOf<Task?>(null)
    private var offer by mutableStateOf<Offer?>(null)
    private var message by mutableStateOf("")
    private var secret by mutableStateOf("")
    private fun phoneName():String {
        val setting=runCatching {
            android.provider.Settings.Global.getString(contentResolver,android.provider.Settings.Global.DEVICE_NAME)
        }.getOrNull()
        return (setting?.trim()?.takeIf { it.isNotBlank() } ?: android.os.Build.MODEL).take(48)
    }
    private var connecting by mutableStateOf(false)
    private var workspace by mutableStateOf<Pin?>(null)
    private val scan=registerForActivityResult(ScanContract()) { result ->
        result.contents?.let {
            try { offer=Offer(it); connecting=false; message="" } catch (_:Exception) { message="Invalid or expired Secure Relay code." }
        }
    }
    override fun onStop() {
        active=false
        secret=""
        task=null
        super.onStop()
    }
    override fun onStart() { super.onStart(); active=true }
    override fun onSaveInstanceState(out:Bundle) {
        super.onSaveInstanceState(out)
        out.putString("linked",linked)
        out.putBoolean("connecting",connecting)
        out.putString("workspace",workspace?.json()?.toString())
    }
    override fun onCreate(state:Bundle?) {
        super.onCreate(state)
        if(state==null)openLink(intent) else linked=state.getString("linked")
        connecting=state?.getBoolean("connecting")==true
        workspace=state?.getString("workspace")?.let { Pin.read(Json(it)) }
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent { MaterialTheme(colorScheme=colors) { Screen() } }
    }
    private fun authenticate(action:()->Unit) {
        val kind=responseAuthenticator(BiometricManager.from(this)::canAuthenticate)
        if(kind==null) {
            message="Biometric verification unavailable. Try again."
            return
        }
        if(kind==0) {
            if(active) action()
            return
        }
        val auth=BiometricPrompt(this,mainExecutor,object:BiometricPrompt.AuthenticationCallback(){
            override fun onAuthenticationSucceeded(result:BiometricPrompt.AuthenticationResult) {
                if(active)action()
            }
            override fun onAuthenticationError(code:Int,text:CharSequence) {
                secret=""
                message="Biometric verification cancelled or unsuccessful. Response not sent."
            }
        })
        auth.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle("Secure Relay")
            .setSubtitle("Confirm your response").setAllowedAuthenticators(kind)
            .setNegativeButtonText("Go back").build())
    }

    @Composable private fun Screen() {
        val scope=rememberCoroutineScope()
        var pins by remember { mutableStateOf(vault.pins()) }
        var busy by remember { mutableStateOf(false) }
        var name by remember(offer) { mutableStateOf("") }
        var waiting by remember { mutableStateOf("") }
        var remove by remember { mutableStateOf<Pin?>(null) }
        var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
        fun launch(block:suspend ()->Unit) {
            if(busy)return
            busy=true
            message=""
            scope.launch {
                try { block() }
                catch(e:CancellationException){throw e}
                catch(e:Exception){message="Could not complete the request. Check the relay and try again."}
                finally {busy=false}
            }
        }
        val states=remember { mutableStateMapOf<String,LinkState>() }
        val nodesByWorkspace=remember { mutableStateMapOf<String,List<String>>() }
        val identities=remember { mutableStateMapOf<String,String>() }
        var polling by remember { mutableStateOf(false) }
        val phones=remember { mutableStateMapOf<String,String>() }
        val titles=remember { mutableStateMapOf<String,String>() }
        var refresh by remember { mutableStateOf(true) }
        fun poll() = launch {
            polling=true
            try {
                if(refresh) {
                    vault.refreshWorkspaces()
                    refresh=false
                }
                val nextStates=mutableMapOf<String,LinkState>()
                val targets=mutableListOf<Pin>()
                val owners=mutableMapOf<String,String>()
                for(root in pins) {
                    if(root.grant!="workspace") {targets.add(root); continue}
                    val key=root.channel
                    nextStates[key]=try {
                        val nodes=withContext(Dispatchers.IO){vault.resolve(root)}
                        vault.phoneNames[key]?.let { phones[key]=it }
                        titles[key]=vault.workspaceNames[key] ?: "Command Bridge"
                        nodes.forEach { owners[it.channel]=key }
                        targets.addAll(nodes)
                        nodesByWorkspace[key]=nodes.map { it.name }
                        identities[key]=vault.identities[key].orEmpty()
                        if(nodes.isEmpty()) LinkState.EMPTY else LinkState.CONNECTED
                    } catch(e:CancellationException){throw e}
                    catch(_:WorkspaceDenied) { LinkState.SETUP }
                    catch(_:RelayUnavailable) { LinkState.UNAVAILABLE }
                    catch(_:Exception) { LinkState.UNKNOWN }
                }
                for(p in targets) {
                    if(task!=null || !active || offer!=null || connecting) return@launch
                    try {
                        val selection=linked
                        if(selection!=null && (selection.isEmpty() || !owners.containsKey(p.channel))) continue
                        val t=withContext(Dispatchers.IO) {
                            val client=vault.client(p)
                            post(p,client.packet("poll",Json().apply { selection?.let { put("request",it) } }))?.let{client.open(it)}
                        }
                        if(t!=null && active && !connecting && offer==null && t.exp>System.currentTimeMillis() && vault.available(t)
                            && (linked==null || (owners.containsKey(p.channel) && linked==t.id))) {
                            task=t
                            linked=null
                        }
                    } catch(e:CancellationException){throw e}
                    catch(_:Exception) {
                        val key=owners[p.channel]
                        nextStates[key ?: p.channel]=if(key==null) LinkState.UNAVAILABLE else LinkState.PARTIAL
                    }
                }
                if(active && task==null && !connecting && offer==null) {
                    pins.forEach { states[it.channel]=nextStates[it.channel] ?: LinkState.CONNECTED }
                }
            } finally { polling=false }
        }
        LaunchedEffect(active,task?.id) {
            val current=task ?: return@LaunchedEffect
            if(!active) return@LaunchedEffect
            while(isActive) {
                delay(4000)
                if(busy) continue
                val open=try {
                    withContext(Dispatchers.IO) {
                        val client=vault.client(current.pin)
                        post(current.pin,client.packet("poll",Json().put("request",current.id)))!=null
                    }
                } catch(e:CancellationException){throw e}
                  catch(_:Exception){continue}
                if(!open && task===current && !busy) {
                    task=null
                    secret=""
                    message="This request was answered or closed elsewhere."
                    break
                }
            }
        }
        LaunchedEffect(active,pins,linked) {
            if(!active)return@LaunchedEffect
            states.clear()
            refresh=true
            var next=0L
            while(isActive) {
                now=System.currentTimeMillis()
                if((task?.exp?:Long.MAX_VALUE)<=now) { task=null;secret="";message="Request expired." }
                if(!connecting && !busy && now>=next && task==null && offer==null && pins.isNotEmpty()) {
                    poll()
                    next=now+maxOf(5000L,pins.size*3000L)
                }
                delay(1000)
            }
        }
        fun connect(root:Pin) {
            val client=vault.client(root)
            val packet=client.packet("enrol-device",Json().put("aud",authority).put("deviceName",root.name)
                .put("exp",System.currentTimeMillis()+300000))
            startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW,
                android.net.Uri.parse(authority+"/customer/relay#"+packet)))
        }
        var copied by remember(workspace) { mutableStateOf(false) }
        fun back() {
            if(busy)return
            val root=workspace
            if(root==null)connecting=false
            else {
                if(pins.none { it.channel==root.channel })vault.forget(root)
                workspace=null
            }
            message=""
        }
        BackHandler(enabled=connecting) { back() }
        val o=offer
        val t=task
        Surface(Modifier.fillMaxSize(),color=bg) {
          Column(Modifier.safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(22.dp),
              verticalArrangement=Arrangement.spacedBy(16.dp)) {
            Row(verticalAlignment=Alignment.CenterVertically) {
                Image(painterResource(R.drawable.jadaptive_logo),"Jadaptive",Modifier.width(116.dp).height(29.dp))
                Spacer(Modifier.weight(1f))
                Text("v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",color=muted,fontSize=12.sp)
            }
            Row(verticalAlignment=Alignment.CenterVertically) {
                Text("Secure Relay",fontSize=32.sp,fontWeight=FontWeight.Bold,modifier=Modifier.weight(1f))
                if(t!=null) {
                    TextButton(enabled=!busy,contentPadding=PaddingValues(0.dp),
                        colors=ButtonDefaults.textButtonColors(contentColor=muted),onClick={
                        try {
                            startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW,
                                android.net.Uri.parse("https://jadaptive.com/secure-relay")))
                        } catch (_:android.content.ActivityNotFoundException) {
                            message="Visit jadaptive.com/secure-relay in your browser."
                        }
                    }) { Text("What is this?",fontSize=12.sp) }
                } else if(o==null && !connecting) {
                    RelayMenu(canConnect=pins.isNotEmpty()) { message=""; connecting=true }
                }
            }
            if(message.isNotBlank())Text(message,color=Color(0xffffc89e))
            PushSettings(pins,active,o==null && t==null && !connecting)
            if(busy && !polling)LinearProgressIndicator(Modifier.fillMaxWidth())
            if(o!=null) {
                BoxCard {
                    Label("NEW CONNECTION")
                    Text(o.pin.origin,fontWeight=FontWeight.Bold)
                    Text("Requested access · "+o.pin.grant)
                    if(o.pin.tlsLeaf.isNotEmpty()) {
                        Text("Private TLS certificate for this pairing. Compare its SHA-256 fingerprint with the source before pairing.")
                        KeyText(b64(java.security.MessageDigest.getInstance("SHA-256").digest(decode(o.pin.tlsLeaf))))
                    }
                    Text("Source signing key",color=muted)
                    KeyText(o.pin.sign)
                    if(waiting.isEmpty()) {
                        OutlinedTextField(name,{name=it.take(40)},label={Text("Local name")},singleLine=true)
                        Button(enabled=!busy && name.isNotBlank() && now<o.exp,onClick={
                            val p=o.pin.copy(name=name.trim())
                            launch {
                                require(pins.none{it.origin==p.origin && it.channel==p.channel})
                                try {
                                    val client=withContext(Dispatchers.IO){vault.client(p,true)}
                                    waiting=client.sign
                                    val claim=withContext(Dispatchers.IO){client.claim(o).also{post(p,it)}}
                                    var accepted=false
                                    while(System.currentTimeMillis()<o.exp && !accepted) {
                                        delay(3000)
                                        val ack=withContext(Dispatchers.IO) {
                                            runCatching{post(p,client.packet("accepted"))}.getOrNull()
                                        }
                                        if(ack!=null) {client.confirm(ack,claim,o.exp);accepted=true}
                                    }
                                    check(accepted)
                                    vault.save(pins+p)
                                    pins=pins+p
                                    offer=null
                                    message="Paired with "+p.name
                                } catch(e:Exception) {vault.forget(p);throw e}
                                finally {waiting=""}
                            }
                        }) {Text("Allow and pair")}
                    } else {
                        Text("Compare this device key on the source and confirm there.")
                        KeyText(waiting)
                    }
                    TextButton(enabled=!busy,onClick={offer=null}) {Text("Dismiss")}
                }
            } else if(t!=null) {
                fun reply(value:Any?) {
                    if(task!==t || !active || System.currentTimeMillis()>=t.exp)return
                    launch {
                        secret=""
                        task=null
                        withContext(Dispatchers.IO){
                            val packet=vault.client(t.pin).answer(t,value)
                            check(vault.available(t,submit=true))
                            post(t.pin,packet)
                        }
                        message="Response sent."
                    }
                }
                BoxCard {
                    Label(if(t.wizard!=null) (if(t.kind=="input") "SECURE FORM" else "COMMAND REVIEW") else if(t.kind=="input") "CONFIDENTIAL INPUT" else "APPROVAL")
                    val originRow=t.rows.firstOrNull()
                    if(t.pin.origin!=cloud || originRow?.label!="Request from" ||
                        !originRow.text.endsWith(" via "+t.pin.name)) {
                        Text(t.pin.name,fontSize=22.sp,fontWeight=FontWeight.Bold)
                        Text(t.pin.origin,color=muted)
                    }
                    key(t.id) {
                        val settings=getSharedPreferences("relay-reminders",MODE_PRIVATE)
                        val reminderKey=hash(t.pin.origin+"|"+t.pin.sign)
                        var hidden by remember { mutableStateOf(settings.getBoolean(reminderKey,false)) }
                        t.rows.forEach { row ->
                            if(t.kind=="input" && row.type=="warning-alert" && row.label==null &&
                                row.text==inputReminder) {
                                if(!hidden) {
                                    PromptDetail(row)
                                    TextButton(onClick={
                                        settings.edit().putBoolean(reminderKey,true).apply()
                                        hidden=true
                                    }) { Text("Don’t show this reminder again",fontSize=12.sp) }
                                }
                            } else PromptDetail(row)
                        }
                    }
                    val seconds=maxOf(0L,(t.exp-now+999)/1000)
                    Text("Expires in ${seconds/60}m ${seconds%60}s",color=muted,fontSize=12.sp)
                    if(t.wizard!=null) {
                        key(t.id) {
                            RelayWizard(t) { value ->
                                if(!busy && task===t && active) {
                                    if(value==null || value=="block")reply(value)
                                    else authenticate { reply(value) }
                                }
                            }
                        }
                        TextButton(enabled=!busy,onClick={reply(null)}) { Text("Cancel request") }
                    } else {
                    if(t.kind=="input")OutlinedTextField(secret,{secret=it.take(512)},singleLine=true,
                        label={Text("Private response")},keyboardOptions=androidx.compose.foundation.text.KeyboardOptions(
                            keyboardType=androidx.compose.ui.text.input.KeyboardType.Password,
                            autoCorrectEnabled=false),
                        visualTransformation=PasswordVisualTransformation())
                    Button(enabled=!busy && (t.kind=="approval" || secret.isNotEmpty()),onClick={
                        authenticate { reply(if(t.kind=="input")secret else true) }
                    },modifier=Modifier.fillMaxWidth()) {
                        Icon(Icons.Outlined.Fingerprint,null)
                        Text(if(t.kind=="approval") "  Approve" else "  Send securely")
                    }
                    TextButton(onClick={reply(if(t.kind=="approval")false else null)}) {
                        Text(if(t.kind=="approval") "Deny" else "Cancel input")
                    }
                    }
                }
            } else if(connecting) {
                TextButton(enabled=!busy,onClick={back()}) { Text("Back") }
                val root=workspace
                if(root==null) BoxCard {
                    Text("Connect to relay",fontSize=21.sp,fontWeight=FontWeight.SemiBold)
                    Text("For Command Bridge, connect to the relay hosted by Jadaptive.",color=muted)
                    Button(modifier=Modifier.fillMaxWidth(),enabled=!busy,onClick={
                        launch { workspace=withContext(Dispatchers.IO){vault.workspace(phoneName())} }
                    }) { Text("Jadaptive hosted relay") }
                    HorizontalDivider()
                    Text("Have a pairing QR code? Scan it to connect directly.",color=muted)
                    OutlinedButton(modifier=Modifier.fillMaxWidth(),enabled=!busy,onClick={
                        scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            .setPrompt("Scan a Secure Relay code").setBeepEnabled(false).setOrientationLocked(false))
                    }) {
                        Icon(Icons.Outlined.QrCodeScanner,null)
                        Text("  Scan pairing code")
                    }
                } else BoxCard {
                    val code=root.sign.substring(50,62)
                    Text("Connect to Jadaptive",fontSize=21.sp,fontWeight=FontWeight.SemiBold)
                    var deviceName by androidx.compose.runtime.saveable.rememberSaveable(root.channel) {
                        mutableStateOf(if(root.name.startsWith("Workspace · "))phoneName() else root.name)
                    }
                    OutlinedTextField(value=deviceName,onValueChange={if(it.length<=48)deviceName=it},
                        label={Text("Phone name")},singleLine=true,modifier=Modifier.fillMaxWidth())
                    Text("This name will appear in Activation.",color=muted)
                    Label("WORKSPACE CODE")
                    OutlinedButton(modifier=Modifier.fillMaxWidth(),onClick={
                        val clip=ClipData.newPlainText("Workspace code",code)
                        clip.description.extras=android.os.PersistableBundle().apply {
                            putBoolean("android.content.extra.IS_SENSITIVE",true)
                        }
                        getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
                        copied=true
                    }) {
                        Text(code,fontFamily=FontFamily.Monospace,fontSize=18.sp)
                        Spacer(Modifier.width(12.dp))
                        Icon(if(copied) Icons.Outlined.Check else Icons.Outlined.ContentCopy,"Copy workspace code")
                    }
                    Text(if(copied)"Code copied." else "Tap the code to copy it.")
                    Text("Tap Next to open Activation. Sign in if asked, select your workspace, paste the code and tap Connect phone.",color=muted)
                    Button(modifier=Modifier.fillMaxWidth(),enabled=!busy && deviceName.isNotBlank(),onClick={
                        launch {
                            val named=root.copy(name=deviceName.trim())
                            val updated=pins.filterNot { it.channel==root.channel }+named
                            vault.save(updated)
                            pins=updated
                            workspace=named
                            connect(named)
                            workspace=null
                            connecting=false
                        }
                    }) { Text("Next") }
                }
            } else {
                if(linked!=null) {
                    Text("This request isn't available yet. It may have expired, be queued or belong to another account.")
                    TextButton(onClick={ linked=null }) { Text("Show all requests") }
                }
                if(pins.isEmpty()) {
                    BoxCard {
                        Icon(Icons.Outlined.QrCodeScanner,null,Modifier.size(44.dp),tint=mint)
                        Text("Connect your first relay",fontSize=21.sp,fontWeight=FontWeight.SemiBold)
                        Text("Connect this phone to receive approval and input requests.",color=muted)
                        Button(modifier=Modifier.fillMaxWidth(),enabled=!busy,onClick={
                            message=""
                            connecting=true
                        }) { Text("Connect to relay") }
                    }
                } else {
                    pins.forEach { p-> key(p.channel) {
                        RelayCard(p,states[p.channel] ?: LinkState.CHECKING,titles[p.channel],
                            phones[p.channel] ?: if(p.name.startsWith("Workspace · "))phoneName() else p.name,
                            nodesByWorkspace[p.channel].orEmpty(),identities[p.channel].orEmpty(),!busy,
                            setup={message=""; workspace=p; connecting=true},remove={remove=p})
                    } }
                    if(linked==null && pins.all { states[it.channel]==LinkState.CONNECTED }) {
                        Row(verticalAlignment=Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Inbox,null,tint=muted)
                            Spacer(Modifier.width(10.dp))
                            Text("No pending requests",color=muted)
                        }
                    }
                }
            }
          }
        }
        remove?.let{p->
            AlertDialog(onDismissRequest={remove=null},title={Text("Remove "+(titles[p.channel] ?: if(p.grant=="workspace")"workspace" else p.name)+"?")},
                text={Text(if(p.grant=="workspace") "Remove the registration in Activation first. Removing it here deletes this phone’s local keys."
                    else p.origin+"\nThis device will need to pair again.")},
                dismissButton={TextButton(onClick={remove=null}){Text("Keep")}},
                confirmButton={TextButton(onClick={
                    remove=null
                    launch {
                        vault.save(pins-p)
                        pins=pins-p
                        try {
                            withContext(Dispatchers.IO) {
                                if(p.grant!="workspace") post(p,vault.client(p).packet("revoke"))
                                else if(pushPrefs().getLong(p.channel,0)>0) registerPush(vault,p,"")
                            }
                        }
                        catch(_:Exception){message="Removed locally. Revoke the channel at the relay too."}
                        finally {vault.forget(p)}
                    }
                }){Text("Remove")}})
        }
    }
}

@Composable internal fun RelayMenu(canConnect:Boolean=true, openPage:((RelayPage)->Unit)?=null, connect:()->Unit) {
    var page by remember { mutableStateOf<RelayPage?>(null) }
    page?.let { OpenRelayPage(it) { page=null } }
    var menu by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick={menu=true}) {
            Icon(Icons.Outlined.Menu,"Relay menu")
        }
        DropdownMenu(expanded=menu,onDismissRequest={menu=false}) {
            if(canConnect) DropdownMenuItem(text={Text("Connect another relay")},
                leadingIcon={Icon(Icons.Outlined.Add,null)},
                onClick={menu=false; connect()})
            val context=androidx.compose.ui.platform.LocalContext.current
            val reminders=context.getSharedPreferences("relay-reminders",android.content.Context.MODE_PRIVATE)
            if(reminders.all.isNotEmpty()) DropdownMenuItem(text={Text("Reset security reminders")},
                onClick={reminders.edit().clear().apply();menu=false})
            RelayPage.entries.forEach { item ->
                DropdownMenuItem(text={ Text(item.title) }, onClick={
                    menu=false
                    if (openPage != null) openPage(item) else page=item
                })
            }
        }
    }
}

@Composable internal fun RelayCard(p:Pin,state:LinkState,title:String?,phone:String,nodes:List<String>,identity:String,
        enabled:Boolean,setup:()->Unit,remove:()->Unit) {
    val hosted=p.grant=="workspace"
    val tint=when(state) {
        LinkState.CONNECTED,LinkState.EMPTY -> mint
        LinkState.CHECKING -> muted
        else -> Color(0xffffc89e)
    }
    BoxCard {
        Row(verticalAlignment=Alignment.CenterVertically) {
            Icon(when(state) {
                LinkState.CONNECTED,LinkState.EMPTY -> Icons.Outlined.VerifiedUser
                LinkState.CHECKING -> Icons.Outlined.Sync
                else -> Icons.Outlined.Info
            },null,tint=tint)
            Spacer(Modifier.width(8.dp))
            Text(state.title,color=tint,fontWeight=FontWeight.SemiBold,modifier=Modifier.weight(1f))
            var menu by remember { mutableStateOf(false) }
            Box {
                IconButton(onClick={menu=true}) { Icon(Icons.Outlined.MoreVert,"Connection options",tint=muted) }
                DropdownMenu(expanded=menu,onDismissRequest={menu=false}) {
                    DropdownMenuItem(text={Text("Remove connection")},enabled=enabled,
                        onClick={menu=false;remove()})
                }
            }
        }
        Text(if(hosted) title ?: "Command Bridge" else p.name,
            fontSize=24.sp,fontWeight=FontWeight.Bold)
        if(hosted) {
            val detail=when(state) {
                LinkState.CONNECTED -> when {
                    nodes.size==1 && nodes.first()!="Command Bridge" -> "Node · "+nodes.first()
                    nodes.size==1 -> "1 node"
                    else -> nodes.size.toString()+" nodes · "+nodes.take(3).joinToString(", ")+if(nodes.size>3)"…" else ""
                }
                LinkState.EMPTY -> "No nodes assigned"
                LinkState.SETUP -> "Confirm this phone in Activation. If you removed it, use the menu to connect a new relay."
                LinkState.UNAVAILABLE,LinkState.PARTIAL -> "Phone registered. Retrying automatically."
                LinkState.UNKNOWN -> "Retrying automatically."
                LinkState.CHECKING -> ""
            }
            if(detail.isNotEmpty()) Text(detail,color=muted)
            HorizontalDivider()
            if(identity.isNotBlank() && state!=LinkState.SETUP && state!=LinkState.CHECKING) {
                Row(verticalAlignment=Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Person,"Registered as",Modifier.size(18.dp),tint=muted)
                    Spacer(Modifier.width(8.dp))
                    Text(identity)
                }
            }
            Row(verticalAlignment=Alignment.CenterVertically) {
                Icon(Icons.Outlined.PhoneAndroid,null,Modifier.size(18.dp),tint=muted)
                Spacer(Modifier.width(8.dp))
                Text(phone,color=muted)
            }
            if(state==LinkState.SETUP) Button(onClick=setup,enabled=enabled,
                modifier=Modifier.fillMaxWidth()) { Text("Finish setup") }
        } else {
            Text(p.origin,color=muted)
            Text("Access · "+p.grant,color=muted)
        }
    }
}

@Composable private fun BoxCard(content:@Composable ColumnScope.()->Unit) {
    Column(Modifier.fillMaxWidth().background(panel,shape).padding(20.dp),
        verticalArrangement=Arrangement.spacedBy(12.dp),content=content)
}
@Composable private fun Label(s:String) = Text(s,color=mint,fontSize=12.sp,letterSpacing=1.5.sp)
@Composable private fun KeyText(s:String) = Text(s,fontFamily=FontFamily.Monospace,fontSize=12.sp)

@Composable private fun PromptDetail(row:Detail) {
    val accent=when(row.type) {
        "warning-alert" -> Color(0xffffcc79)
        "error-alert" -> Color(0xffff9b99)
        "info-alert" -> Color(0xff8ad3ff)
        else -> null
    }
    if(accent!=null) {
        val warning=row.type=="warning-alert" && row.text.startsWith("SECURITY WARNING: ")
        Column(Modifier.fillMaxWidth().background(accent.copy(alpha=.08f),RoundedCornerShape(12.dp))
            .border(1.dp,accent.copy(alpha=.4f),RoundedCornerShape(12.dp)).padding(14.dp),
            verticalArrangement=Arrangement.spacedBy(5.dp)) {
            val title=row.label ?: when(row.type) {
                "warning-alert" -> "Warning"
                "error-alert" -> "Error"
                else -> "Information"
            }
            Text(if(warning && row.label==null) "Security warning" else title,color=accent,fontWeight=FontWeight.Bold)
            Text(if(warning && row.label==null) row.text.removePrefix("SECURITY WARNING: ") else row.text)
        }
        return
    }
    Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(4.dp)) {
        row.label?.let { Text(it,color=muted,fontSize=13.sp,fontWeight=FontWeight.SemiBold) }
        when(row.type) {
            "command" -> {
                var expanded by remember(row){mutableStateOf(false)}
                var overflow by remember(row){mutableStateOf(false)}
                Text(row.text,Modifier.fillMaxWidth().background(bg,RoundedCornerShape(10.dp)).padding(12.dp),
                    fontFamily=FontFamily.Monospace,color=Color(0xffdcf7eb),fontSize=14.sp,lineHeight=21.sp,
                    maxLines=if(expanded) Int.MAX_VALUE else 7,
                    onTextLayout={if(!expanded) overflow=it.hasVisualOverflow})
                if(overflow) TextButton(onClick={expanded=!expanded}) {
                    Text(if(expanded) "Show less" else "Show full command")
                }
            }
            "strong" -> Text(row.text,fontWeight=FontWeight.Bold)
            "fingerprint" -> Text(row.text,fontFamily=FontFamily.Monospace,fontSize=13.sp,color=Color(0xffbde9db))
            else -> Text(row.text)
        }
    }
}
