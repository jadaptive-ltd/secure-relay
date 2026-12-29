// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import android.app.Activity
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import com.google.android.gms.tasks.Tasks
import com.google.firebase.FirebaseApp
import com.google.firebase.messaging.FirebaseMessaging
import kotlinx.coroutines.*
import java.util.concurrent.TimeUnit

@Composable
internal fun Activity.PushSettings(pins:List<Pin>,active:Boolean,visible:Boolean) {
    if(FirebaseApp.getApps(this).isEmpty()) return
    val roots=pins.filter { it.grant=="workspace" && it.origin==cloud }
    val prefs=remember { pushPrefs() }
    var enabled by remember { mutableStateOf(prefs.getBoolean("enabled",false)) }
    var status by remember { mutableStateOf("") }
    val revision by tokenChanged.collectAsState()
    fun change(value:Boolean) {
        prefs.edit().putBoolean("enabled",value).apply()
        enabled=value
        status=if(value) "Connecting…" else ""
    }
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        change(it)
        if(!it) status="Allow notifications in Android settings."
    }
    LaunchedEffect(active,enabled,roots,revision) {
        if(!active) return@LaunchedEffect
        if(roots.isEmpty()) {
            if(enabled) change(false)
            return@LaunchedEffect
        }
        while(isActive) {
            val send=enabled && notificationsAllowed()
            val ok=withContext(Dispatchers.IO) {
                try {
                    val value=if(send) Tasks.await(FirebaseMessaging.getInstance().token,12,TimeUnit.SECONDS) else ""
                    val vault=Vault(applicationContext)
                    var success=true
                    for(root in roots) {
                        ensureActive()
                        val key=root.channel
                        val last=prefs.getLong(key,0)
                        if(!send && last==0L) continue
                        if(send && System.currentTimeMillis()-last in 1L..43200000L &&
                            prefs.getString("hash-"+key,null)==hash(value)) continue
                        try {
                            registerPush(vault,root,value)
                            prefs.edit().putLong(key,if(send) System.currentTimeMillis() else 0L)
                                .putString("hash-"+key,if(send) hash(value) else null).apply()
                        } catch(_:Exception) { success=false }
                    }
                    success
                } catch(e:CancellationException) { throw e }
                catch(_:Exception) { false }
            }
            status=when {
                enabled && !send -> "Allow notifications in Android settings."
                !ok -> "Could not update alerts. Retrying while open."
                send -> "Alerts enabled for Jadaptive workspaces."
                else -> ""
            }
            delay(if(ok) 60000L else 15000L)
        }
    }
    if(visible && roots.isNotEmpty()) {
        Row(verticalAlignment=Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Request notifications")
                Text(status.ifEmpty { "Use Google Firebase for hosted relay alerts." },style=MaterialTheme.typography.bodySmall)
            }
            Switch(checked=enabled,onCheckedChange={
                if(it && Build.VERSION.SDK_INT>=33 && !notificationsAllowed())
                    permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                else change(it)
            })
        }
    }
}
