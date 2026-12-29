// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import android.app.*
import android.content.Context
import android.content.Intent
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.flow.MutableStateFlow

private const val CHANNEL="relay_requests"
internal val tokenChanged=MutableStateFlow(0L)
internal fun Context.pushPrefs()=getSharedPreferences("notifications",Context.MODE_PRIVATE)
internal fun Context.notificationsAllowed():Boolean {
    val manager=getSystemService(NotificationManager::class.java)
    return manager.areNotificationsEnabled() &&
        manager.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
}

class RelayMessaging:FirebaseMessagingService() {
    override fun onNewToken(token:String) { tokenChanged.value++ }

    override fun onMessageReceived(message:RemoteMessage) {
        if(message.data["event"]!="pending" || !pushPrefs().getBoolean("enabled",false) ||
            !notificationsAllowed()) return
        val remaining=message.sentTime+message.ttl*1000L-System.currentTimeMillis()
        if(remaining<=0) return
        val manager=getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL,"Relay requests",NotificationManager.IMPORTANCE_HIGH))
        val open=PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_IMMUTABLE)
        val alert=Notification.Builder(this,CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_relay).setContentTitle("Secure Relay")
            .setContentText("Open Secure Relay to check for pending requests.")
            .setVisibility(Notification.VISIBILITY_PRIVATE).setAutoCancel(true)
            .setTimeoutAfter(remaining.coerceAtMost(300000L)).setContentIntent(open).build()
        try { manager.notify(1,alert) } catch (_:SecurityException) { /* Permission changed */ }
    }
}

internal fun registerPush(vault:Vault,root:Pin,value:String) {
    require(root.grant=="workspace" && root.origin==cloud)
    post(root,vault.client(root).packet("push",Json().put("fcm",value)))
}
