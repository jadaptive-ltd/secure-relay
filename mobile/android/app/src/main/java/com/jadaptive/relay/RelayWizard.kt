// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import android.annotation.SuppressLint
import android.util.Base64
import android.webkit.*
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

private class FormEvents(val receive:(String)->Unit) {
    @JavascriptInterface fun post(raw:String) { if(raw.length<=16000) receive(raw) }
}

// Only the app's packaged document is executable. The request is inert Base64 JSON.
@SuppressLint("SetJavaScriptEnabled")
@Composable
internal fun RelayWizard(task:Task, onResult:(Any?)->Unit) {
    var height by remember(task.id) { mutableIntStateOf(168) }
    val result by rememberUpdatedState(onResult)
    AndroidView(modifier=Modifier.fillMaxWidth().height(height.dp),factory={ context ->
        WebView(context).apply {
            settings.apply {
                allowFileAccess=false
                allowContentAccess=false
                blockNetworkLoads=true
                javaScriptEnabled=true
                domStorageEnabled=false
                setSupportMultipleWindows(false)
            }
            importantForAutofill=android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            isSaveEnabled=false
            webViewClient=object:WebViewClient(){
                override fun shouldOverrideUrlLoading(view:WebView, request:WebResourceRequest)=true
            }
            val config=Json().put("wizard",task.wizard).put("preview",false)
            val encoded=Base64.encodeToString(config.toString().toByteArray(),Base64.NO_WRAP)
            val html=context.assets.open("RelayForm.html").bufferedReader().use{it.readText()}
            addJavascriptInterface(FormEvents { raw ->
                post {
                    if(isAttachedToWindow) {
                        val event=runCatching{Json(raw)}.getOrNull() ?: return@post
                        if(event.has("height"))height=event.optInt("height",168).coerceIn(44,16000)
                        else if(event.has("result"))result(event.get("result").takeUnless { it==Json.NULL })
                    }
                }
            },"Relay")
            loadDataWithBaseURL(null,html.replace("__RELAY_CONFIG__",encoded),"text/html","UTF-8",null)
        }
    },onRelease={ it.removeJavascriptInterface("Relay");it.destroy() },update={})
}
