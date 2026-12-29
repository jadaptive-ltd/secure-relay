// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal enum class RelayPage(val title:String, val slug:String) {
    Privacy("Privacy Policy", "privacy"),
    Deletion("Account & Data Deletion", "data-deletion");

    val url get() = "https://jadaptive.com/secure-relay/$slug"

    suspend fun published() = withContext(Dispatchers.IO) {
        try {
            val connection = URL(url).openConnection() as HttpsURLConnection
            try {
                connection.requestMethod = "HEAD"
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 3000
                connection.readTimeout = 3000
                connection.responseCode == 200
            } finally { connection.disconnect() }
        } catch (_: java.io.IOException) { false }
    }
}

@Composable internal fun OpenRelayPage(page:RelayPage, close:()->Unit) {
    val context = LocalContext.current
    var copy by remember(page) { mutableStateOf<String?>(null) }
    var mailUnavailable by remember(page) { mutableStateOf(false) }
    LaunchedEffect(page) {
        if (page.published()) {
            try {
                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(page.url)))
                close()
                return@LaunchedEffect
            } catch (_: ActivityNotFoundException) { /* Use the bundled text below. */ }
        }
        copy = withContext(Dispatchers.IO) {
            context.assets.open(page.slug + ".txt").bufferedReader().use { it.readText() }
        }
    }
    AlertDialog(onDismissRequest=close, title={ Text(page.title) },
        text={
            val content = copy
            if (content == null) LinearProgressIndicator()
            else Column(Modifier.verticalScroll(rememberScrollState())) {
                if (mailUnavailable) Text("Email hello@jadaptive.com to request account deletion.")
                SelectionContainer { Text(content) }
            }
        },
        confirmButton={ TextButton(onClick=close) { Text("Close") } },
        dismissButton={
            if (copy != null && page == RelayPage.Deletion && !mailUnavailable) {
                TextButton(onClick={
                    val address = Uri.parse("mailto:hello@jadaptive.com?subject=Secure%20Relay%20account%20deletion&body=" +
                        Uri.encode("Please delete my Jadaptive account and associated Secure Relay data."))
                    try { context.startActivity(Intent(Intent.ACTION_SENDTO, address)) }
                    catch (_: ActivityNotFoundException) { mailUnavailable=true }
                }) { Text("Request deletion by email") }
            }
        })
}
