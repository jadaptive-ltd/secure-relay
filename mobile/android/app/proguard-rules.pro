# The wizard calls Relay.post from JavaScript by name.
-keepclassmembers class com.jadaptive.relay.FormEvents {
    @android.webkit.JavascriptInterface <methods>;
}

# Nimbus optionally uses Tink for XC20P. Wire.kt only accepts and emits A256GCM.
-dontwarn com.google.crypto.tink.subtle.XChaCha20Poly1305
