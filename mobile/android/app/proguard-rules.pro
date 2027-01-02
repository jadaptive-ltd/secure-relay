# The wizard calls Relay.post from JavaScript by name.
-keepclassmembers class com.jadaptive.relay.FormEvents {
    @android.webkit.JavascriptInterface <methods>;
}
