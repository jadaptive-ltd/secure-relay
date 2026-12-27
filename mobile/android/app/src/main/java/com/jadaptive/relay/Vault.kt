// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties.*
import java.security.*
import java.security.spec.ECGenParameterSpec
import javax.net.ssl.HttpsURLConnection
import java.net.URL
import org.json.JSONArray

class Vault(context:Context) {
    private val prefs=context.getSharedPreferences("peers",Context.MODE_PRIVATE)
    private val ks=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun key(alias:String,purpose:Int,create:Boolean):KeyPair {
        if(create) {
            require(!ks.containsAlias(alias))
            val generator=KeyPairGenerator.getInstance("EC","AndroidKeyStore")
            generator.initialize(KeyGenParameterSpec.Builder(alias,purpose)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(DIGEST_SHA256).setUnlockedDeviceRequired(true).build())
            return generator.generateKeyPair()
        }
        return KeyPair(ks.getCertificate(alias).publicKey,ks.getKey(alias,null) as PrivateKey)
    }
    fun client(p:Pin,create:Boolean=false):Client {
        val alias=hash(p.origin+"|"+p.channel)
        return Client(p,key("sign-"+alias,PURPOSE_SIGN,create),key("box-"+alias,PURPOSE_AGREE_KEY,create))
    }
    fun pins():List<Pin> {
        val a=JSONArray(prefs.getString("pins","[]"))
        return List(a.length()){ Pin.read(a.getJSONObject(it)) }
    }
    fun save(pins:List<Pin>) {
        check(prefs.edit().putString("pins",JSONArray(pins.map{it.json()}).toString()).commit())
    }
    fun forget(p:Pin) {
        val alias=hash(p.origin+"|"+p.channel)
        ks.deleteEntry("sign-"+alias)
        ks.deleteEntry("box-"+alias)
        prefs.edit().remove(alias).commit()
    }
    fun available(t:Task,submit:Boolean=false):Boolean {
        val alias=hash(t.pin.origin+"|"+t.pin.channel)
        val seen=Json(prefs.getString(alias,"{}")!!)
        if(seen.has(t.id) || t.exp<=System.currentTimeMillis())return false
        if(!submit)return true
        seen.keys().asSequence().toList().filter{seen.getLong(it)<=System.currentTimeMillis()}.forEach{seen.remove(it)}
        check(prefs.edit().putString(alias,seen.put(t.id,t.exp).toString()).commit())
        return true
    }
}

fun post(pin:Pin,packet:String):String? {
    val c=URL(pin.origin+"/api/v2/secure-relay").openConnection() as HttpsURLConnection
    try {
        if(pin.tlsLeaf.isNotEmpty()) {
            val der=decode(pin.tlsLeaf)
            require(der.size<=900)
            val leaf=java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(der.inputStream()) as java.security.cert.X509Certificate
            require(leaf.basicConstraints<0 && der.contentEquals(leaf.encoded))
            leaf.checkValidity()
            leaf.verify(leaf.publicKey)
            val store=KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null,null)
                setCertificateEntry("relay",leaf)
            }
            val factory=javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm())
            factory.init(store)
            c.sslSocketFactory=javax.net.ssl.SSLContext.getInstance("TLS").apply {
                init(null,factory.trustManagers,null)
            }.socketFactory
        }
        c.instanceFollowRedirects=false
        c.connectTimeout=8000
        c.readTimeout=8000
        c.requestMethod="POST"
        c.setRequestProperty("Content-Type","application/json")
        c.doOutput=true
        c.outputStream.use { it.write(Json().put("packet",packet).toString().toByteArray()) }
        check(c.responseCode==200)
        val bytes=c.inputStream.use { stream ->
            val buf=ByteArray(20001)
            var size=0
            while(size<buf.size) {
                val n=stream.read(buf,size,buf.size-size)
                if(n<0)break
                size+=n
            }
            buf.copyOf(size)
        }
        require(bytes.size<=20000)
        val response=Json(bytes.toString(Charsets.UTF_8))
        return if(response.has("packet")) response.getString("packet") else null
    } finally { c.disconnect() }
}
