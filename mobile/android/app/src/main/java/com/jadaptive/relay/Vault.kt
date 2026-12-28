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

class WorkspaceDenied:Exception()
class RelayUnavailable:Exception()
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
    val identities=mutableMapOf<String,String>()
    val phoneNames=mutableMapOf<String,String>()
    val workspaceNames=mutableMapOf<String,String>()
    fun refreshWorkspaces() { workspaces.clear() }
    private val workspaces=mutableMapOf<String,Pair<Long,List<Pin>>>()
    private val owners=mutableMapOf<String,Pin>()
    fun workspace(name:String):Pin {
        val root=Pin(nonce(),cloud,"","","workspace","Command Bridge")
        val c=client(root,true)
        return root.copy(sign=c.sign,box=c.box,name=name)
    }
    fun resolve(root:Pin):List<Pin> {
        if(root.grant!="workspace")return listOf(root)
        require(root.origin==cloud)
        workspaces[root.channel]?.let { if(it.first>System.currentTimeMillis()) return it.second }
        val c=client(root)
        val directory=httpPost(root,c.packet("directory",Json().put("aud",authority)
            .put("exp",System.currentTimeMillis()+30000)),authority+"/api/v1/relay/workspace/directory")
        require(directory.getString("origin")==cloud && directory.getString("sign")==c.sign)
        require(directory.getBoolean("registered"))
        identities[root.channel]=directory.optString("registeredAs","")
        directory.optString("deviceName","").takeIf { it.isNotBlank() }?.let { phoneNames[root.channel]=it }
        workspaceNames[root.channel]=directory.optString("workspaceName","Command Bridge")
        try {
            post(root,c.packet("register"))
            val entries=directory.getJSONArray("entries")
            val nodes=List(entries.length()) { i->
                val item=entries.getJSONObject(i)
                val peer=item.getJSONObject("peer")
                require(item.getString("origin")==cloud && peer.getString("role")=="source")
                val node=Pin(item.getString("channel"),cloud,peer.getString("sign"),peer.getString("box"),
                    "both",item.optString("nodeName","").ifBlank { "Command Bridge" })
                ec(node.sign); ec(node.box)
                val endpoint=Client(node,c.signing,c.encryption)
                post(node,endpoint.packet("bind",Json().put("peer",node.sign)))
                owners[node.channel]=root
                node
            }
            workspaces[root.channel]=Pair(System.currentTimeMillis()+30000,nodes)
            return nodes
        } catch(_:Exception) { throw RelayUnavailable() }
    }
    fun client(p:Pin,create:Boolean=false):Client {
        val owner=owners[p.channel]
        if(owner!=null && !create && p.origin==cloud) {
            val c=client(owner)
            return Client(p,c.signing,c.encryption)
        }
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

const val authority="https://activation.jadaptive.com"
const val cloud="https://relay.jadaptive.cloud"
fun post(pin:Pin,packet:String):String? = httpPost(pin,packet,pin.origin+"/api/v2/secure-relay").optString("packet","").ifEmpty { null }

private fun httpPost(pin:Pin,packet:String,address:String):Json {
    val c=URL(address).openConnection() as HttpsURLConnection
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
        if (c.responseCode==403 && address==authority+"/api/v1/relay/workspace/directory") throw WorkspaceDenied()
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
        return response
    } finally { c.disconnect() }
}
