// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import com.nimbusds.jose.*
import com.nimbusds.jose.crypto.*
import com.nimbusds.jose.jwk.Curve
import java.net.URI
import java.security.*
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

typealias Json = JSONObject
fun b64(data:ByteArray):String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)
fun decode(s:String):ByteArray = Base64.getUrlDecoder().decode(s)
fun hash(s:String) = b64(MessageDigest.getInstance("SHA-256").digest(s.toByteArray()))
fun nonce() = b64(ByteArray(32).also { SecureRandom().nextBytes(it) })
val identifier = Regex("[A-Za-z0-9_-]{43}")
fun ec(s:String):ECPublicKey {
    require(s.length==122)
    val k=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decode(s))) as ECPublicKey
    require(b64(k.encoded)==s && Curve.forECParameterSpec(k.params)==Curve.P_256)
    return k
}
fun verify(raw:String, op:String, now:Long=System.currentTimeMillis()):Json {
    require(raw.length<=15000)
    val j=JWSObject.parse(raw)
    val p=Json(j.payload.toString())
    val pub=p.getString("sign")
    require(j.header.algorithm==JWSAlgorithm.ES256 && j.header.type.toString()=="sr2+jws" &&
        j.header.includedParams==setOf("alg","typ") && j.verify(ECDSAVerifier(ec(pub))))
    ec(p.getString("box"))
    val uri=URI(p.getString("origin"))
    require(uri.scheme=="https" && uri.host!=null && uri.userInfo==null && uri.rawPath=="" &&
        uri.rawQuery==null && uri.rawFragment==null && p.getString("box")!=pub)
    require(p.get("v")==2 && p.getString("role")=="source" && p.getString("op")==op &&
        identifier.matches(p.getString("id")) && p.getLong("exp") in (now+1)..(now+300000))
    return p
}
data class Pin(val channel:String,val origin:String,val sign:String,val box:String,val grant:String,val name:String,val tlsLeaf:String="") {
    fun json() = Json().put("channel",channel).put("origin",origin).put("sign",sign).put("box",box)
        .put("grant",grant).put("name",name).put("tlsLeaf",tlsLeaf)
    fun check(p:Json) {
        require(p.getString("channel")==channel && p.getString("origin")==origin &&
            p.getString("sign")==sign && p.getString("box")==box)
    }
    companion object {
        fun read(p:Json)=Pin(p.getString("channel"),p.getString("origin"),p.getString("sign"),
            p.getString("box"),p.getString("grant"),p.getString("name"),p.optString("tlsLeaf",""))
    }
}
class Offer(qr:String, now:Long=System.currentTimeMillis()) {
    private val parts=qr.split(":")
    private val raw=parts[1]
    val ticket=parts[2]
    private val secret=parts[3]
    val digest=hash(raw)
    private val p=verify(raw,"offer",now)
    val exp=p.getLong("exp")
    val pin=Pin(p.getString("id"),p.getString("origin"),p.getString("sign"),p.getString("box"),p.getString("grant"),"",p.optString("tlsLeaf",""))
    init {
        if (p.has("tlsLeaf")) {
            require(p.get("tlsLeaf") is String && pin.tlsLeaf.isNotEmpty())
            val der=decode(pin.tlsLeaf)
            require(der.size<=900 && b64(der)==pin.tlsLeaf)
        }
        require(parts.size==4 && parts.first()=="sr2" && identifier.matches(ticket) &&
            identifier.matches(secret) && hash(ticket)==p.getString("commit") &&
            pin.grant in listOf("approval","input","both"))
    }
    fun proof(sign:String,box:String,id:String):String {
        val mac=Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(decode(secret),"HmacSHA256"))
        return b64(mac.doFinal(listOf("sr2",digest,"recipient",sign,box,id).joinToString("\n").toByteArray()))
    }
}
class Task(val pin:Pin,val id:String,val kind:String,val prompt:String,val exp:Long)
class Client(val pin:Pin,val signing:KeyPair,val encryption:KeyPair) {
    val sign=b64(signing.public.encoded)
    val box=b64(encryption.public.encoded)
    fun packet(op:String,extra:Json=Json()):String {
        val p=Json().put("v",2).put("origin",pin.origin).put("role","recipient").put("op",op)
            .put("id",nonce()).put("exp",System.currentTimeMillis()+60000).put("channel",pin.channel)
            .put("sign",sign).put("box",box)
        extra.keys().forEach { p.put(it,extra.get(it)) }
        val j=JWSObject(JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType("sr2+jws")).build(),Payload(p.toString()))
        j.sign(ECDSASigner(signing.private,Curve.P_256))
        return j.serialize()
    }
    fun claim(o:Offer):String {
        require(o.exp>System.currentTimeMillis())
        val id=nonce()
        return packet("claim",Json().put("id",id).put("exp",o.exp).put("ticket",o.ticket)
            .put("offerHash",o.digest).put("proof",o.proof(sign,box,id)))
    }
    fun confirm(raw:String,claim:String,expires:Long) {
        val p=verify(raw,"confirm")
        pin.check(p)
        require(p.getLong("exp")==expires && p.getString("claimHash")==hash(claim))
    }
    fun open(raw:String,now:Long=System.currentTimeMillis()):Task {
        val p=verify(raw,"request",now)
        pin.check(p)
        val kind=p.getString("kind")
        require(kind in listOf("input","approval") && (pin.grant=="both" || pin.grant==kind))
        val j=JWEObject.parse(p.getString("data"))
        require(j.header.algorithm==JWEAlgorithm.ECDH_ES && j.header.encryptionMethod==EncryptionMethod.A256GCM &&
            j.header.compressionAlgorithm==null)
        j.decrypt(ECDHDecrypter(encryption.private,emptySet(),Curve.P_256))
        return Task(pin,p.getString("id"),kind,Json(j.payload.toString()).getString("prompt"),p.getLong("exp"))
    }
    fun answer(t:Task,value:Any?,now:Long=System.currentTimeMillis()):String {
        require(t.pin==pin && t.exp>now &&
            (value==null || if(t.kind=="input") value is String else value is Boolean))
        val j=JWEObject(JWEHeader.Builder(JWEAlgorithm.ECDH_ES,EncryptionMethod.A256GCM).build(),
            Payload(Json().put("value",value?:Json.NULL).toString()))
        j.encrypt(ECDHEncrypter(ec(pin.box)))
        return packet("respond",Json().put("data",j.serialize()).put("exp",t.exp).put("request",t.id))
    }
}
