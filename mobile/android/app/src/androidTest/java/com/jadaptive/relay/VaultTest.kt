// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import androidx.test.platform.app.InstrumentationRegistry
import com.nimbusds.jose.*
import com.nimbusds.jose.crypto.*
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import org.junit.Test

class VaultTest {
    @Test fun privateTlsIsScopedToThePairingAndHost() {
        val leaf=okhttp3.tls.HeldCertificate.Builder().commonName("127.0.0.1")
            .addSubjectAlternativeName("127.0.0.1").build()
        val tls=okhttp3.tls.HandshakeCertificates.Builder().heldCertificate(leaf).build()
        val server=okhttp3.mockwebserver.MockWebServer()
        server.useHttps(tls.sslSocketFactory(),false)
        server.start(java.net.InetAddress.getByName("127.0.0.1"),0)
        try {
            val pin=Pin(nonce(),"https://127.0.0.1:"+server.port,"","","both","Test",b64(leaf.certificate.encoded))
            repeat(3) { server.enqueue(okhttp3.mockwebserver.MockResponse().setBody("{}")) }
            check(post(pin,"fixture")==null)
            check(runCatching { post(pin.copy(tlsLeaf=""),"fixture") }.isFailure)
            check(runCatching { post(pin.copy(origin="https://localhost:"+server.port),"fixture") }.isFailure)
            check(server.requestCount==1)
        } finally { server.shutdown() }
    }

    @Test fun platformKeysAndReplay() {
        val ctx=InstrumentationRegistry.getInstrumentation().targetContext
        val keys=KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val s=keys.generateKeyPair()
        val pin=Pin(nonce(),"https://relay.example.org",b64(s.public.encoded),
            b64(keys.generateKeyPair().public.encoded),"input","Test")
        val other=pin.copy(origin="https://second.example.org")
        val vault=Vault(ctx)
        try {
            val c=vault.client(pin,true)
            val b=vault.client(other,true)
            check(c.sign!=b.sign && c.box!=b.box)
            check(c.signing.private.encoded==null && c.encryption.private.encoded==null)
            val reloaded=Vault(ctx).client(pin)
            check(reloaded.sign==c.sign && reloaded.box==c.box)
            check(JWSObject.parse(reloaded.packet("poll")).verify(ECDSAVerifier(ec(c.sign))))
            val j=JWEObject(JWEHeader(JWEAlgorithm.ECDH_ES,EncryptionMethod.A256GCM),
                Payload(Json().put("prompt","Test").toString()))
            j.encrypt(ECDHEncrypter(ec(c.box)))
            val p=pin.json().put("v",2).put("op","request").put("id",nonce()).put("kind","input")
                .put("role","source").put("exp",System.currentTimeMillis()+60000).put("data",j.serialize())
            val raw=JWSObject(JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType("sr2+jws")).build(),
                Payload(p.toString()))
            raw.sign(ECDSASigner(s.private,com.nimbusds.jose.jwk.Curve.P_256))
            val t=reloaded.open(raw.serialize())
            check(t.prompt=="Test" && vault.available(t) && Vault(ctx).available(t))
            check(vault.available(t,true) && !Vault(ctx).available(t))
            vault.forget(pin)
            check(runCatching{vault.client(pin)}.isFailure && vault.client(other).sign==b.sign)
        } finally {
            vault.forget(pin)
            vault.forget(other)
        }
    }
}
