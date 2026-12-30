// SPDX-License-Identifier: GPL-3.0-only
package com.jadaptive.relay

import org.junit.Test
import org.junit.Assert.*
import java.io.File
import java.security.*
import java.security.spec.PKCS8EncodedKeySpec

class WireTest {
    @Test fun signedFixture() {
        val f=Json(File("../build/fixture.json").readText())
        val now=f.getLong("now")
        val offer=Offer(f.getString("qr"),now)
        fun pair(k:String)=KeyPair(ec(f.getJSONObject("peer").getString(k)),
            KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(decode(f.getString(k)))))
        val c=Client(offer.pin,pair("sign"),pair("box"))
        assertEquals(f.getString("proof"),offer.proof(c.sign,c.box,f.getString("id")))
        val raw=f.getString("request")
        val task=c.open(raw,now)
        assertEquals("Enter the test code",task.prompt)
        assertEquals("info-alert",task.rows.single().type)
        val legacy="Secure command input required\nSECURITY WARNING: Test\n\nDestination: test@host:22\nCommand: echo first\necho next\nLine ending: LF\nSSH host key: SHA256:demo\n\nClient description: Command: <b>fake</b>"
        val ambiguous=legacy+"\nLine ending: CRLF\nSSH host key: SHA256:another"
        assertEquals(ambiguous,details(ambiguous).single().text)
        val rows=details(legacy)
        assertEquals(listOf("strong","warning-alert","strong","command","text","fingerprint","text"),rows.map{it.type})
        assertEquals("echo first\necho next",rows[3].text)
        assertEquals("Command: <b>fake</b>",rows.last().text)
        assertEquals("Original",details("Original",Json("""{"display":[{"type":"strong","text":"Replacement"}]}""")).single().text)
        assertTrue(runCatching{c.open(raw,now+60001)}.isFailure)
        assertTrue(runCatching{c.open(raw+"x",now)}.isFailure)
        val review=Task(task.pin,task.id,"approval",task.prompt,task.exp,
            wizard=Json().put("schema","secure-relay/form/1").put("preset","command-review"))
        for(choice in listOf("block","allow","block_ssh_account","allow_global","block_node"))c.answer(review,choice,now)
        for(choice in listOf("allow_save","global",true,"block_invalid"))
            assertTrue(runCatching{c.answer(review,choice,now)}.isFailure)
        val wrong=Client(offer.pin.copy(origin="https://other.example.org"),c.signing,c.encryption)
        assertTrue(runCatching{wrong.open(raw,now)}.isFailure)
        File("../build/reply").writeText(c.answer(task,"fixture answer",now))
    }
}
