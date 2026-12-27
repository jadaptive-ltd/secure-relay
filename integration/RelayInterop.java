// SPDX-License-Identifier: GPL-3.0-only
import java.net.URI;
import java.net.http.*;
import java.util.concurrent.*;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** JDK 25 browser interoperability probe for the X-Wing draft wire format. */
class RelayInterop {
    static final HexFormat HEX = HexFormat.of();
    static final Base64.Encoder ENCODE = Base64.getUrlEncoder().withoutPadding();
    static final Base64.Decoder DECODE = Base64.getUrlDecoder();
    static final String SUITE = "X-Wing/HKDF-SHA256/AES-256-GCM";

    // Only parse the fixed, unescaped ASCII fields emitted by this test server.
    static String field(String json, String name) {
        var match = java.util.regex.Pattern.compile("\""+name+"\":\"([^\"]+)\"").matcher(json);
        if (!match.find()) throw new AssertionError("Missing " + name);
        return match.group(1);
    }

    static String post(HttpClient http, String url, String json, String invitation) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(url)).header("Content-Type","application/json")
            .POST(HttpRequest.BodyPublishers.ofString(json));
        if (invitation != null) request.header("Authorization","Bearer "+invitation);
        var response = http.send(request.build(),HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != (invitation == null ? 200 : 204))
            throw new AssertionError("Unexpected HTTP status " + response.statusCode());
        return response.body();
    }

    static class Inbox implements WebSocket.Listener {
        final BlockingQueue<String> messages = new LinkedBlockingQueue<>();
        final StringBuilder buffer = new StringBuilder();
        public CompletionStage<?> onText(WebSocket socket, CharSequence text, boolean last) {
            buffer.append(text);
            if (last) {
                messages.add(buffer.toString());
                buffer.setLength(0);
            }
            socket.request(1);
            return null;
        }
        String receive(String type) throws Exception {
            var json = messages.poll(35, TimeUnit.SECONDS);
            if (json == null || !field(json,"type").equals(type)) throw new AssertionError("Expected "+type);
            return json;
        }
    }

    public static void main(String[] args) throws Exception {
        var http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        var base = args[0]+"/api/v1/secure-relay/";
        String id = args[1];
        var identity = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var signer = java.security.Signature.getInstance("Ed25519");
        signer.initSign(identity.getPrivate());
        var key = ENCODE.encodeToString(identity.getPublic().getEncoded());
        signer.update(("jadaptive.secure-relay.enrol.v1\n"+id+"\n"+key).getBytes(StandardCharsets.US_ASCII));
        String start = "{\"instanceId\":\""+id+"\"";
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        post(http,base+"enrol",start+",\"publicKey\":\""+key+"\",\"proof\":\""+
            ENCODE.encodeToString(signer.sign())+"\"}",input.readLine());
        String proof = field(post(http,base+"challenge",start+"}",null),"challenge");
        signer.update(("jadaptive.secure-relay.proof.v1\n"+id+"\n"+proof).getBytes(StandardCharsets.US_ASCII));
        String ticket = field(post(http,base+"ticket",start+",\"challenge\":\""+proof+"\",\"signature\":\""+
            ENCODE.encodeToString(signer.sign())+"\"}",null),"ticket");
        var inbox = new Inbox();
        var socket = http.newWebSocketBuilder().header("Authorization","Relay "+ticket)
            .buildAsync(URI.create(base.replace("https:", "wss:")+"connect"),inbox).join();
        if (!field(inbox.receive("connected"),"instanceId").equals(id)) throw new AssertionError();
        var ml = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        var x = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        byte[] xPublic = suffix(x.getPublic().getEncoded(), 32);
        String publicKey = ENCODE.encodeToString(concat(suffix(ml.getPublic().getEncoded(), 1184), xPublic));
        var challenge = ENCODE.encodeToString(new java.security.SecureRandom().generateSeed(32));
        socket.sendText("""
            {"type":"share","id":"interop-test","ttl":60,"form":{"title":"Java verification",
            "description":"Synthetic fixture","challenge":"%s","publicKey":"%s",
            "fields":[{"type":"secret","id":"response","label":"Test input"}]}}
            """.formatted(challenge, publicKey),true).join();
        System.out.println(field(inbox.receive("shared"),"url"));
        var submission = inbox.receive("submission");
        if (!field(submission,"challenge").equals(challenge) || !field(submission,"suite").equals(SUITE)
                || !field(submission,"id").equals("interop-test")) throw new AssertionError();
        String encapsulation = field(submission,"kem");
        byte[] nonce = DECODE.decode(field(submission,"nonce"));
        byte[] ciphertext = DECODE.decode(field(submission,"ciphertext"));
        byte[] wire = DECODE.decode(encapsulation);
        if (wire.length != 1120 || nonce.length != 12) throw new IllegalArgumentException("Invalid lengths");
        byte[] ctX = suffix(wire, 32);
        var ephemeral = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(
            concat(HEX.parseHex("302a300506032b656e032100"), ctX)));
        var agreement = KeyAgreement.getInstance("X25519");
        agreement.init(x.getPrivate());
        agreement.doPhase(ephemeral, true);
        byte[] ssX = agreement.generateSecret();
        byte[] ssM = KEM.getInstance("ML-KEM").newDecapsulator(ml.getPrivate())
            .decapsulate(Arrays.copyOf(wire, 1088)).getEncoded();
        // draft-connolly-cfrg-xwing-kem-11 §5.3. Reuse the standardized combiner order.
        var hash = MessageDigest.getInstance("SHA3-256");
        hash.update(ssM);
        hash.update(ssX);
        hash.update(ctX);
        hash.update(xPublic);
        byte[] shared = hash.digest(HEX.parseHex("5c2e2f2f5e5c"));
        byte[] aad = ("[1,\"" + SUITE + "\",\"interop-test\",\"" + challenge + "\",\""
            + publicKey + "\",\"" + encapsulation + "\"]").getBytes(StandardCharsets.US_ASCII);
        byte[] salt = MessageDigest.getInstance("SHA-256").digest(aad);
        var hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = hmac.doFinal(shared);
        hmac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] aesKey = hmac.doFinal(concat("jadaptive.secure-relay.response.v1".getBytes(StandardCharsets.US_ASCII),
            new byte[] { 1 }));
        try {
            var aes = Cipher.getInstance("AES/GCM/NoPadding");
            aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, nonce));
            aes.updateAAD(aad);
            byte[] plaintext = aes.doFinal(ciphertext);
            try {
                if (!MessageDigest.isEqual(plaintext, "{\"response\":\"synthetic-check\"}".getBytes(StandardCharsets.US_ASCII))) {
                    throw new IllegalStateException("Incorrect decrypted fixture");
                }
            } finally { Arrays.fill(plaintext, (byte) 0); }
            socket.sendText("""
                {"type":"outcome","id":"interop-test","outcome":"complete","challenge":"%s"}
                """.formatted(challenge),true).join();
            socket.sendClose(1000,"done").join();
        } finally {
            for (byte[] value : new byte[][] { ssX, ssM, shared, prk, aesKey }) Arrays.fill(value, (byte) 0);
        }
    }

    static byte[] suffix(byte[] value, int length) {
        return Arrays.copyOfRange(value, value.length - length, value.length);
    }

    static byte[] concat(byte[] first, byte[] second) {
        byte[] value = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, value, first.length, second.length);
        return value;
    }
}
