// SPDX-License-Identifier: Apache-2.0
package com.jadaptive.relay;

import java.io.*;
import java.net.URI;
import com.google.zxing.qrcode.decoder.Decoder;

/** Scripted test peer. Consent is simulated only for the disposable loopback fixture. */
public final class Interop {
    static void expect(boolean value) { if (!value) throw new AssertionError(); }

    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        var source = new RelaySource(URI.create(args[0]),RelaySource.Identity.generate());
        source.register(input.readLine());
        var offer = source.offer(RelaySource.Grant.both);
        var qr = offer.qr(1);
        var bounds = qr.getEnclosingRectangle();
        var modules = new boolean[bounds[3]][bounds[2]];
        for (int y=0;y<bounds[3];y++)
            for (int x=0;x<bounds[2];x++) modules[y][x]=qr.get(x+bounds[0],y+bounds[1]);
        String decoded = new Decoder().decode(modules).getText();
        expect(decoded.equals(offer.payload()));
        System.out.println(decoded);
        String expected = input.readLine();
        var channel = source.confirm(offer,peer -> peer.sign().equals(expected));
        var approval = source.approval(channel,"Restart test service?");
        System.out.println("approval");
        input.readLine();
        expect(source.result(approval).orElseThrow().approved());
        try {
            source.result(approval);
            throw new AssertionError("duplicate delivery");
        } catch (IllegalStateException ok) { }
        var secret = source.input(channel,"Verification code");
        System.out.println("input");
        input.readLine();
        expect("synthetic".equals(source.result(secret).orElseThrow().input()));
        var review = source.form(channel,"Review command",RelayForms.commandReview());
        System.out.println("review");
        input.readLine();
        expect("block_node".equals(source.result(review).orElseThrow().decision()));
        var schema = RelayForms.wizard(java.util.List.of(java.util.Map.of("id","page","title","Question",
            "fields",java.util.List.of(java.util.Map.of("type","text","id","name","label","Name")),
            "actions",java.util.List.of(RelayForms.action("submit","finish","Finish")))));
        var form = source.form(channel,"Example",schema);
        System.out.println("form");
        input.readLine();
        expect(source.result(form).orElseThrow().form().equals(java.util.Map.of("action","finish",
            "values",java.util.Map.of("name","sample"))));
        var pending = source.input(channel,"Withdraw this");
        source.cancel(pending);
        System.out.println("cancelled");
        input.readLine();
        source.revoke(channel);
        System.out.println("revoked");
    }
}
