// SPDX-License-Identifier: Apache-2.0
package example;

import com.jadaptive.mcp.InteractionProvider;
import com.jadaptive.relay.RelaySource;
import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.*;

/** Dedicated single-user process only. No automatic fallback or persistence of answers. */
public final class RelayProvider implements InteractionProvider {
    public String name() { return "secure-relay-v2"; }
    public String userInstruction(String id) { return "Respond on the paired Secure Relay device."; }

    public AutoCloseable start(Requests requests) throws IOException {
        try {
            var source = PairSource.source();
            var channel = PairSource.channel();
            var worker = Executors.newSingleThreadScheduledExecutor();
            worker.scheduleWithFixedDelay(() -> {
                for (var c : requests.pending()) {
                    if (Thread.currentThread().isInterrupted()) break;
                    try { handle(source,channel,requests,c); }
                    catch (Exception failure) {
                        if (current(requests,c)) requests.cancel(c.requestId());
                        if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
                    }
                }
            },0,1,TimeUnit.SECONDS);
            return () -> worker.shutdownNow();
        } catch (Exception e) {
            throw new IOException("Cannot open paired source state",e);
        }
    }
    static boolean current(Requests requests,Challenge c) {
        return Instant.now().isBefore(c.expiresAt()) && requests.find(c.requestId())
            .filter(x -> c.challengeId().equals(x.challengeId())).isPresent();
    }
    static void handle(RelaySource source,RelaySource.Channel channel,Requests requests,Challenge c)
            throws Exception {
        if (!current(requests,c)) return;
        boolean approval = c.method().equals("command-approval") && c.fields().size()==2;
        boolean input = c.fields().size()==1 && c.fields().get(0).masked() &&
            (c.input()==null || c.input().links().isEmpty());
        if (!approval && !input) {
            requests.cancel(c.requestId());
            return;
        }
        String context = c.method()+" for "+c.username()+"@"+c.host()+":"+c.port()+
            "\nHost fingerprint: "+c.hostFingerprint()+"\n"+c.fields().get(0).label();
        if (c.input()!=null) context+="\n"+c.input().title()+"\n"+c.input().description()+"\n"+c.input().command();
        var request = approval ? source.approval(channel,context+"\nAllow once only?")
                               : source.input(channel,context);
        boolean received = false;
        try {
            while (current(requests,c)) {
                Thread.sleep(2000);
                var result = source.result(request);
                if (result.isEmpty()) continue;
                received = true;
                if (!current(requests,c)) return;
                var answer = result.get();
                if (answer.cancelled()) {
                    requests.cancel(c.requestId());
                    return;
                }
                var values = approval
                    ? Map.of(c.fields().get(0).id(),answer.approved() ? "once" : "reject",
                             c.fields().get(1).id(),"")
                    : Map.of(c.fields().get(0).id(),answer.input());
                if (!requests.respond(c.requestId(),c.challengeId(),values,Retention.ONCE) && current(requests,c))
                    requests.cancel(c.requestId());
                return;
            }
        } finally {
            if (!received) source.cancel(request);
        }
    }
}
