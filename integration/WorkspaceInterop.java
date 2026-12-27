// SPDX-License-Identifier: Apache-2.0
import com.jadaptive.relay.RelaySource;
import java.net.URI;
import java.io.BufferedReader;
import java.io.InputStreamReader;

public class WorkspaceInterop {
    public static void main(String[] args) throws Exception {
        var source = new RelaySource(URI.create(args[0]),RelaySource.Identity.generate());
        var peer = new RelaySource.Peer(args[1],args[2]);
        System.out.println(source.publicKeys().sign()+" "+source.publicKeys().box());
        var reader = new BufferedReader(new InputStreamReader(System.in));
        var id = reader.readLine();
        source.registerManaged();
        var channel = source.bind(id,peer);
        for (boolean approval : new boolean[]{true,false}) {
            var request = approval ? source.approval(channel,"Approve fixture") : source.input(channel,"Test input");
            System.out.println("ready");
            reader.readLine();
            var answer = source.result(request).orElseThrow();
            if (approval ? !answer.approved() : !"fixture".equals(answer.input())) throw new AssertionError();
        }
    }
}
