// SPDX-License-Identifier: Apache-2.0
package example;

import com.jadaptive.relay.RelaySource;
import com.nimbusds.jose.jwk.ECKey;
import java.awt.image.BufferedImage;
import java.io.*;
import java.net.URI;
import java.nio.file.*;
import java.util.*;
import javax.imageio.ImageIO;

/** Unix example. Use a new private directory outside the project. */
public final class PairSource {
    static Path file(String name) {
        return Path.of(Objects.requireNonNull(System.getenv("RELAY_STATE")),name);
    }
    static RelaySource source() throws Exception {
        var identity = new RelaySource.Identity(ECKey.parse(Files.readString(file("sign.jwk"))),
            ECKey.parse(Files.readString(file("box.jwk"))));
        return new RelaySource(URI.create(System.getenv("RELAY_ORIGIN")),identity);
    }
    static RelaySource.Channel channel() throws IOException {
        var lines = Files.readAllLines(file("channel"));
        return new RelaySource.Channel(lines.get(0),new RelaySource.Peer(lines.get(1),lines.get(2)),
            lines.get(3),new RelaySource.Peer(lines.get(4),lines.get(5)),RelaySource.Grant.valueOf(lines.get(6)));
    }
    public static void main(String[] args) throws Exception {
        var console = Objects.requireNonNull(System.console(),"Interactive console required");
        if (!Files.exists(file("sign.jwk"))) {
            var keys = RelaySource.Identity.generate();
            Files.writeString(file("sign.jwk"),keys.signing().toJSONString(),StandardOpenOption.CREATE_NEW);
            Files.writeString(file("box.jwk"),keys.encryption().toJSONString(),StandardOpenOption.CREATE_NEW);
        }
        if (Files.exists(file("channel"))) throw new IOException("Already paired");
        var source = source();
        char[] invite = console.readPassword("Source invitation (blank if already enrolled): ");
        try {
            if (invite.length>0) source.register(new String(invite));
        } finally { Arrays.fill(invite,'\0'); }
        var offer = source.offer(RelaySource.Grant.both);
        var matrix = offer.qr(768);
        var image = new BufferedImage(matrix.getWidth(),matrix.getHeight(),BufferedImage.TYPE_BYTE_BINARY);
        for (int y=0;y<matrix.getHeight();y++)
            for (int x=0;x<matrix.getWidth();x++) image.setRGB(x,y,matrix.get(x,y)?0:0xffffff);
        Path png = file("pair.png");
        try (var out=Files.newOutputStream(png,StandardOpenOption.CREATE_NEW)) {
            ImageIO.write(image,"png",out);
        }
        try {
            console.readLine("Scan %s privately. Press Enter after recipient consent. ",png);
            var channel = source.confirm(offer,peer -> "yes".equals(console.readLine(
                "Recipient signing key %s%nCompare on the device. Grant approvals and input? Type yes: ",peer.sign())));
            Files.write(file("channel"),List.of(channel.origin(),channel.owner().sign(),channel.owner().box(),
                channel.id(),channel.recipient().sign(),channel.recipient().box(),channel.grant().name()),
                StandardOpenOption.CREATE_NEW);
        } finally { Files.deleteIfExists(png); }
    }
}
