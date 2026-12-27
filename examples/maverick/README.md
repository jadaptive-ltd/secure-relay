# Maverick SSH MCP example

For the integrated provider with new and changed SSH host key verification, see the [Maverick SSH MCP integration](https://github.com/jadaptive-ltd/maverick-ssh-mcp/blob/44c5b1f/docs/SECURE-RELAY.md). The standalone Java files here illustrate the earlier ServiceLoader interface.

This is a Java 21 ServiceLoader provider for the InteractionProvider interface checked against Maverick SSH MCP commit 00fb15f. It is an example for one trusted operator per MCP process. Never share the same channel across independent users or workspaces. There is no stock secure-relay-v2 provider in that MCP release.

The provider handles command approvals with the once or reject action, and a single masked field with no external links. It uses ONCE retention. Unsupported challenges, including host-key decisions, multiple fields and link-based prompts, are cancelled. Verify and provision host keys independently before use. The provider deliberately has no fallback. Verify the complete destination and operation before approval.

## Build

From the relay checkout on a Unix system, point MCP_API at compiled Maverick SSH MCP classes or a compatible JAR. Use absolute paths. Keep the private state under a separate restricted account or directory unavailable to the agent.

```sh
mvn -f sdk-java/pom.xml package dependency:build-classpath -Dmdep.outputFile=target/cp
SDK="$PWD/sdk-java/target/secure-relay-client-0.2.0-SNAPSHOT.jar:$(cat sdk-java/target/cp)"
OUT="$PWD/sdk-java/target/provider"
mkdir -p "$OUT"
javac --release 21 -cp "$MCP_API:$SDK" -d "$OUT" examples/maverick/*.java
jar cf "$OUT.jar" -C "$OUT" . -C examples/maverick META-INF
```

## Configure

Follow [bootstrap](../../docs/pairing.md) and use the exact control origin, without a trailing slash. The JVM must trust the relay certificate. Use a new private state directory. The example stores unencrypted JWKs under OS access controls. Use a keystore for a production integration.

```sh
umask 077
export RELAY_STATE="$HOME/.secure-relay-mcp"
export RELAY_ORIGIN=https://control.example.org:8443
mkdir -m 700 "$RELAY_STATE"
java -cp "$OUT.jar:$SDK" example.PairSource
```

Supply the invitation at the hidden prompt. The source generates pair.png in the private directory. Close source registration from the administrator session. Use the Node recipient flow to scan the QR privately, check both public identities and confirm on both sides within two minutes. The file is removed after confirmation. Remove any leftover image after an interrupted session. The [native apps](../../mobile/README.md) can also claim this offer on a relay using a trusted certificate.

Set the following in the MCP service environment, along with the same RELAY_STATE and RELAY_ORIGIN. Include the provider JAR and SDK dependencies on the runtime classpath. MCP_CLASSPATH must include the server and its normal dependencies. Use a classpath launch because java -jar ignores additional classpath entries.

```sh
export MAVERICK_AUTH_INTERACTION_PROVIDER=secure-relay-v2
java -cp "$OUT.jar:$SDK:$MCP_CLASSPATH" com.jadaptive.mcp.MaverickMcpApplication
```

Preserve the existing transport arguments and MCP access policy. For embedded applications pass a RelayProvider to McpRuntime.enableLocalAuthentication. Test first against an isolated account. The adapter polls one challenge at a time. No prompt or response belongs in an assistant message.
