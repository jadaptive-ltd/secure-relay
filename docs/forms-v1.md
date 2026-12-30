# Secure Relay forms and wizards v1

A sender describes a single interaction as JSON. The recipient renders each eligible page locally, validates input and encrypts one final answer to the sender. A one-page form is a wizard with one page. A wizard is independent of server-driven retries, polling and push delivery. Changing page never contacts the source or extends the deadline.

The terms MUST, SHOULD and MAY express requirements on implementations. [Certificate details](../examples/certificate.json) is a complete executable example. It asks for an optional alternative hostname, skips the second page when unchecked and reviews the included names before Finish. It does not run OpenSSL or send a private key.

## Wire contract

Use UTF-8 JSON and unique object keys. In the following grammar, a question mark marks an optional property. Reject unknown properties, schema versions, presets, control types, invalid references and malformed values. Never run code, HTML, remote validation, URLs or sender-defined regular expressions from a schema. Text is literal. Do not silently render a different kind of request on failure.

* [Browser protocol](protocol-v1.md) puts the document in `form.wizard` alongside the usual title, description, challenge, public key and optional display. Use empty `fields` and `actions` arrays. The relay can see this schema. Keep confidential data out of titles, defaults, instructions, labels and options. The encrypted plaintext for a generic answer is the result object below. Command decisions use `{"action":"block_node"}` for example. Cancellation uses `{"cancel":true}`.
* [Paired protocol](protocol-v2.md) encrypts `{"prompt":"Certificate details","wizard":DOCUMENT}` with optional display inside the existing request. Use kind `input` for generic forms and `approval` only for the command preset. Check the channel grant. Encrypt the result under `value` in the response. Use the decision string itself for the preset and JSON null for cancellation.
* Preserve the transport's key binding, origin, request ID, deadline, one-use challenge or packet identity, anti-replay and size limits. Navigation cannot renew the request. Command review lasts at most five minutes. Discard drafts on termination and expiry. A cancellation conveys no field values. A timeout, invalid form, denied device check, disconnected session or missing answer cannot grant permission.
* A generic result is exactly `{"action":"finish","values":{"cn":"example.org","san":"www.example.org"}}`. The action is the chosen submit ID. Values are strings keyed by active input ID. Encode the inner result in at most 6000 UTF-8 bytes of compact JSON. Transport limits still apply to the entire request and reply. Keep schemas small enough to fit after encryption.

## Grammar and limits

Lengths below count UTF-16 code units. Labels, titles and instructional text must contain a non-whitespace character. IDs match `^[a-z][a-z0-9_-]{0,31}$`. Treat keys as data, never as object paths. Use exact, case-sensitive string equality without trimming, normalisation or coercion.

| Object | Properties and meaning |
|---|---|
| Document | `schema` is exactly `secure-relay/form/1`. Supply `pages` with 1 to 12 pages, or the sole preset `preset: "command-review"`. Never combine them. |
| Page | `id` unique across pages, `title` up to 100, `visibleWhen?`, ordered `fields` array, ordered `actions` array of 1 to 10 actions. At most 48 fields including display elements across the whole document. |
| Condition | `{"field":"extra","equals":"true"}` or `{"field":"$decision","equals":"save_block"}`. Only earlier non-password inputs or an earlier page's Next action variable are available. One equality per predicate. Missing variables never match. Omission means always visible or enabled. |
| Input | `type`, globally unique `id`, `label` up to 256, `default?`, `options?`, `submit?`, `section?`, `visibleWhen?`, `enabledWhen?`, `requiredWhen?`, `validation?`. Conditions can refer to earlier fields on the same page. |
| Static display | `type` is `note`, `warning` or `command`. Supply `text` up to 2048 and optional `visibleWhen`. Display commands literally, with line breaks. |
| Summary | `type: "summary"`, `fields` array of at most 48 earlier non-password input IDs, optional `visibleWhen`. Show only active answers and use option labels when available. |
| Action | `id` unique within this page, `type`, `label` up to 100, optional boolean `danger` for emphasis, optional `section`, `visibleWhen`, `enabledWhen`. Actions may use any non-password field already defined. |

An input or action with a `section` string of up to 100 characters belongs to an initially collapsed disclosure with that label. Equal labels on one page share a disclosure. Collapsing is visual only. Use conditions to exclude fields. Reveal the containing section when reporting an error.

## Input model

All input values and defaults are strings up to 512 units. A missing default starts empty except a checkbox starts at `"false"`. A password never accepts a default or appears in a summary or predicate. Use `submit:false` for local switches and repeated confirmation fields. Other active inputs, including optional empty strings, are included by default.

| Type | Semantics |
|---|---|
| text, textarea, password | Single line, multiline or masked input. Passwords are still submitted unless explicitly excluded. |
| checkbox | Exactly `"true"` or `"false"`. A required box must be checked. |
| radio, select | Require 1 to 32 options with distinct nonblank string `value` up to 100 and `label` up to 256. A default must be an option value. No implicit first selection. Only these types have options. |
| number | Decimal string with optional leading minus, 1 to 15 integer digits and optional point followed by 1 to 15 digits. No exponent or separators. |
| date | Valid calendar date in YYYY-MM-DD form. |
| email | Non-empty local and domain components separated by one @ with a dot inside the domain and no whitespace. |

Validation is optional on every input. The intrinsic type rules apply whenever a value is present. Empty optional values skip other checks. Required values cannot be whitespace only. All supplied checks must pass.

| Validation key | Constraint |
|---|---|
| required | Boolean, default false. A matching input-level `requiredWhen` also requires the value. |
| minLength, maxLength | Inclusive integers 0 through 512. |
| min, max | Inclusive finite numeric bounds on number inputs, compared as JavaScript numbers. |
| allowed | Up to 32 permitted strings. |
| matchesField | Equality to an earlier input of the same type. For confirmation use a required second password with `submit:false`. |
| format | Additional check named email, date, number, hostname or ipv4. Hostnames use 1 to 63 ASCII letters, digits or hyphens per label, no leading or trailing hyphen, maximum 253 total, no trailing dot. IPv4 uses four decimal octets without leading zeros. |
| message | Optional nonblank replacement error up to 256. Never echo a password. |

## State transitions

1. Start with the first page. Its predicate must be absent because nothing is defined yet. Initialise active fields in order. On every edit recompute predicates in declaration order. Hidden or disabled inputs lose their values immediately, including dependent fields. Reactivation restores their defaults. Never validate or return inactive controls.
2. Reject clicks on unavailable actions. For `next` and `submit`, validate active fields on the visited path in order. On failure remain on the page, show the first error and focus its field. Provide a reachable exit for every path.
3. On `next`, assign the action ID to the local variable named `$` plus the current page ID. Visit the first subsequent page with no condition or a matching condition. Skip other pages. If none match, undo the assignment, show an error and stay on the current page. Use an explicit submit button on every terminal path.
4. On `back`, return to the previous visited page, retaining its edits and erasing the abandoned page's answers and the previous routing choice. Only offer Back after the first page. On `reset`, erase the entire path and restart. Neither validates or submits.
5. On `cancel`, abandon the draft and send cancellation only. On `submit`, finish immediately even if further pages exist. Return only the selected action and included active inputs. Route markers, skipped pages, display fields and local switches never appear in values. A sender MUST independently validate the authorised action, allowed path, fields, constraints and current policy. Client validation is a usability feature. Do not substitute user strings into shell command text.

## Command review profile

```json
{"schema":"secure-relay/form/1","preset":"command-review"}
```

The sender supplies authenticated context separately, including the exact command and destination. The recipient expands the fixed [review schema](../src/forms/engine.cjs) locally. Senders cannot override its actions, scopes or labels. Only this preset may resolve a command. A generic form with an action called allow has no such authority.

| User choice | Local route | Final decision |
|---|---|---|
| Approve once | Submit immediately | allow |
| Block once | Submit immediately | block |
| Permanent rule options → Always approve | $decision equals save_allow | allow_ssh_account, allow_node or allow_global |
| Permanent rule options → Always block | $decision equals save_block | block_ssh_account, block_node or block_global |

The disclosure never authorises anything. Each permanent path opens a separate confirmation page in the same interaction. No scope is preselected. Choose this SSH account, this MCP Gateway, or every gateway in this workspace. Workspace scope reveals an additional warning. Back discards scope. The final button explicitly confirms permanent approval or permanent block. The mobile apps require biometric confirmation for approval, form submission and changes to policy including permanent blocks. A one-time block or cancellation can be sent without that check.

The source binds a decision to the original pending command and session, checks that both remain valid, records the execution decision and, only for a matching scoped decision, separately requests a persistent rule. A rule applies to the same command within that scope until removed, subject to enforced policy. The two records are separate operations. If the rule request fails, an execution review may already have been recorded. Do not run the command on failure. Never execute on block.

## MCP testing profile

Maverick SSH MCP and Command Bridge Node expose `secure_relay_form`. It needs an active Secure Relay provider and no SSH connection. Pass a non-secret `title` (1–100 characters) plus a `wizard` containing this document, up to 5000 bytes of compact UTF-8 JSON. Use the [certificate example](../examples/certificate.json) as the wizard value.

The caller presents the interactionUrl or pairing instructions and polls `ssh_operation_status` with the returned operationId and pollAfterSeconds. The original caller can withdraw with `ssh_operation_cancel`. A completed operation returns the generic result in `result`.

**The requesting AI receives submitted answers.** Do not ask for secrets. This profile rejects password fields and command review presets. The source validates the returned IDs, values and observable conditions. It cannot reconstruct local switches or action variables that never left the renderer. No field, label or submit ID grants command or policy authority.

The Java form overload accepts an absolute deadline in Unix milliseconds. It can shorten the default five minutes. For a repeatable test against a disposable relay, follow the Maverick SSH MCP instructions in docs/SECURE-RELAY.md.

## SDK usage and conformance

Use the [Java SDK](../sdk-java/) from this checkout with an established RelaySource and channel.

```java
var wizard = RelayForms.wizard(java.util.List.of(java.util.Map.of(
    "id", "subject", "title", "Certificate",
    "fields", java.util.List.of(java.util.Map.of("type","text","id","cn","label","Common name",
        "validation", java.util.Map.of("required",true,"format","hostname"))),
    "actions", java.util.List.of(RelayForms.action("submit","finish","Finish")))));
var pending = source.form(channel, "Certificate details", wizard);
var answer = source.result(pending); // Optional.empty() while pending
if (answer.isPresent() && !answer.get().cancelled()) {
    var result = answer.get().form(); // Validate against the original request before use
}
```

For command review pass `RelayForms.commandReview()` and read `answer.get().decision()`. For browser shares merge `RelayForms.browser(wizard)` into the ordinary form. Java builders check the envelope. Use the shared engine to check the complete definition.

With a paired [Node endpoint](../src/v2/client.js) in the repository root, an application can send the complete example as follows.

```js
const wizard = require('./examples/certificate.json')
const id = await source.form(channel, 'Certificate details', wizard)
const reply = await source.result(channel, id) // null while pending, {value:null} on cancel
```

The recipient uses `poll(channel)`, checks `request.wizard` and calls `respond(channel,request.id,value)` only on completion. For browser requests spread `wizardForm(wizard)` from [client.mjs](../src/secureRelay/client.mjs) into the share form. The Apache-2.0 engine exports SCHEMA, compile, session, when, action and review. A session exposes current(), matches(condition), active(item), change(id,string), act(actionId), data and fields. An action returns an empty object on navigation, an error with optional field ID on failure, or a result including null for cancellation. Close the instance on completion. Never log session data or confidential replies.

The browser and both apps run the same local [renderer](../src/forms/render.cjs). Mobile bundles contain only packaged code, with script and network access restricted by the host and content security policy. Regenerate with `node src/forms/bundle.cjs`. Check with `node src/forms/bundle.cjs --check`. Run `npm test`, `npm run integration` with Playwright browsers installed, and `npm run paired` with Java, Maven and Docker. The [engine tests](../test/forms.test.js), [browser tests](../integration/browser.cjs) and [paired tests](../integration/paired.cjs) serve as conformance examples.
