# Prompt display

Keep the full plain text in the v1 form's `description` or the v2 encrypted object's `prompt`. A source can add an optional `display` array alongside it. The v2 JavaScript client accepts it as the fifth argument to `request(channel, kind, prompt, ttl, display)`. Both the text and the hints stay inside the encrypted v2 payload.

```js
const display = [
  {type: "warning-alert", text: "This command can read your input."},
  {type: "strong", label: "Destination", text: "coder@example.org:22"},
  {type: "command", label: "Command", text: "read -rs value"},
  {type: "text", label: "Line ending", text: "LF"},
  {type: "fingerprint", label: "SSH host key", text: "SHA256:example"},
  {type: "text", label: "Client description", text: "Enter a test word."}
]
const description = display.map(({label, text}) =>
  (label ? label + ": " : "") + text
).join("\n")
```

Use 1 to 24 rows. Each row needs a supported type and nonempty text. Optional labels must contain visible text, with at most 80 UTF-16 code units and no control or format characters. The joined result must exactly match the fallback, including whitespace. Existing message size limits apply to the complete request.

The alert types are `warning-alert`, `info-alert` and `error-alert`. Use `strong` for emphasis, `fingerprint` for a monospaced identifier, `command` for expandable shell text and `text` for ordinary prose. These rows are read-only. They do not change input fields or response handling.

Treat all strings as literal text. No HTML or Markdown is interpreted. Styling conveys no proof of origin. Keep self-reported client descriptions in a separate text row. Older senders may omit hints. Updated clients recognise the existing Command Bridge prompt layout and preserve ambiguous commands as plain text.
