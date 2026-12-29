/*! SPDX-License-Identifier: GPL-3.0-only */
import {checkedDisplay} from "./display.cjs";

// Legacy JCB messages have a fixed header. Never parse rows from the client suffix.
export function legacy(text) {
  // Ambiguous legacy boundaries must never shorten the displayed command.
  if (text.split("\nLine ending: ",3).length>2) return [{type:"text",text}];
  const input = /^(SECURITY WARNING: [^\n]+)\n\nDestination: ([^\n]+)\nCommand: ([\s\S]+?)\nLine ending: (LF|CR|CRLF|NONE)\nSSH host key: ([^\n]+)(?:\n\nClient description: ([\s\S]+))?$/.exec(text);
  if (input) return [
    {type:"warning-alert",text:input[1]},
    {type:"strong",label:"Destination",text:input[2]},
    {type:"command",label:"Command",text:input[3]},
    {type:"text",label:"Line ending",text:input[4]},
    {type:"fingerprint",label:"SSH host key",text:input[5]},
    ...(input[6] ? [{type:"text",label:"Client description",text:input[6]}] : [])
  ];
  const host = /^Destination: ([^\n]+)(?:\nSSH host key: ([^\n]+)\n([\s\S]+))?$/.exec(text);
  if (host) return [{type:"strong",label:"Destination",text:host[1]},
    ...(host[2] ? [{type:"fingerprint",label:"SSH host key",text:host[2]},
      {type:"warning-alert",text:host[3]}] : [])];
  return [{type:"text",text}];
}

const element = (tag, cls, text) => {
  const node = document.createElement(tag);
  node.className = cls;
  if (text) node.textContent = text;
  return node;
};

const reminder="SECURITY WARNING: The command can read and disclose your input. Verify the destination and command before continuing. Client-supplied descriptions and links may be misleading.";

export function present(root, form, scope) {
  root.replaceChildren();
  const rows = checkedDisplay(form.display, form.description) || legacy(form.description);
  for (const {type,label,text} of rows) {
    const row = element("div","prompt-row "+type);
    root.append(row);
    if (type.endsWith("-alert")) {
      const security = !label && type==="warning-alert" && text.startsWith("SECURITY WARNING: ");
      const heading = security ? "Security warning" : (label ||
        {"info-alert":"Information","error-alert":"Error","warning-alert":"Warning"}[type]);
      row.append(element("strong","prompt-alert-title",heading),
        element("div","prompt-value",security ? text.slice(18) : text));
      if (security && text===reminder && scope) {
        const key="relay-reminder-v1-"+scope;
        const toggle=element("button","prompt-toggle","");
        toggle.type="button";
        function setHidden(hidden) {
          row.hidden=hidden;
          toggle.textContent=hidden ? "Show security reminder" : "Don’t show this reminder again";
        }
        try { setHidden(localStorage.getItem(key)==="hide"); } catch { setHidden(false); }
        toggle.onclick=()=>{
          setHidden(!row.hidden);
          try { if(row.hidden) localStorage.setItem(key,"hide"); else localStorage.removeItem(key); } catch {}
        };
        root.append(toggle);
      }
      continue;
    }
    if (label) row.append(element("span","prompt-label",label));
    if (type==="command") {
      const pre = element("pre","prompt-code");
      const code = element("code","",text);
      pre.append(code);
      pre.tabIndex = 0;
      pre.setAttribute("aria-label",label || "Command");
      const toggle = element("button","prompt-toggle","Show full command");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded","false");
      toggle.addEventListener("click",()=>{
        const expanded = pre.classList.toggle("expanded");
        toggle.textContent = expanded ? "Show less" : "Show full command";
        toggle.setAttribute("aria-expanded",String(expanded));
      });
      row.append(pre,toggle);
      const measure = () => {
        toggle.hidden = !pre.classList.contains("expanded") && pre.scrollHeight <= pre.clientHeight + 1;
      };
      measure();
      if (typeof ResizeObserver !== "undefined") {
        const observer = new ResizeObserver(()=>{
          if (!pre.isConnected) observer.disconnect();
          else measure();
        });
        observer.observe(pre);
      }
    } else {
      row.append(element(type==="strong" ? "strong" : type==="fingerprint" ? "code" : "div",
        "prompt-value",text));
    }
  }
}
