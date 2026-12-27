// SPDX-License-Identifier: GPL-3.0-only
process.umask(0o077);
const registry = require("./local").local(process.env.RELAY_DB || "/data/relay.db");
const [action,id,name] = process.argv.slice(2);
try {
  if (action === "registration" && ["open","close"].includes(id)) registry.registration(id === "open");
  else if (action === "invite") console.log(registry.invite(id));
  else if (action === "recipient") console.log(registry.recipient(id,name));
  else if (action === "remove") registry.remove(id);
  else if (action === "revoke") registry.revoke(id);
  else throw Error("Use registration open|close, invite UUID, recipient UUID NAME, remove NAME or revoke UUID");
} finally { registry.close(); }
