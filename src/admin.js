// SPDX-License-Identifier: GPL-3.0-only
process.umask(0o077);
async function main() {
  const registry = await require('./storage').open();
  const [action,id,name] = process.argv.slice(2);
  try {
    if (action === "policy") await registry.v2.configure(id,name);
    else if (action === "issue") console.log(await registry.v2.invite(id));
    else if (action === "disable") await registry.v2.revoke(id);
    else if (action === "list") console.log(JSON.stringify(await registry.v2.list(),null,2));
    else if (registry.pairedOnly) throw Error("MongoDB supports paired commands only");
    else if (action === "registration" && ["open","close"].includes(id)) registry.registration(id === "open");
    else if (action === "invite") console.log(registry.invite(id));
    else if (action === "recipient") console.log(registry.recipient(id,name));
    else if (action === "remove") registry.remove(id);
    else if (action === "revoke") registry.revoke(id);
    else throw Error("Use policy ROLE MODE, issue ROLE, disable SIGN_OR_CHANNEL, list, registration open|close, invite UUID, recipient UUID NAME, remove NAME or revoke UUID");
  } finally { await registry.close(); }
}
main();
