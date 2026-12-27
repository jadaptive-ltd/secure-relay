// SPDX-License-Identifier: GPL-3.0-only
const { DatabaseSync } = require("node:sqlite");
const { createHash, randomBytes, createPublicKey } = require("node:crypto");
const { uuid } = require("./services/secureRelay");
const hash = value => createHash("sha256").update(value).digest("hex");
const secret = () => randomBytes(32).toString("base64url");

function local(path, now = Date.now) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA busy_timeout = 3000;
    CREATE TABLE IF NOT EXISTS policy (id INTEGER PRIMARY KEY, enabled INTEGER);
    INSERT OR IGNORE INTO policy VALUES(1,0);
    CREATE TABLE IF NOT EXISTS sources (
      id TEXT PRIMARY KEY, invitation TEXT, expires INTEGER, key TEXT, revoked INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS recipients (
      name TEXT PRIMARY KEY, source TEXT REFERENCES sources(id), digest TEXT);
  `);
  const active = db.prepare("SELECT key FROM sources WHERE id=? AND revoked=0 AND key IS NOT NULL");
  const v2 = require("./v2/memory").memory(require("./v2/registry").registry(db,now),now);
  return {
    v2,
    close() { v2.close(); db.close(); },
    registration(enabled) {
      db.exec("BEGIN IMMEDIATE");
      try {
        db.prepare("UPDATE policy SET enabled=?").run(enabled ? 1 : 0);
        if (!enabled) db.exec("DELETE FROM sources WHERE key IS NULL");
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    },
    invite(id) {
      if (!uuid.test(id)) throw Error("Expected source UUID");
      const value = secret();
      const result = db.prepare(`INSERT INTO sources(id,invitation,expires)
        SELECT ?,?,? FROM policy WHERE enabled=1
        ON CONFLICT(id) DO UPDATE SET invitation=excluded.invitation, expires=excluded.expires
        WHERE key IS NULL AND revoked=0 AND expires<=?`).run(id,hash(value),now()+300000,now());
      if (!result.changes) throw Error("Registration closed or UUID already in use");
      return value;
    },
    enrol(id,key,value) {
      return db.prepare(`UPDATE sources SET key=?, invitation=NULL, expires=NULL
        WHERE id=? AND key IS NULL AND invitation=? AND expires>? AND revoked=0
        AND EXISTS(SELECT 1 FROM policy WHERE enabled=1)`).run(key,id,hash(value),now()).changes === 1;
    },
    authenticate(id) {
      const row = active.get(id);
      return row && createPublicKey({key:Buffer.from(row.key,"base64url"), type:"spki", format:"der"});
    },
    permits: id => !!active.get(id),
    revoke(id) {
      if (!db.prepare("UPDATE sources SET revoked=1 WHERE id=?").run(id).changes)
        throw Error("Unknown source");
    },
    recipient(id,name) {
      if (!active.get(id) || !/^[a-zA-Z0-9_-]{1,48}$/.test(name ?? "")) throw Error("Invalid source or recipient");
      const value = secret();
      db.prepare("INSERT INTO recipients VALUES(?,?,?)").run(name,id,hash(value));
      return value;
    },
    remove(name) {
      if (!db.prepare("DELETE FROM recipients WHERE name=?").run(name).changes)
        throw Error("Unknown recipient");
    },
    authorize(id,header) {
      if (!active.get(id) || !header?.startsWith("Basic ")) return false;
      const parts = Buffer.from(header.slice(6),"base64").toString().split(":");
      if (parts.length !== 2) return false;
      const [name,value] = parts;
      return !!value && !!db.prepare("SELECT 1 FROM recipients WHERE name=? AND source=? AND digest=?")
        .get(name,id,hash(value));
    }
  };
}

module.exports = { local };
