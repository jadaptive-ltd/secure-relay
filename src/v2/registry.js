// SPDX-License-Identifier: GPL-3.0-only
const {roles,nonce,hash,check,validId} = require("./wire");
const modes = ["disabled","invitation","pairing","external"];

function registry(db,clock) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS v2policy(role TEXT PRIMARY KEY,mode TEXT,epoch INTEGER DEFAULT 0);
    INSERT OR IGNORE INTO v2policy(role,mode) VALUES ('source','disabled'),('recipient','disabled');
    CREATE TABLE IF NOT EXISTS v2invites(digest TEXT PRIMARY KEY,role TEXT,expires INTEGER);
    CREATE TABLE IF NOT EXISTS v2peers(sign TEXT PRIMARY KEY,box TEXT UNIQUE,role TEXT,revoked INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS v2seen(id TEXT PRIMARY KEY,expires INTEGER);
    CREATE INDEX IF NOT EXISTS v2expiry ON v2seen(expires);
    CREATE TABLE IF NOT EXISTS v2channels(id TEXT PRIMARY KEY,issuer TEXT,guest TEXT,grantName TEXT,revoked INTEGER DEFAULT 0);
  `);
  const run = (sql,...args) => db.prepare(sql).run(...args);
  const get = (sql,...args) => db.prepare(sql).get(...args);
  function transaction(fn) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
  }
  function policy(role) {
    check(roles.includes(role));
    return get("SELECT mode,epoch FROM v2policy WHERE role=?",role);
  }
  function active(p) {
    return !!get("SELECT 1 FROM v2peers WHERE sign=? AND box=? AND role=? AND revoked=0",p.sign,p.box,p.role);
  }
  function add(p) {
    check(!get("SELECT 1 FROM v2peers WHERE sign=? OR box=?",p.box,p.sign));
    run("INSERT INTO v2peers(sign,box,role) VALUES(?,?,?)",p.sign,p.box,p.role);
  }
  return {
    policy,active,
    consume(p) {
      run("DELETE FROM v2seen WHERE expires<=?",clock());
      check(get("SELECT COUNT(*) AS n FROM v2seen").n < 50000);
      run("INSERT INTO v2seen VALUES(?,?)",p.id,p.exp);
    },
    configure(role,mode) {
      check(roles.includes(role) && modes.includes(mode));
      transaction(()=>{
        run("UPDATE v2policy SET mode=?,epoch=epoch+1 WHERE role=?",mode,role);
        run("DELETE FROM v2invites WHERE role=?",role);
      });
    },
    invite(role) {
      const value = nonce();
      transaction(()=>{
        check(policy(role).mode === "invitation");
        run("DELETE FROM v2invites WHERE expires<=?",clock());
        run("INSERT INTO v2invites VALUES(?,?,?)",hash(value),role,clock()+300000);
      });
      return value;
    },
    enrol(p,externalEpoch) {
      transaction(()=>{
        const current = policy(p.role);
        if (current.mode === "external") check(current.epoch === externalEpoch);
        else {
          check(current.mode === "invitation" && validId(p.token));
          check(run("DELETE FROM v2invites WHERE digest=? AND role=? AND expires>?",
            hash(p.token),p.role,clock()).changes === 1);
        }
        check(p.exp > clock());
        add(p);
      });
    },
    admit(offer,claim,epoch) {
      transaction(()=>{
        check(active(offer) && offer.exp>clock() && claim.exp>clock());
        if (!active(claim)) {
          const current = policy(claim.role);
          check(current.mode === "pairing" && current.epoch === epoch);
          add(claim);
        }
        run("INSERT INTO v2channels(id,issuer,guest,grantName) VALUES(?,?,?,?)",
          offer.id,offer.sign,claim.sign,offer.grant);
      });
    },
    channel(p) {
      check(validId(p.channel));
      const row = get(`SELECT c.* FROM v2channels c JOIN v2peers a ON a.sign=c.issuer
        JOIN v2peers b ON b.sign=c.guest WHERE c.id=? AND c.revoked=0 AND a.revoked=0 AND b.revoked=0
        AND (a.sign=? OR b.sign=?)`,p.channel,p.sign,p.sign);
      check(row && active(p));
      return row;
    },
    revoke(id) {
      const sql = validId(id) ? "UPDATE v2channels SET revoked=1 WHERE id=?"
        : "UPDATE v2peers SET revoked=1 WHERE sign=?";
      check(run(sql,id).changes === 1);
    },
    list() {
      return {policies:db.prepare("SELECT role,mode FROM v2policy").all(),
        peers:db.prepare("SELECT role,sign,revoked FROM v2peers").all(),
        channels:db.prepare("SELECT * FROM v2channels").all()};
    }
  };
}
module.exports = {registry,modes};
