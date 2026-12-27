// SPDX-License-Identifier: GPL-3.0-only
// Embedded use can pass a native Db (e.g. mongoose.connection.db).
async function shared(db,origin) {
  const v2 = await require("./v2/mongo").mongo(db,origin);
  return {v2,...await require('./browserStore').browserStore(db),close:async()=>{}};
}
async function open(env=process.env) {
  if (!env.RELAY_STORAGE || env.RELAY_STORAGE==="sqlite") {
    if (env.RELAY_MONGO_URI) throw Error("Set RELAY_STORAGE=mongo explicitly");
    return require("./local").local(env.RELAY_DB || "/data/relay.db");
  }
  if (env.RELAY_STORAGE!=="mongo" || !env.RELAY_MONGO_URI || !env.RELAY_MONGO_DATABASE)
    throw Error("Invalid relay storage configuration");
  const {MongoClient} = require("mongodb");
  let client;
  try {
    client = new MongoClient(env.RELAY_MONGO_URI,{serverSelectionTimeoutMS:5000});
    await client.connect();
    const provider = await shared(client.db(env.RELAY_MONGO_DATABASE),env.CONTROL_ORIGIN);
    return {...provider,close:()=>client.close()};
  } catch {
    await client?.close();
    throw Error("Cannot initialise relay MongoDB storage");
  }
}
module.exports = {open,shared};
