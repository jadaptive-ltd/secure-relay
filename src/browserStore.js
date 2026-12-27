// SPDX-License-Identifier: GPL-3.0-only
const {createPublicKey,randomBytes,createHash} = require("node:crypto");
const {uuid} = require("./services/secureRelay");
const hash = value=>createHash("sha256").update(value).digest("hex");
const secret = ()=>randomBytes(32).toString("base64url");
const active = {revoked:false,key:{$type:"string"}};
const future = ()=>({$gt:new Date()});
const after = ms=>new Date(Date.now()+ms);
const live = ()=>({status:{$in:["open","pending"]},deadline:future()});

async function browserStore(db) {
  const table = name=>db.collection("relay_browser_"+name,{writeConcern:{w:"majority"}});
  const sources = table("sources"), users = table("users"), policy = table("policy");
  const proofs = table("proofs"), sockets = table("sockets"), shares = table("shares");
  for (const c of [proofs,sockets,shares])
    await c.createIndex({expires:1},{expireAfterSeconds:0});
  await shares.createIndex({connection:1,id:1},{unique:true});
  await shares.createIndex({connection:1,status:1});
  await proofs.createIndex({kind:1,expires:1});
  await policy.updateOne({_id:"settings"},{$setOnInsert:{enabled:false}},{upsert:true});

  // Only admission needs a global capacity check. Serialize it with a write
  // to a common document before counting against a snapshot.
  function admission(fn) {
    return db.client.withSession(session=>session.withTransaction(async ()=>{
      const opts = {session};
      const settings = await policy.findOneAndUpdate({_id:"settings"},{$inc:{serial:1}},opts);
      return fn(opts,settings);
    },{readConcern:{level:"snapshot"},writeConcern:{w:"majority"},timeoutMS:5000}));
  }
  const permits = async _id=>!!await sources.findOne({_id,...active});
  const provider = {
    permits,
    async registration(enabled) {
      await admission(async opts=>{
        await policy.updateOne({_id:"settings"},{$set:{enabled}},opts);
        if (!enabled) await sources.deleteMany({key:null},opts);
      });
    },
    invite(_id) {
      if (!uuid.test(_id)) throw Error("Expected source UUID");
      return admission(async (opts,settings)=>{
        if (!settings.enabled) throw Error("Registration closed");
        const value = secret();
        await sources.replaceOne({_id,key:null,revoked:false,until:{$lte:new Date()}},
          {_id,invitation:hash(value),until:after(300000),revoked:false},{...opts,upsert:true});
        return value;
      });
    },
    async enrol(_id,key,value) {
      return !!(await sources.updateOne({_id,revoked:false,key:null,invitation:hash(value),until:future()},
        {$set:{key},$unset:{invitation:1,until:1}})).matchedCount;
    },
    async authenticate(_id) {
      const row = await sources.findOne({_id,...active});
      return row && createPublicKey({key:Buffer.from(row.key,"base64url"),format:"der",type:"spki"});
    },
    async revoke(_id) {
      if (!(await sources.updateOne({_id},{$set:{revoked:true}})).matchedCount) throw Error("Unknown source");
      await sockets.deleteOne({_id});
    },
    async recipient(source,_id) {
      if (!await permits(source) || !/^[a-zA-Z0-9_-]{1,48}$/.test(_id??"")) throw Error("Invalid recipient");
      const value = secret();
      await users.insertOne({_id,source,digest:hash(value)});
      return value;
    },
    async remove(_id) {
      if (!(await users.deleteOne({_id})).deletedCount) throw Error("Unknown recipient");
    },
    async authorize(source,header) {
      if (!header?.startsWith("Basic ") || !await permits(source)) return false;
      const [_id,value,...extra] = Buffer.from(header.slice(6),"base64").toString().split(":");
      return !!value && !extra.length && !!await users.findOne({_id,source,digest:hash(value)});
    }
  };
  async function connected(source,connection) {
    return !!await sockets.findOne({_id:source,connection,expires:future()});
  }
  const broker = {
    connected,
    save(kind,_id,source) {
      return admission(async opts=>{
        if (await proofs.countDocuments({kind,expires:future()},opts)>=2048) return false;
        await proofs.insertOne({_id,kind,source,expires:after(30000)},opts);
        return true;
      });
    },
    consume(kind,_id) {
      return proofs.findOneAndDelete({_id,kind,expires:future()});
    },
    attach(_id,connection) {
      return admission(async opts=>{
        if (!await sockets.findOne({_id},opts) && await sockets.countDocuments({expires:future()},opts)>=128)
          throw Error("Relay capacity");
        await sockets.replaceOne({_id},{_id,connection,expires:after(45000)},{...opts,upsert:true});
      });
    },
    async renew(_id,connection) {
      return !!(await sockets.updateOne({_id,connection,expires:future()},{$set:{expires:after(45000)}})).matchedCount;
    },
    async detach(_id,connection) {
      await sockets.deleteOne({_id,connection});
      await shares.updateMany({connection,status:{$in:["open","pending"]}},
        {$set:{status:"unavailable"},$unset:{form:1,submission:1}});
    },
    publish(_id,{client,id,form,expires,recipient,version}) {
      const {connection,instanceId:source} = client;
      return admission(async opts=>{
        if (!await sockets.findOne({_id:source,connection,expires:future()},opts)) return false;
        if (await shares.countDocuments({expires:future()},opts)>=2048 ||
            await shares.countDocuments({connection,...live()},opts)>=32) return false;
        await shares.insertOne({_id,source,connection,id,form,recipient,version,status:"open",
          deadline:new Date(expires),expires:new Date(expires+60000)},opts);
        return true;
      });
    },
    async lookup(_id) {
      const row = await shares.findOne({_id,expires:future()},{projection:{submission:0}});
      if (row && ["open","pending"].includes(row.status)) {
        if (row.deadline<=new Date()) row.status = "expired";
        else if (!await connected(row.source,row.connection)) row.status = "unavailable";
      }
      return row;
    },
    async submit(row,submission) {
      return !!(await shares.updateOne({_id:row._id,status:"open",deadline:future(),
        "form.challenge":submission.challenge},{$set:{status:"pending",submission}})).matchedCount;
    },
    pending(connections) {
      return shares.find({connection:{$in:connections},status:"pending",deadline:future(),
        submission:{$exists:true}},{projection:{_id:1}}).toArray();
    },
    take(_id,connections) {
      return shares.findOneAndUpdate({_id,connection:{$in:connections},status:"pending",
        deadline:future(),submission:{$exists:true}},{$unset:{submission:1}});
    },
    async outcome({client,id,form,status}) {
      const filter = {connection:client.connection,id,...live()};
      if (status==="open" || status==="complete") filter.status = "pending";
      const update = form ? {$set:{form,status},$unset:{submission:1}} :
        {$set:{status},$unset:{form:1,submission:1}};
      return !!(await shares.updateOne(filter,update)).matchedCount;
    },
    watch(receive) {
      const stream = shares.watch([{$match:{operationType:"update",
        "updateDescription.updatedFields.status":"pending"}}]);
      stream.on("error",()=>{ void stream.close().catch(()=>{}); });
      stream.on("change",event=>receive(event.documentKey._id));
      return ()=>stream.close();
    }
  };
  return {...provider,broker};
}
module.exports = {browserStore};
