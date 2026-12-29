// SPDX-License-Identifier: GPL-3.0-only
const {check,roles,nonce,hash,validId} = require("./wire");
const {modes} = require("./registry");

// The caller owns db.client. Every process must use the same database per origin.
async function mongo(db,origin,clock=Date.now) {
  check(new URL(origin).origin===origin && origin.startsWith("https://"));
  const hello = await db.command({hello:1});
  check(hello.setName || hello.msg==="isdbgrid");
  const collection = name=>db.collection("relay_"+name);
  const policy = collection("policy"), peers = collection("peers"), channels = collection("channels");
  const push = collection("android_push");
  const invites = collection("invites"), seen = collection("seen"), locks = collection("locks");
  const pairs = collection("pairs"), requests = collection("requests"), rates = collection("rates");
  await policy.updateOne({_id:"origin",origin},{$setOnInsert:{origin}},{upsert:true});
  for (const role of roles)
    await policy.updateOne({_id:role},{$setOnInsert:{mode:"disabled",epoch:0}},{upsert:true});
  for (const table of [invites,seen,pairs,requests,rates,push])
    await table.createIndex({expires:1},{expireAfterSeconds:0});
  await peers.createIndex({keys:1},{unique:true});
  await pairs.createIndex({"offer.commit":1});
  await requests.createIndex({channel:1,expires:1});
  await seen.createIndex({bucket:1,expires:1});
  await channels.createIndex({issuer:1});
  // Initialise once so concurrent first reservations update an existing row.
  const keys = [pairs,requests,rates].map(c=>c.collectionName);
  for (let i=0;i<100;i++) keys.push(seen.collectionName+i);
  await locks.bulkWrite(keys.map(_id=>({updateOne:{
    filter:{_id},update:{$setOnInsert:{version:0}},upsert:true
  }})));

  const live = ()=>({expires:{$gt:new Date(clock())}});
  const expires = exp=>({expires:new Date(exp)});
  function scope(session) {
    const opts = {session};
    async function current(role,lock=false) {
      check(roles.includes(role));
      if (lock) return policy.findOneAndUpdate({_id:role},{$inc:{uses:1}},opts);
      return policy.findOne({_id:role},opts);
    }
    async function active(p) {
      return !!await peers.findOne({_id:p.sign,box:p.box,role:p.role,revoked:0},opts);
    }
    async function add({sign,box,role,exp}) {
      check(exp>clock());
      await peers.insertOne({_id:sign,keys:[sign,box],box,role,revoked:0},opts);
    }
    // Serialize admission to each bounded set. Split the high-volume replay
    // window into 100 independently locked partitions.
    async function reserve(table,max,filter={},suffix="") {
      const _id = table.collectionName+suffix;
      check((await locks.updateOne({_id},{$inc:{version:1}},opts)).matchedCount);
      check(await table.countDocuments({...filter,...live()},opts)<max);
    }
    async function revoke(id) {
      check(typeof id==="string");
      const table = validId(id)?channels:peers;
      if (table===peers) await push.deleteOne({_id:id},opts);
      check((await table.updateOne({_id:id},{$set:{revoked:1}},opts)).matchedCount);
    }
    return {
      active,policy:current,revoke,
      savePush: (_id,token)=>push.replaceOne({_id},{_id,token,...expires(clock()+30*86400000)},
        {...opts,upsert:true}),
      pushTarget: _id=>push.findOne({_id,...live()},opts),
      dropPush: (_id,token)=>push.deleteOne(token ? {_id,token} : {_id},opts),
      async configure(role,mode) {
        check(roles.includes(role) && modes.includes(mode));
        await policy.updateOne({_id:role},{$set:{mode},$inc:{epoch:1}},opts);
        await invites.deleteMany({role},opts);
      },
      async invite(role) {
        check((await current(role,true)).mode==="invitation");
        const value = nonce();
        await invites.insertOne({_id:hash(value),role,...expires(clock()+300000)},opts);
        return value;
      },
      async enrol(p,epoch) {
        const rule = await current(p.role,true);
        if (rule.mode==="external") check(epoch===rule.epoch);
        else {
          check(rule.mode==="invitation" && validId(p.token));
          check((await invites.deleteOne({_id:hash(p.token),role:p.role,...live()},opts)).deletedCount);
        }
        await add(p);
      },
      async consume({id,exp}) {
        const bucket = Buffer.from(hash(id),"base64url").readUInt32BE()%100;
        await reserve(seen,500,{bucket},String(bucket));
        await seen.insertOne({_id:id,bucket,...expires(exp)},opts);
      },
      pair: _id=>pairs.findOne({_id,...live()},opts),
      browser: commit=>pairs.findOne({"offer.commit":commit,"offer.browser":true,...live()},opts),
      async offer(_id,row) {
        await reserve(pairs,1024);
        await pairs.insertOne({_id,...row,...expires(row.exp)},opts);
      },
      async claim(_id,fields) {
        check((await pairs.updateOne({_id,claim:null,...live()},{$set:fields},opts)).matchedCount);
      },
      async confirm(_id,confirmation) {
        const row = await pairs.findOneAndUpdate({_id,confirmation:null,...live()},{$set:{confirmation}},opts);
        check(row?.claim && await active(row.offer));
        const {offer,claim,epoch} = row;
        if (!await active(claim)) {
          const rule = await current(claim.role,true);
          check(rule.mode==="pairing" && rule.epoch===epoch);
          await add(claim);
        }
        await channels.insertOne({_id,issuer:offer.sign,guest:claim.sign,grantName:offer.grant,revoked:0},opts);
      },
      async bind(_id,issuer,guest) {
        check(await peers.findOne({_id:issuer,role:"source",revoked:0},opts));
        check(await peers.findOne({_id:guest,role:"recipient",revoked:0},opts));
        const binding = {_id,issuer,guest,managed:true,grantName:"both",revoked:0};
        // A different or revoked binding collides on _id and cannot be revived.
        await channels.updateOne(binding,{$setOnInsert:binding},{...opts,upsert:true});
      },
      async channel(p) {
        check(validId(p.channel));
        const row = await channels.findOne({_id:p.channel,revoked:0},opts);
        check(row && [row.issuer,row.guest].includes(p.sign));
        check(await peers.countDocuments({_id:{$in:[row.issuer,row.guest]},revoked:0},opts)===2);
        return row;
      },
      async disconnect(channel) {
        await revoke(channel);
        await requests.deleteMany({channel},opts);
      },
      poll: channel=>requests.findOne({channel,response:null,...live()},{...opts,sort:{_id:1}}),
      async request(_id,row) {
        await reserve(requests,2048);
        check(await requests.countDocuments({channel:row.channel,...live()},opts)<32);
        await requests.insertOne({_id,...row,...expires(row.exp)},opts);
      },
      get: _id=>requests.findOne({_id,...live()},opts),
      async finish(_id,response) {
        const pending = {_id,response:null,...live()};
        if (response) check((await requests.updateOne(pending,{$set:{response}},opts)).matchedCount);
        else check((await requests.deleteOne(pending,opts)).deletedCount);
      },
      async limit(key,max) {
        const _id = hash(key);
        const row = await rates.findOne({_id,...live()},opts);
        if (row) {
          if (row.count>=max) return false;
          await rates.updateOne({_id},{$inc:{count:1}},opts);
        } else {
          await reserve(rates,8192);
          await rates.replaceOne({_id},{_id,count:1,...expires(clock()+60000)},{...opts,upsert:true});
        }
        return true;
      },
      async list() {
        const policies = await policy.find({_id:{$in:roles}},opts).toArray();
        const registered = await peers.find({},opts).toArray();
        const links = await channels.find({},opts).toArray();
        return {
          policies:policies.map(({_id,mode})=>({role:_id,mode})),
          peers:registered.map(({_id,role,revoked})=>({sign:_id,role,revoked})),
          channels:links.map(({_id,...rest})=>({id:_id,...rest}))
        };
      }
    };
  }
  function run(fn) {
    return db.client.withSession(session=>session.withTransaction(()=>fn(scope(session)),{
      readConcern:{level:"snapshot"},writeConcern:{w:"majority"},readPreference:"primary",
      timeoutMS:5000
    }));
  }
  const api = {run};
  for (const key of ["policy","configure","invite","active","revoke","list","limit"])
    api[key] = (...args)=>run(store=>store[key](...args));
  return api;
}
module.exports = {mongo};
