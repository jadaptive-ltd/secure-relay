// SPDX-License-Identifier: GPL-3.0-only
const {check} = require("./wire");

function memory(registry,clock) {
  const pairs = new Map(), requests = new Map();
  function prune() {
    const now = clock();
    for (const map of [pairs,requests])
      for (const [id,r] of map) if (r.exp<=now) map.delete(id);
  }
  const cleanup = setInterval(prune,15000);
  cleanup.unref();
  const store = {
    ...registry,
    pair: id=>pairs.get(id),
    browser: commit=>[...pairs.values()].find(r=>r.offer.commit===commit && r.offer.browser),
    offer(id,row) {
      check(pairs.size<1024 && !pairs.has(id));
      pairs.set(id,row);
    },
    claim(id,fields) {
      const row = pairs.get(id);
      check(row && !row.claim && row.exp>clock());
      Object.assign(row,fields);
    },
    confirm(id,confirmation) {
      const row = pairs.get(id);
      check(row && !row.confirmation);
      registry.admit(row.offer,row.claim,row.epoch);
      row.confirmation = confirmation;
    },
    disconnect(id) {
      registry.revoke(id);
      for (const [k,r] of requests) if (r.channel===id) requests.delete(k);
    },
    poll: channel=>[...requests.values()].find(r=>r.channel===channel && !r.response),
    request(id,row) {
      check(requests.size<2048 && !requests.has(id));
      check([...requests.values()].filter(r=>r.channel===row.channel).length<32);
      requests.set(id,row);
    },
    get: id=>requests.get(id),
    finish(id,response) {
      const row = requests.get(id);
      check(row && !row.response && row.exp>clock());
      if (response) row.response = response;
      else requests.delete(id);
    }
  };
  let tail = Promise.resolve();
  return {...registry,close:()=>clearInterval(cleanup),run(fn) {
    const next = tail.then(()=>{ prune(); return fn(store); });
    tail = next.catch(()=>{});
    return next;
  }};
}
module.exports = {memory};
