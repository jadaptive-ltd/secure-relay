// SPDX-License-Identifier: GPL-3.0-only
const {GoogleAuth} = require("google-auth-library");

function sender(project,auth) {
  if (!project) return null;
  if (!/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(project)) throw Error("Invalid FCM project");
  auth ??= new GoogleAuth({scopes:["https://www.googleapis.com/auth/firebase.messaging"]});
  const url = "https://fcm.googleapis.com/v1/projects/"+project+"/messages:send";
  return async (token,exp)=>{
    const client = await auth.getClient();
    const headers = await client.getRequestHeaders(url);
    const seconds = Math.min(300,Math.floor((exp-Date.now())/1000));
    if (seconds<1) return;
    const message = {token,data:{event:"pending"},android:{
      priority:"HIGH",ttl:seconds+"s",collapse_key:"pending"
    },apns:{
      headers:{"apns-push-type":"alert","apns-priority":"10","apns-collapse-id":"pending",
        "apns-expiration":String(Math.floor(Math.min(exp,Date.now()+300000)/1000))},
      payload:{aps:{
        alert:{title:"Secure Relay",body:"A request is waiting for your response."},
        sound:"default","interruption-level":"time-sensitive"
      }}
    }};
    const response = await fetch(url,{method:"POST",redirect:"error",
      headers:{authorization:headers.get("authorization"),"content-type":"application/json"},
      body:JSON.stringify({message}),signal:AbortSignal.timeout(5000)});
    const body = await response.json();
    if (response.ok) return;
    if (response.status===404 && body.error?.details?.some(d=>
        d["@type"]==="type.googleapis.com/google.firebase.fcm.v1.FcmError" &&
        d.errorCode==="UNREGISTERED")) return "invalid";
    throw Error("FCM send failed");
  };
}

async function notify(storage,send,p) {
  const target = await storage.run(async registry=>{
    const channel = await registry.channel(p);
    const request = await registry.get(p.id);
    if (!channel.managed || !request || request.response || request.channel!==p.channel) return;
    return registry.pushTarget(channel.guest);
  });
  if (!target || p.exp<=Date.now()) return;
  if (await send(target.token,p.exp)==="invalid")
    await storage.run(registry=>registry.dropPush(target._id,target.token));
}
module.exports = {sender,notify};
