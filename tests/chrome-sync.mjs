const debugPort = process.env.SG_CHROME_PORT ?? "9336";
const extensionPath = "D:/Projects/Secure-Generator/extension/dist";

async function cdp(ws, id, method, params = {}, sessionId) {
  const payload = { id, method, params };
  if (sessionId) payload.sessionId = sessionId;
  ws.send(JSON.stringify(payload));
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 150000);
    const onMessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id === id) {
        clearTimeout(timer);
        ws.removeEventListener("message", onMessage);
        if (message.error) reject(new Error(JSON.stringify(message.error)));
        else resolve(message.result);
      }
    };
    ws.addEventListener("message", onMessage);
  });
}

const version = await fetch(`http://127.0.0.1:${debugPort}/json/version`).then((response) => response.json());
const ws = new WebSocket(version.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  ws.addEventListener("open", resolve);
  ws.addEventListener("error", reject);
});

const loaded = await cdp(ws, 1, "Extensions.loadUnpacked", { path: extensionPath });
const extensionId = loaded.id;
if (!extensionId) throw new Error("Extension did not load.");

const target = await cdp(ws, 2, "Target.createTarget", { url: `chrome-extension://${extensionId}/popup.html` });
const attached = await cdp(ws, 3, "Target.attachToTarget", { targetId: target.targetId, flatten: true });
const sessionId = attached.sessionId;
await cdp(ws, 4, "Runtime.enable", {}, sessionId);
await new Promise((resolve) => setTimeout(resolve, 1000));

async function evaluate(id, expression) {
  const result = await cdp(ws, id, "Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.text ?? "evaluate failed");
  return result.result.value;
}
const [run, phase, expected] = process.argv.slice(2);
if (!/^[a-f0-9]{32}$/.test(run) || !process.env.SG_CHROME_PORT) throw Error("Isolated test only");
async function check(run, phase, expected) {
  const host = await chrome.runtime.sendMessage({type:"native",payload:{cmd:"ids"}});
  if (!host?.ids?.includes(expected)) return "wrong host or missing native link";
  const vault = await import("./vault.js");
  const byTag = async tag => (await vault.listRecords(run)).find(r=>r.domain===run+tag);
  const el=id=>document.getElementById(id);
  el("master").value=el("confirm").value=crypto.randomUUID();
  el("unlockBtn").click();
  const wait=async predicate=>{
    for(let i=0;i<400;i++) {
      if(predicate()) return true;
      await new Promise(r=>setTimeout(r,100));
    }
    return false;
  };
  if (!await wait(()=>!el("app").hidden)) return "unlock";
  const sync=async()=>{
    el("syncStatus").textContent="";
    el("nativeSync").click();
    await wait(()=>el("syncStatus").textContent.length>0);
    return el("syncStatus").textContent.includes("Windows:");
  };
  if (phase==="create") {
    el("domain").value=run+"chrome";
    el("generateBtn").click();
    if (!await wait(()=>el("loginOut").value.length>0)) return "generate";
  }
  if(!await sync()) return "sync";
  const own=await byTag("chrome");
  const android=await byTag("android");
  const win=await byTag("win");
  if (!own || !android || !win) return "missing record";
  if (phase==="create") {
    await vault.updateMetadata(own.id,own.domain,"chrome-edit","");
  } else {
    if(android.title!=="android-edit" || win.title!=="win-edit" || await byTag("queued")) return "missing changes";
    await vault.deleteRecord(own.id);
  }
  if(!await sync() || !await sync()) return "repeat";
  return "PASS";
}
try {
  const result = await evaluate(8, '(' + check.toString() + ')(...'+JSON.stringify([run,phase,expected])+')');
  if(result!=="PASS") throw Error(result);
  console.log("PASS");
} finally {
  await cdp(ws,9,"Browser.close").catch(()=>{});
  ws.close();
}

