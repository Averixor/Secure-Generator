const debugPort = process.env.SG_CHROME_PORT ?? "9336";
const extensionPath = "D:/Projects/Secure-Generator/extension/dist";

async function cdp(ws, id, method, params = {}, sessionId) {
  const payload = { id, method, params };
  if (sessionId) payload.sessionId = sessionId;
  ws.send(JSON.stringify(payload));
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 20000);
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

await evaluate(10, `document.getElementById("master").value = "chrome-master-password"; document.getElementById("confirm").value = "chrome-master-password"; document.getElementById("unlockBtn").click();`);
await new Promise((resolve) => setTimeout(resolve, 4000));
const unlocked = await evaluate(11, `document.getElementById("app").hidden === false`);
if (!unlocked) {
  const error = await evaluate(12, `document.getElementById("unlockError").textContent`);
  throw new Error(`Vault create failed: ${error}`);
}

await evaluate(13, `document.getElementById("generateBtn").click();`);
await new Promise((resolve) => setTimeout(resolve, 1000));
const status = await evaluate(14, `document.getElementById("status").textContent`);
const language = await evaluate(21, `document.documentElement.lang`);
const loginFilled = await evaluate(15, `document.getElementById("loginOut").value.length > 0`);
const passwordFilled = await evaluate(16, `document.getElementById("passwordOut").value.length > 0`);
await evaluate(17, `document.querySelector('nav button[data-tab="hist"]').click();`);
const historyCount = await evaluate(18, `document.querySelectorAll("#history li").length`);
const hasDelete = await evaluate(19, `Boolean(document.getElementById("deleteHist"))`);
const hasLevels = await evaluate(20, `document.querySelectorAll("[data-level]").length === 6 && document.querySelectorAll("nav button").length === 2`);

console.log(JSON.stringify({
  extensionId,
  unlocked,
  status,
  loginFilled,
  passwordFilled,
  historyCount,
  hasDelete,
  hasLevels,
  language
}));
if (!hasLevels || !loginFilled || !passwordFilled || historyCount !== 1) throw Error("Generation failed");
await evaluate(30, 'document.getElementById("lockBtn").click()');
await new Promise(resolve => setTimeout(resolve, 600));
if (!await evaluate(31, 'document.getElementById("app").hidden && document.getElementById("confirmWrap").hidden')) throw Error("Expected unlock, got create");
await evaluate(32, 'document.getElementById("master").value="chrome-master-password";document.getElementById("unlockBtn").click()');
await new Promise(resolve => setTimeout(resolve, 4000));
if (!await evaluate(33, 'document.querySelectorAll("#history li").length === 1')) throw Error("Record missing after re-unlock");
console.log("Re-unlock preserved history");
for (let l=0;l<3;l++) for (let p=0;p<3;p++) {
  const ok=await evaluate(50+l*3+p,`(async()=>{
    document.querySelector('button[data-tab="gen"]').click();
    document.querySelectorAll('[name=loginLevel]')[${l}].click();
    document.querySelectorAll('[name=passwordLevel]')[${p}].click();
    document.getElementById("generateBtn").click();
    await new Promise(r=>setTimeout(r,600));
    const mixed = ["loginOut","passwordOut"].every(id=>{
      const t=document.getElementById(id).value;
      return /[a-z]/.test(t) && /[A-Z]/.test(t) && /[0-9]/.test(t) && /[^a-zA-Z0-9]/.test(t);
    });
    return mixed && document.getElementById("loginOut").value.length===[5,8,10][${l}] &&
      document.getElementById("passwordOut").value.length===[5,8,10][${p}] &&
      document.querySelectorAll("#history li").length===2+${l*3+p};
  })()`);
  if(!ok) throw Error("Level combination "+l+"/"+p);
}
console.log("9 pairs saved");
if (process.env.SG_TEST_CLIP === "1") {
  await cdp(ws, 34, "Browser.grantPermissions", {origin: "chrome-extension://" + extensionId, permissions:["clipboardReadWrite","clipboardSanitizedWrite"]});
  await cdp(ws, 35, "Page.bringToFront", {}, sessionId);
  await evaluate(36, 'document.getElementById("generateBtn").click()');
  await new Promise(resolve => setTimeout(resolve, 1500));
  for (const replace of [false,true]) {
    await evaluate(37, 'document.getElementById("copyPassword").click()');
    await new Promise(resolve => setTimeout(resolve, 700));
    if (!await evaluate(38, '(async()=>{const t=await navigator.clipboard.readText();return !!t && t===document.getElementById("passwordOut").value})()')) throw Error("Copy failed");
    if (replace) await evaluate(39, 'navigator.clipboard.writeText(document.getElementById("passwordOut").value)');
    await new Promise(resolve => setTimeout(resolve, 31000));
    const cleared = await evaluate(40, 'navigator.clipboard.readText().then(t=>t==="")');
    console.log({replace,cleared});
    if (replace === cleared) throw Error("Ownership mismatch");
  }
}
if (process.env.SG_TEST_CLIP === "1") await cdp(ws, 41, "Browser.close").catch(() => {});
ws.close();
