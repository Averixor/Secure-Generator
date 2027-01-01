import { readFileSync } from "node:fs";
import { generateLogin, generatePassword, defaultLogin, defaultPassword } from "../dist/generator.js";
import { openRecord, deriveKek, deterministicConflictId } from "../dist/crypto.js";

const words = readFileSync(new URL("../../protocol/wordlists/english.txt", import.meta.url), "utf8").split(/\r?\n/).filter(Boolean);
const vectors = JSON.parse(readFileSync(new URL("../../protocol/vectors/crypto-v1.json", import.meta.url), "utf8"));

const password = generatePassword(defaultPassword(), words);
if (password.length !== 20) throw new Error("password length");
let failed = false;
try {
  generatePassword({ ...defaultPassword(), length: 4, minUpper: 2, minLower: 2, minDigits: 2, minSymbols: 2 }, words);
} catch {
  failed = true;
}
if (!failed) throw new Error("impossible constraints should fail");

const login = generateLogin({ ...defaultLogin(), prefix: "u_", suffix: "_x" }, words);
if (!login.startsWith("u_") || !login.endsWith("_x")) throw new Error("login affix");

const envelope = Uint8Array.from(vectors.envelopeHex.match(/../g).map((byte) => parseInt(byte, 16)));
const vaultKey = Uint8Array.from(vectors.vaultKeyHex.match(/../g).map((byte) => parseInt(byte, 16)));
const record = await openRecord(vaultKey, envelope);
if (record.login !== "maple.river42" || record.password !== "Vector-Pass-9!" || record.domain !== "example.test") {
  throw new Error("envelope vector mismatch");
}

const salt = Uint8Array.from(vectors.argon2id.saltHex.match(/../g).map((byte) => parseInt(byte, 16)));
const kek = await deriveKek(vectors.argon2id.password, salt, 8192, 1, 1);
const hex = [...kek].map((b) => b.toString(16).padStart(2, "0")).join("");
if (hex !== vectors.argon2id.testOnly.kekHex) throw new Error("argon2 vector mismatch");

const productionKek = await deriveKek(vectors.argon2id.password, salt, 65536, 3, 1);
const productionHex = [...productionKek].map((b) => b.toString(16).padStart(2, "0")).join("");
if (productionHex !== vectors.argon2id.production.kekHex) throw new Error("production argon2 vector mismatch");

// Check reserved byte rejection
const badReserved = new Uint8Array(envelope);
badReserved[6] = 1;
let badRejected = false;
try {
  await openRecord(vaultKey, badReserved);
} catch {
  badRejected = true;
}
if (!badRejected) throw new Error("reserved byte tamper should fail");

// Check deterministic conflict id stability
const c1 = await deterministicConflictId("11111111-1111-4111-8111-111111111111", "abcd");
const c2 = await deterministicConflictId("11111111-1111-4111-8111-111111111111", "ABCD");
if (c1 !== c2) throw new Error("deterministic conflict id mismatch");

// Check PIN, passphrase, alnum/custom login modes
const pin = generatePassword({ ...defaultPassword(), kind: "pin", pinLength: 8 }, words);
if (!/^\d{8}$/.test(pin)) throw new Error("pin generation failed");
const phrase = generatePassword({ ...defaultPassword(), kind: "passphrase", wordCount: 5 }, words);
if (!phrase.includes("-")) throw new Error("passphrase generation failed");
const customLogin = generateLogin({ ...defaultLogin(), kind: "custom", length: 10, customCharset: "abc123", prefix: "", suffix: "" }, words);
if (!/^[abc123]{10}$/.test(customLogin)) throw new Error("custom login failed");


// Isolated storage clone reproduces Chrome's copy-on-read behavior.
const {default: assert} = await import("node:assert/strict");
const vault = await import("../dist/vault.js");
const data = {};
let rejectWrite = false;
globalThis.chrome = {storage:{local:{
  async get() { return structuredClone(data); },
  async set(changes) {
    if (rejectWrite) throw Error("test write failure");
    await new Promise(resolve => setTimeout(resolve, 15));
    Object.assign(data, structuredClone(changes));
  }
}}};
const testMaster = crypto.randomUUID();
await vault.createVault(testMaster);
const pair = await vault.generateAndStore("pair","example.test",words,18);
const [old] = await vault.exportEnvelopes();
await assert.rejects(vault.createVault(testMaster), /already exists/);
rejectWrite = true;
await assert.rejects(vault.generateAndStore("pair","example.test",words,18), /write failure/);
rejectWrite = false;
assert.equal((await vault.listRecords("")).length,1);
await vault.updateMetadata(pair.id,"example.test","edited","synthetic");
vault.lockVault();
await assert.rejects(vault.unlockVault("invalid-test-master"));
await vault.unlockVault(testMaster);
assert.equal((await vault.listRecords("edited")).length,1);
await vault.deleteRecord(pair.id);
for (let i=0; i<2; i++) await vault.importEnvelope(old.id,old.envelopeB64);
assert.equal((await vault.listRecords("")).length,0);
assert.equal((await vault.exportEnvelopes()).length,1);
await Promise.all(Array.from({length: 8}, () => vault.generateAndStore("pair","parallel.test",words,8)));
assert.equal((await vault.listRecords("parallel.test")).length,8);
vault.lockVault();
console.log("extension tests passed");

