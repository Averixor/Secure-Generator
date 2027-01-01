import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateLogin, generatePassword, defaultLogin, defaultPassword } from "../dist/generator.js";
import { openRecord, deriveKek } from "../dist/crypto.js";

const words = readFileSync(new URL("../../protocol/wordlists/english.txt", import.meta.url), "utf8").split(/\r?\n/).filter(Boolean);
const vectors = JSON.parse(readFileSync(new URL("../../protocol/vectors/crypto-v1.json", import.meta.url), "utf8"));

test("password constraints", () => {
  const password = generatePassword(defaultPassword(), words);
  assert.equal(password.length, 20);
  assert.throws(() => generatePassword({ ...defaultPassword(), length: 4, minUpper: 2, minLower: 2, minDigits: 2, minSymbols: 2 }, words));
});

test("login prefix suffix", () => {
  const login = generateLogin({ ...defaultLogin(), prefix: "u_", suffix: "_x" }, words);
  assert.equal(login.startsWith("u_"), true);
  assert.equal(login.endsWith("_x"), true);
});

test("opens Windows envelope vector", async () => {
  const envelope = Uint8Array.from(vectors.envelopeHex.match(/../g).map((byte) => parseInt(byte, 16)));
  const vaultKey = Uint8Array.from(vectors.vaultKeyHex.match(/../g).map((byte) => parseInt(byte, 16)));
  const record = await openRecord(vaultKey, envelope);
  assert.equal(record.login, "maple.river42");
  assert.equal(record.password, "Vector-Pass-9!");
  assert.equal(record.domain, "example.test");
});

test("argon2id test vector", async () => {
  const salt = Uint8Array.from(vectors.argon2id.saltHex.match(/../g).map((byte) => parseInt(byte, 16)));
  const kek = await deriveKek(vectors.argon2id.password, salt, 8192, 1, 1);
  const hex = [...kek].map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(hex, vectors.argon2id.testOnly.kekHex);
});
