import { argon2id } from "./hash-wasm.esm.js";
import { b64, fromB64, hex, randomBytes, utf8 } from "./csprng.js";

function asBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export interface HistoryRecord {
  id: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  type: string;
  login: string | null;
  password: string | null;
  domain?: string | null;
  title?: string | null;
  note?: string | null;
  tombstone: boolean;
  deviceId: string;
  conflictOf?: string | null;
  origin: string;
}

export async function deriveKek(password: string, salt: Uint8Array, memoryKiB: number, iterations: number, parallelism: number): Promise<Uint8Array> {
  return argon2id({
    password,
    salt,
    parallelism,
    iterations,
    memorySize: memoryKiB,
    hashLength: 32,
    outputType: "binary"
  });
}

export async function aesEncrypt(keyBytes: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array }> {
  const key = await crypto.subtle.importKey("raw", asBuffer(keyBytes), "AES-GCM", false, ["encrypt"]);
  const nonce = randomBytes(12);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: asBuffer(nonce), additionalData: asBuffer(aad), tagLength: 128 }, key, asBuffer(plaintext)));
  return { nonce, ciphertext: sealed.slice(0, sealed.length - 16), tag: sealed.slice(sealed.length - 16) };
}

export async function aesDecrypt(keyBytes: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, tag: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", asBuffer(keyBytes), "AES-GCM", false, ["decrypt"]);
  const sealed = new Uint8Array(ciphertext.length + tag.length);
  sealed.set(ciphertext, 0);
  sealed.set(tag, ciphertext.length);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: asBuffer(nonce), additionalData: asBuffer(aad), tagLength: 128 }, key, sealed));
}

export async function sealRecord(vaultKey: Uint8Array, record: HistoryRecord): Promise<Uint8Array> {
  const plaintext = utf8(JSON.stringify(record));
  const box = await aesEncrypt(vaultKey, plaintext, utf8(`${record.id}|${record.version}`));
  const envelope = new Uint8Array(44 + box.ciphertext.length + 16);
  envelope.set(utf8("SG1\0"), 0);
  envelope[4] = 1;
  envelope[5] = 1;
  envelope.set(uuidBytes(record.id), 8);
  new DataView(envelope.buffer).setInt32(24, record.version, false);
  envelope.set(box.nonce, 28);
  new DataView(envelope.buffer).setInt32(40, box.ciphertext.length, false);
  envelope.set(box.ciphertext, 44);
  envelope.set(box.tag, 44 + box.ciphertext.length);
  return envelope;
}

export async function openRecord(vaultKey: Uint8Array, envelope: Uint8Array): Promise<HistoryRecord> {
  if (envelope.length < 60) throw new Error("Envelope is truncated.");
  const magic = new TextDecoder().decode(envelope.slice(0, 4));
  if (magic !== "SG1\0" || envelope[4] !== 1 || envelope[5] !== 1 || envelope[6] !== 0 || envelope[7] !== 0) {
    throw new Error("Unsupported envelope format.");
  }
  const view = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength);
  const id = bytesUuid(envelope.slice(8, 24));
  const version = view.getInt32(24, false);
  const cipherLength = view.getInt32(40, false);
  if (cipherLength < 0 || 44 + cipherLength + 16 !== envelope.length) {
    throw new Error("Envelope length mismatch.");
  }
  const nonce = envelope.slice(28, 40);
  const ciphertext = envelope.slice(44, 44 + cipherLength);
  const tag = envelope.slice(44 + cipherLength, 60 + cipherLength);
  const plaintext = await aesDecrypt(vaultKey, nonce, ciphertext, tag, utf8(`${id}|${version}`));
  const record = JSON.parse(new TextDecoder().decode(plaintext)) as HistoryRecord;
  if (record.id.toLowerCase() !== id.toLowerCase() || record.version !== version) {
    throw new Error("Envelope header does not match payload.");
  }
  return record;
}

export async function deterministicConflictId(localId: string, incomingHash: string): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", asBuffer(utf8(`sg-conflict|${localId.toLowerCase()}|${incomingHash.toLowerCase()}`))));
  const guidBytes = hash.slice(0, 16);
  guidBytes[6] = (guidBytes[6]! & 0x0f) | 0x50;
  guidBytes[8] = (guidBytes[8]! & 0x3f) | 0x80;
  return bytesUuid(guidBytes);
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", asBuffer(bytes))));
}

export function uuidBytes(id: string): Uint8Array {
  const hexId = id.replaceAll("-", "");
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hexId.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesUuid(bytes: Uint8Array): string {
  const hexId = hex(bytes);
  return `${hexId.slice(0, 8)}-${hexId.slice(8, 12)}-${hexId.slice(12, 16)}-${hexId.slice(16, 20)}-${hexId.slice(20)}`;
}

export { b64, fromB64 };
