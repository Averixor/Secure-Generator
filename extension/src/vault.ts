import { b64, fromB64, randomBytes, utf8, uuid } from "./csprng.js";
import { aesDecrypt, aesEncrypt, deriveKek, deterministicConflictId, HistoryRecord, openRecord, sealRecord, sha256Hex } from "./crypto.js";
import { defaultLogin, defaultPassword, generateLogin, generatePassword, GenerateMode } from "./generator.js";

export interface VaultHeader {
  protocol: string;
  formatVersion: number;
  kdf: { alg: string; saltB64: string; memoryKiB: number; iterations: number; parallelism: number; hashLength: number };
  wrappedVaultKey: { nonceB64: string; ciphertextB64: string; tagB64: string };
  createdAt: string;
}

const HEADER_KEY = "sg.header";
const RECORDS_KEY = "sg.records";
const DEVICE_KEY = "sg.device";
const SETTINGS_KEY = "sg.settings";

export interface ExtensionSettings {
  language: string;
  theme: string;
}

export async function readSettings(): Promise<ExtensionSettings> {
  const stored = await chrome.storage.local.get(SETTINGS_KEY);
  const value = (stored[SETTINGS_KEY] ?? {}) as Partial<ExtensionSettings>;
  return {
    language: value.language === "en" || value.language === "ru" || value.language === "uk" ? value.language : "uk",
    theme: typeof value.theme === "string" ? value.theme : "system"
  };
}

export async function saveSettings(settings: ExtensionSettings): Promise<void> {
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
}

// The entire encrypted record map is one storage value. Serialize the
// read/modify/write cycle across all popup and extension-page contexts.
let sessionNonce: string | null = null;

function serialized<T extends unknown[], R>(operation: (...args: T) => Promise<R>, needsSession = true) {
  return async (...args: T): Promise<R> => {
    const session = sessionNonce;
    return await navigator.locks.request("sg-vault-storage", async () => {
      if (needsSession) {
        const data = await chrome.storage.local.get(HEADER_KEY);
        const current = data[HEADER_KEY] as VaultHeader | undefined;
        if (!session || session !== sessionNonce || current?.wrappedVaultKey.nonceB64 !== session) {
          throw new Error("Vault changed. Unlock again.");
        }
      }
      return operation(...args);
    });
  };
}

let vaultKey: Uint8Array | null = null;
let deviceId = "";
let masterPasswordMemory: string | null = null;

export async function loadDeviceId(): Promise<string> {
  const stored = await chrome.storage.local.get(DEVICE_KEY);
  if (typeof stored[DEVICE_KEY] === "string") {
    deviceId = stored[DEVICE_KEY] as string;
    return deviceId;
  }
  deviceId = uuid();
  await chrome.storage.local.set({ [DEVICE_KEY]: deviceId });
  return deviceId;
}

export async function vaultExists(): Promise<boolean> {
  const stored = await chrome.storage.local.get(HEADER_KEY);
  return Boolean(stored[HEADER_KEY]);
}

async function createVaultUnlocked(password: string): Promise<void> {
  if (await vaultExists()) throw new Error("Vault already exists");
  const salt = randomBytes(16);
  const kek = await deriveKek(password, salt, 65536, 3, 1);
  const key = randomBytes(32);
  const wrapped = await aesEncrypt(kek, key, utf8("vault-key|1"));
  const header: VaultHeader = {
    protocol: "secure-generator/1",
    formatVersion: 1,
    kdf: { alg: "argon2id", saltB64: b64(salt), memoryKiB: 65536, iterations: 3, parallelism: 1, hashLength: 32 },
    wrappedVaultKey: { nonceB64: b64(wrapped.nonce), ciphertextB64: b64(wrapped.ciphertext), tagB64: b64(wrapped.tag) },
    createdAt: new Date().toISOString()
  };
  await chrome.storage.local.set({ [HEADER_KEY]: header, [RECORDS_KEY]: {} });
  vaultKey = key;
  sessionNonce = header.wrappedVaultKey.nonceB64;
  masterPasswordMemory = password;
  await loadDeviceId();
}

async function unlockVaultUnlocked(password: string): Promise<void> {
  const stored = await chrome.storage.local.get(HEADER_KEY);
  const header = stored[HEADER_KEY] as VaultHeader;
  if (header.formatVersion !== 1) throw new Error("Unsupported vault format.");
  const kek = await deriveKek(password, fromB64(header.kdf.saltB64), header.kdf.memoryKiB, header.kdf.iterations, header.kdf.parallelism);
  vaultKey = await aesDecrypt(kek, fromB64(header.wrappedVaultKey.nonceB64), fromB64(header.wrappedVaultKey.ciphertextB64), fromB64(header.wrappedVaultKey.tagB64), utf8("vault-key|1"));
  sessionNonce = header.wrappedVaultKey.nonceB64;
  masterPasswordMemory = password;
  await loadDeviceId();
}

function keysEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

function samePayload(local: HistoryRecord, incoming: HistoryRecord): boolean {
  return local.version === incoming.version
    && local.tombstone === incoming.tombstone
    && local.type === incoming.type
    && (local.login ?? null) === (incoming.login ?? null)
    && (local.password ?? null) === (incoming.password ?? null)
    && (local.domain ?? null) === (incoming.domain ?? null)
    && (local.title ?? null) === (incoming.title ?? null)
    && (local.note ?? null) === (incoming.note ?? null)
    && (local.conflictOf ?? null) === (incoming.conflictOf ?? null);
}

async function adoptVaultKeyUnlocked(key: Uint8Array): Promise<void> {
  if (!masterPasswordMemory) throw new Error("Unlock the extension vault before syncing.");
  if (!vaultKey) throw new Error("Vault is locked.");
  if (keysEqual(vaultKey, key)) {
    return;
  }
  const stored = await chrome.storage.local.get([HEADER_KEY, RECORDS_KEY]);
  const header = stored[HEADER_KEY] as VaultHeader;
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  const opened: HistoryRecord[] = [];
  for (const envelopeB64 of Object.values(records)) {
    opened.push(await openRecord(vaultKey, fromB64(envelopeB64)));
  }
  const salt = fromB64(header.kdf.saltB64);
  const kek = await deriveKek(masterPasswordMemory, salt, header.kdf.memoryKiB, header.kdf.iterations, header.kdf.parallelism);
  const wrapped = await aesEncrypt(kek, key, utf8("vault-key|1"));
  header.wrappedVaultKey = { nonceB64: b64(wrapped.nonce), ciphertextB64: b64(wrapped.ciphertext), tagB64: b64(wrapped.tag) };
  const resealed: Record<string, string> = {};
  for (const record of opened) {
    resealed[record.id] = b64(await sealRecord(key, record));
  }
  await chrome.storage.local.set({ [HEADER_KEY]: header, [RECORDS_KEY]: resealed });
  sessionNonce = header.wrappedVaultKey.nonceB64;
  vaultKey.fill(0);
  vaultKey = key;
}

export function lockVault(): void {
  if (vaultKey) vaultKey.fill(0);
  sessionNonce = null;
  vaultKey = null;
  masterPasswordMemory = null;
}

export function isUnlocked(): boolean {
  return vaultKey !== null;
}

async function generateAndStoreUnlocked(
  mode: GenerateMode,
  domain: string,
  words: string[],
  length: number,
  passwordOpts = defaultPassword(),
  loginOpts = defaultLogin()
): Promise<HistoryRecord> {
  if (!vaultKey) throw new Error("Vault is locked.");
  passwordOpts.length = length;
  const login = mode === "password" ? null : generateLogin(loginOpts, words);
  const password = mode === "login" ? null : generatePassword(passwordOpts, words);
  const now = new Date().toISOString();
  const record: HistoryRecord = {
    id: uuid(),
    version: 1,
    createdAt: now,
    updatedAt: now,
    type: mode,
    login,
    password,
    domain: domain || null,
    tombstone: false,
    deviceId,
    origin: "generated"
  };
  const envelope = await sealRecord(vaultKey, record);
  const stored = await chrome.storage.local.get(RECORDS_KEY);
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  records[record.id] = b64(envelope);
  await chrome.storage.local.set({ [RECORDS_KEY]: records });
  return record;
}

async function updateMetadataUnlocked(id: string, domain: string, title: string, note: string): Promise<void> {
  if (!vaultKey) throw new Error("Vault is locked.");
  const stored = await chrome.storage.local.get(RECORDS_KEY);
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  const raw = records[id];
  if (!raw) throw new Error("Record not found.");
  const current = await openRecord(vaultKey, fromB64(raw));
  current.domain = domain || null;
  current.title = title || null;
  current.note = note || null;
  current.version += 1;
  current.updatedAt = new Date().toISOString();
  current.origin = "edited";
  records[id] = b64(await sealRecord(vaultKey, current));
  await chrome.storage.local.set({ [RECORDS_KEY]: records });
}

async function deleteRecordUnlocked(id: string): Promise<void> {
  if (!vaultKey) throw new Error("Vault is locked.");
  const stored = await chrome.storage.local.get(RECORDS_KEY);
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  const raw = records[id];
  if (!raw) throw new Error("Record not found.");
  const current = await openRecord(vaultKey, fromB64(raw));
  current.tombstone = true;
  current.login = null;
  current.password = null;
  current.note = null;
  current.version += 1;
  current.updatedAt = new Date().toISOString();
  records[id] = b64(await sealRecord(vaultKey, current));
  await chrome.storage.local.set({ [RECORDS_KEY]: records });
}

export async function listRecords(query: string): Promise<HistoryRecord[]> {
  if (!vaultKey) throw new Error("Vault is locked.");
  const stored = await chrome.storage.local.get(RECORDS_KEY);
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  const out: HistoryRecord[] = [];
  for (const envelopeB64 of Object.values(records)) {
    try {
      const record = await openRecord(vaultKey, fromB64(envelopeB64));
      if (record.tombstone) continue;
      const blob = [record.login, record.password, record.domain, record.title, record.note, record.type].filter(Boolean).join("\n").toLowerCase();
      if (!query || blob.includes(query.toLowerCase())) out.push(record);
    } catch {
      // Skip unreadable envelopes so the History tab stays usable.
    }
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function exportEnvelopes(): Promise<{ id: string; envelopeB64: string }[]> {
  const stored = await chrome.storage.local.get(RECORDS_KEY);
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  return Object.entries(records).map(([id, envelopeB64]) => ({ id, envelopeB64 }));
}

async function importEnvelopeUnlocked(id: string, envelopeB64: string): Promise<void> {
  if (!vaultKey) throw new Error("Vault is locked.");
  const incomingBytes = fromB64(envelopeB64);
  const incoming = await openRecord(vaultKey, incomingBytes);
  const stored = await chrome.storage.local.get(RECORDS_KEY);
  const records = (stored[RECORDS_KEY] ?? {}) as Record<string, string>;
  const existingB64 = records[incoming.id] ?? records[id];
  if (!existingB64) {
    records[incoming.id] = envelopeB64;
    await chrome.storage.local.set({ [RECORDS_KEY]: records });
    return;
  }
  const local = await openRecord(vaultKey, fromB64(existingB64));
  if (local.tombstone && !incoming.tombstone) return;
  if (incoming.tombstone && !local.tombstone) {
    records[incoming.id] = envelopeB64;
    await chrome.storage.local.set({ [RECORDS_KEY]: records });
    return;
  }
  if (incoming.version < local.version) return;
  if (incoming.version === local.version) {
    const incomingHash = await sha256Hex(incomingBytes);
    const localHash = await sha256Hex(fromB64(existingB64));
    if (localHash === incomingHash || samePayload(local, incoming)) return;
    const conflictId = await deterministicConflictId(local.id, incomingHash);
    if (records[conflictId]) return;
    const copy: HistoryRecord = { ...incoming, id: conflictId, conflictOf: local.id, origin: "conflict", version: 1 };
    records[copy.id] = b64(await sealRecord(vaultKey, copy));
    await chrome.storage.local.set({ [RECORDS_KEY]: records });
    return;
  }
  records[incoming.id] = envelopeB64;
  await chrome.storage.local.set({ [RECORDS_KEY]: records });
}

export const createVault = serialized(createVaultUnlocked, false);
export const unlockVault = serialized(unlockVaultUnlocked, false);
export const generateAndStore = serialized(generateAndStoreUnlocked);
export const updateMetadata = serialized(updateMetadataUnlocked);
export const deleteRecord = serialized(deleteRecordUnlocked);
export const adoptVaultKey = serialized(adoptVaultKeyUnlocked);
export const importEnvelope = serialized(importEnvelopeUnlocked);

