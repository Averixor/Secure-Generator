export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function uniform(exclusiveUpperBound: number): number {
  if (exclusiveUpperBound <= 0) {
    throw new Error("uniform bound must be positive");
  }
  if (exclusiveUpperBound === 1) {
    return 0;
  }
  const bound = exclusiveUpperBound >>> 0;
  const range = 0x100000000;
  const limit = range - (range % bound);
  const raw = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(raw);
    const value = raw[0]!;
    if (value < limit) {
      return value % bound;
    }
  }
}

export function shuffle<T>(items: T[]): void {
  for (let i = items.length - 1; i > 0; i--) {
    const j = uniform(i + 1);
    const tmp = items[i]!;
    items[i] = items[j]!;
    items[j] = tmp;
  }
}

export function pick<T>(items: readonly T[]): T {
  if (items.length === 0) {
    throw new Error("empty set");
  }
  return items[uniform(items.length)]!;
}

export function uuid(): string {
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function b64(bytes: Uint8Array): string {
  let text = "";
  bytes.forEach((b) => {
    text += String.fromCharCode(b);
  });
  return btoa(text);
}

export function fromB64(value: string): Uint8Array {
  const text = atob(value);
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    out[i] = text.charCodeAt(i);
  }
  return out;
}

export function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
