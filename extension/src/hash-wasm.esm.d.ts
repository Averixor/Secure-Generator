export function argon2id(options: {
  password: string | Uint8Array;
  salt: Uint8Array;
  parallelism: number;
  iterations: number;
  memorySize: number;
  hashLength: number;
  outputType: "binary";
}): Promise<Uint8Array>;
