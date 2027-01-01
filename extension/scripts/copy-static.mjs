import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
mkdirSync(join(root, "dist"), { recursive: true });
cpSync(join(root, "public"), join(root, "dist"), { recursive: true });
cpSync(join(root, "node_modules", "hash-wasm", "dist", "index.esm.js"), join(root, "dist", "hash-wasm.esm.js"));
writeFileSync(join(root, "dist", "english.txt"), readFileSync(join(root, "..", "protocol", "wordlists", "english.txt")));
