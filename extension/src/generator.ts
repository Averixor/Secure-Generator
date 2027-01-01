import { pick, shuffle, uniform } from "./csprng.js";

export type GenerateMode = "login" | "password" | "pair";
export type PasswordKind = "characters" | "pin" | "passphrase";
export type LoginKind = "words" | "alnum" | "custom";

export interface PasswordOptions {
  kind: PasswordKind;
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  minUpper: number;
  minLower: number;
  minDigits: number;
  minSymbols: number;
  symbolSet: string;
  pinLength: number;
  wordCount: number;
  wordSeparator: string;
  passphraseAddNumber: boolean;
  passphraseAddSymbol: boolean;
}

export interface LoginOptions {
  mixed?: boolean;
  kind: LoginKind;
  length: number;
  wordCount: number;
  wordSeparator: string;
  appendDigits: boolean;
  digitCount: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  customCharset: string;
  prefix: string;
  suffix: string;
}

export const defaultPassword = (): PasswordOptions => ({
  kind: "characters",
  length: 20,
  upper: true,
  lower: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: true,
  minUpper: 1,
  minLower: 1,
  minDigits: 1,
  minSymbols: 1,
  symbolSet: "!@#$%^&*()-_=+[]{};:,.?/",
  pinLength: 6,
  wordCount: 6,
  wordSeparator: "-",
  passphraseAddNumber: true,
  passphraseAddSymbol: false
});

export const defaultLogin = (): LoginOptions => ({
  kind: "words",
  length: 12,
  wordCount: 2,
  wordSeparator: ".",
  appendDigits: true,
  digitCount: 2,
  lower: true,
  upper: false,
  digits: true,
  customCharset: "abcdefghijklmnopqrstuvwxyz0123456789",
  prefix: "",
  suffix: ""
});

const AMBIGUOUS = "O0Il1|";

export function generatePassword(options: PasswordOptions, words: readonly string[]): string {
  switch (options.kind) {
    case "characters":
      return characterPassword(options);
    case "pin":
      return pin(options.pinLength);
    case "passphrase":
      return passphrase(options, words);
    default: {
      const neverKind: never = options.kind;
      throw new Error(`Unsupported password kind: ${neverKind}`);
    }
  }
}

export function generateLogin(options: LoginOptions, words: readonly string[]): string {
  if (options.mixed) return characterPassword(mixedOptions(options.length));
  let core: string;
  switch (options.kind) {
    case "words":
      core = wordLogin(options, words);
      break;
    case "alnum":
      core = charsetLogin(options.length, alnum(options));
      break;
    case "custom":
      core = charsetLogin(options.length, [...new Set(options.customCharset.split(""))]);
      break;
    default: {
      const neverKind: never = options.kind;
      throw new Error(`Unsupported login kind: ${neverKind}`);
    }
  }
  const login = options.prefix + core + options.suffix;
  if (login.length < 1 || login.length > 128) {
    throw new Error("Login length after prefix and suffix must be between 1 and 128.");
  }
  return login;
}

function characterPassword(options: PasswordOptions): string {
  if (options.length < 4 || options.length > 256) {
    throw new Error("Password length must be between 4 and 256.");
  }
  const classes: { alphabet: string[]; minimum: number; name: string }[] = [];
  if (options.upper) classes.push({ alphabet: filter("ABCDEFGHIJKLMNOPQRSTUVWXYZ", options.excludeAmbiguous), minimum: options.minUpper, name: "uppercase" });
  if (options.lower) classes.push({ alphabet: filter("abcdefghijklmnopqrstuvwxyz", options.excludeAmbiguous), minimum: options.minLower, name: "lowercase" });
  if (options.digits) classes.push({ alphabet: filter("0123456789", options.excludeAmbiguous), minimum: options.minDigits, name: "digits" });
  if (options.symbols) classes.push({ alphabet: filter(options.symbolSet, options.excludeAmbiguous), minimum: options.minSymbols, name: "symbols" });
  if (classes.length === 0) throw new Error("Select at least one password character class.");
  for (const item of classes) {
    if (item.alphabet.length === 0) throw new Error(`Character class '${item.name}' is empty after filters.`);
    if (item.minimum < 0) throw new Error(`Minimum for '${item.name}' cannot be negative.`);
  }
  const required = classes.reduce((sum, item) => sum + item.minimum, 0);
  if (required > options.length) throw new Error("Minimum character counts exceed password length.");
  const chars: string[] = [];
  for (const item of classes) {
    for (let i = 0; i < item.minimum; i++) chars.push(pick(item.alphabet));
  }
  const union = [...new Set(classes.flatMap((item) => item.alphabet))];
  while (chars.length < options.length) chars.push(pick(union));
  shuffle(chars);
  const password = chars.join("");
  for (const item of classes) {
    const count = [...password].filter((ch) => item.alphabet.includes(ch)).length;
    if (count < item.minimum) throw new Error("Generated password failed constraint verification.");
  }
  return password;
}

function pin(length: number): string {
  if (length < 4 || length > 32) throw new Error("PIN length must be between 4 and 32.");
  const digits = "0123456789";
  let out = "";
  for (let i = 0; i < length; i++) out += digits[uniform(10)];
  return out;
}

function passphrase(options: PasswordOptions, words: readonly string[]): string {
  if (options.wordCount < 3 || options.wordCount > 12) throw new Error("Passphrase word count must be between 3 and 12.");
  const parts: string[] = [];
  for (let i = 0; i < options.wordCount; i++) parts.push(pick(words));
  let phrase = parts.join(options.wordSeparator);
  if (options.passphraseAddNumber) phrase += String(uniform(10));
  if (options.passphraseAddSymbol) phrase += pick(["!", "@", "#", "$", "%", "^", "&", "*"]);
  return phrase;
}

function wordLogin(options: LoginOptions, words: readonly string[]): string {
  if (options.wordCount < 1 || options.wordCount > 6) throw new Error("Login word count must be between 1 and 6.");
  const parts: string[] = [];
  for (let i = 0; i < options.wordCount; i++) parts.push(pick(words));
  let login = parts.join(options.wordSeparator);
  if (options.appendDigits) {
    if (options.digitCount < 1 || options.digitCount > 8) throw new Error("Login digit count must be between 1 and 8.");
    for (let i = 0; i < options.digitCount; i++) login += String(uniform(10));
  }
  return login;
}

function charsetLogin(length: number, alphabet: string[]): string {
  if (length < 1 || length > 64) throw new Error("Login core length must be between 1 and 64.");
  if (alphabet.length === 0) throw new Error("Login character set is empty.");
  let out = "";
  for (let i = 0; i < length; i++) out += pick(alphabet);
  return out;
}

function alnum(options: LoginOptions): string[] {
  const chars: string[] = [];
  if (options.lower) chars.push(..."abcdefghijklmnopqrstuvwxyz".split(""));
  if (options.upper) chars.push(..."ABCDEFGHIJKLMNOPQRSTUVWXYZ".split(""));
  if (options.digits) chars.push(..."0123456789".split(""));
  return [...new Set(chars)];
}

function filter(source: string, excludeAmbiguous: boolean): string[] {
  const chars = [...new Set(source.split(""))];
  return excludeAmbiguous ? chars.filter((ch) => !AMBIGUOUS.includes(ch)) : chars;
}

export function mixedOptions(length: number): PasswordOptions {
  const symbolSet = Array.from({length:94}, (_,i)=>String.fromCharCode(33+i))
    .filter(c => !/[a-z0-9]/i.test(c)).join("");
  return { ...defaultPassword(), length, excludeAmbiguous: false, symbolSet };
}
