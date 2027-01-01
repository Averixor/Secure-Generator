import { adoptVaultKey, createVault, deleteRecord, generateAndStore, listRecords, lockVault, readSettings, saveSettings, unlockVault, updateMetadata, vaultExists, exportEnvelopes, importEnvelope } from "./vault.js";
import { defaultLogin, mixedOptions } from "./generator.js";
import { fromB64 } from "./csprng.js";

const $ = (id: string) => document.getElementById(id)!;

let words: string[] = [];
let clearTimer: number | undefined;
let owned: { token: string; value: string } | undefined;
const markerType = "web application/x-secure-generator-id";
let selectedHistoryId = "";
let selectedHistoryLogin = "";
let selectedHistoryPassword = "";
let currentLanguage = "uk";

const tables: Record<string, Record<string, string>> = {
  uk: {
    unlock: "Розблокувати", create: "Створити сховище", generate: "Згенерувати", history: "Історія", settings: "Налаштування",
    lock: "Заблокувати", sync: "Синхронізація з Windows", saveMeta: "Зберегти", delete: "Видалити", copyLogin: "Копіювати логін",
    copyPassword: "Копіювати пароль", copyBoth: "Копіювати обидва", useTab: "Домен вкладки", clipPerm: "Дозволити перевірку буфера",
    master: "Майстер-пароль", confirm: "Повтор пароля", pair: "Логін і пароль", login: "Логін", password: "Пароль",
    domain: "Сайт або застосунок", loginWords: "Логін: слова", loginAlnum: "Логін: літери й цифри", loginCustom: "Логін: власний набір",
    loginLength: "Довжина логіна / слова", loginPrefix: "Префікс логіна", loginSuffix: "Суфікс логіна", customCharset: "Власний набір символів",
    passChars: "Пароль: символи", passPin: "Пароль: PIN", passPhrase: "Пароль: фраза", length: "Довжина", pinLength: "Довжина PIN",
    passphraseWords: "Кількість слів фрази", symbols: "Символи", ambiguous: "Виключити неоднозначні", minUpper: "Мін. великі",
    minLower: "Мін. малі", minDigits: "Мін. цифри", minSymbols: "Мін. символи", search: "Пошук", title: "Назва", note: "Нотатка",
    language: "Мова", theme: "Тема", themeSystem: "Системна", themeLight: "Світла", themeDark: "Темна", domainShort: "Домен",
    clipHint: "Автоочищення працює, поки відкрите вікно розширення і надано читання буфера. Чужі дані буфера не змінюються.",
    saved: "Збережено в зашифровану історію.", generateFailed: "Не вдалося згенерувати", saveFailed: "Не вдалося зберегти",
    savedMeta: "Збережено.", deleted: "Видалено.", deleteFailed: "Не вдалося видалити", deleteConfirm: "Видалити цей запис?",
    minPassword: "Використайте щонайменше 10 символів.", mismatch: "Паролі не збігаються.", unlockFailed: "Не вдалося розблокувати",
    clipOn: "Перевірку належності буфера увімкнено.", clipDenied: "Дозвіл відхилено; автоочищення вимкнене.",
    clipUnavailable: "Дозвіл на буфер недоступний.", windowsLocked: "Застосунок Windows недоступний або сховище заблоковане.",
    keyUnavailable: "Ключ сховища Windows недоступний.", sendFailed: "Не вдалося надіслати локальний конверт у Windows.",
    readFailed: "Не вдалося прочитати конверти Windows.", synced: "Синхронізовано зашифровані конверти.", nativeFailed: "Синхронізація не вдалася."
  },
  en: {
    unlock: "Unlock", create: "Create vault", generate: "Generate", history: "History", settings: "Settings",
    lock: "Lock", sync: "Sync with Windows app", saveMeta: "Save metadata", delete: "Delete", copyLogin: "Copy login",
    copyPassword: "Copy password", copyBoth: "Copy both", useTab: "Use current tab domain", clipPerm: "Allow clipboard ownership check",
    master: "Master password", confirm: "Confirm password", pair: "Login and password", login: "Login", password: "Password",
    domain: "Site or app", loginWords: "Login: words", loginAlnum: "Login: letters and digits", loginCustom: "Login: custom charset",
    loginLength: "Login length / words", loginPrefix: "Login prefix", loginSuffix: "Login suffix", customCharset: "Custom charset",
    passChars: "Password: characters", passPin: "Password: PIN", passPhrase: "Password: passphrase", length: "Length", pinLength: "PIN length",
    passphraseWords: "Passphrase words", symbols: "Symbols", ambiguous: "Exclude ambiguous", minUpper: "Min upper",
    minLower: "Min lower", minDigits: "Min digits", minSymbols: "Min symbols", search: "Search", title: "Title", note: "Note",
    language: "Language", theme: "Theme", themeSystem: "System", themeLight: "Light", themeDark: "Dark", domainShort: "Domain",
    clipHint: "Auto-clear runs while popup is open if clipboard-read is granted. Foreign clipboard data is never overwritten.",
    saved: "Saved to encrypted history.", generateFailed: "Generate failed", saveFailed: "Save failed",
    savedMeta: "Saved.", deleted: "Deleted.", deleteFailed: "Delete failed", deleteConfirm: "Delete this record?",
    minPassword: "Use at least 10 characters.", mismatch: "Passwords do not match.", unlockFailed: "Unlock failed",
    clipOn: "Clipboard ownership check enabled.", clipDenied: "Permission denied; auto-clear stays disabled.",
    clipUnavailable: "Clipboard permission unavailable.", windowsLocked: "Windows app is not reachable or vault is locked.",
    keyUnavailable: "Windows vault key is unavailable.", sendFailed: "Failed to send a local envelope to Windows.",
    readFailed: "Failed to read Windows envelopes.", synced: "Synced encrypted envelopes.", nativeFailed: "Native sync failed."
  },
  ru: {
    unlock: "Разблокировать", create: "Создать хранилище", generate: "Сгенерировать", history: "История", settings: "Настройки",
    lock: "Блокировать", sync: "Синхронизация с Windows", saveMeta: "Сохранить", delete: "Удалить", copyLogin: "Копировать логин",
    copyPassword: "Копировать пароль", copyBoth: "Копировать оба", useTab: "Домен вкладки", clipPerm: "Разрешить проверку буфера",
    master: "Мастер-пароль", confirm: "Повтор пароля", pair: "Логин и пароль", login: "Логин", password: "Пароль",
    domain: "Сайт или приложение", loginWords: "Логин: слова", loginAlnum: "Логин: буквы и цифры", loginCustom: "Логин: свой набор",
    loginLength: "Длина логина / слова", loginPrefix: "Префикс логина", loginSuffix: "Суффикс логина", customCharset: "Свой набор символов",
    passChars: "Пароль: символы", passPin: "Пароль: PIN", passPhrase: "Пароль: фраза", length: "Длина", pinLength: "Длина PIN",
    passphraseWords: "Число слов фразы", symbols: "Символы", ambiguous: "Исключить неоднозначные", minUpper: "Мин. заглавные",
    minLower: "Мин. строчные", minDigits: "Мин. цифры", minSymbols: "Мин. символы", search: "Поиск", title: "Название", note: "Заметка",
    language: "Язык", theme: "Тема", themeSystem: "Системная", themeLight: "Светлая", themeDark: "Тёмная", domainShort: "Домен",
    clipHint: "Автоочистка работает, пока открыто окно расширения и разрешено чтение буфера. Чужие данные буфера не изменяются.",
    saved: "Сохранено в зашифрованную историю.", generateFailed: "Не удалось сгенерировать", saveFailed: "Не удалось сохранить",
    savedMeta: "Сохранено.", deleted: "Удалено.", deleteFailed: "Не удалось удалить", deleteConfirm: "Удалить эту запись?",
    minPassword: "Используйте не меньше 10 символов.", mismatch: "Пароли не совпадают.", unlockFailed: "Не удалось разблокировать",
    clipOn: "Проверка принадлежности буфера включена.", clipDenied: "Разрешение отклонено; автоочистка отключена.",
    clipUnavailable: "Разрешение буфера недоступно.", windowsLocked: "Приложение Windows недоступно или хранилище заблокировано.",
    keyUnavailable: "Ключ хранилища Windows недоступен.", sendFailed: "Не удалось отправить локальный конверт в Windows.",
    readFailed: "Не удалось прочитать конверты Windows.", synced: "Синхронизированы зашифрованные конверты.", nativeFailed: "Синхронизация не удалась."
  }
};

function t(key: string): string {
  const table = tables[currentLanguage] ?? tables.uk;
  return table[key] ?? tables.uk[key] ?? key;
}

async function loadWords(): Promise<void> {
  const text = await (await fetch("english.txt")).text();
  words = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function applyLanguage(language: string): void {
  currentLanguage = language === "en" || language === "ru" || language === "uk" ? language : "uk";
  document.documentElement.lang = currentLanguage;
  const labels = currentLanguage === "ru" ? ["Генератор","Пароли","Лёгкий","Средний","Сложный"]
    : currentLanguage === "en" ? ["Generator","Passwords","Easy","Medium","Complex"]
    : ["Генератор","Паролі","Легкий","Середній","Складний"];
  $("loginLevelCaption").textContent = t("login");
  $("passwordLevelCaption").textContent = t("password");
  document.querySelectorAll<HTMLElement>("[data-level]").forEach(el => el.textContent = labels[Number(el.dataset.level)+2]);
  $("unlockBtn").textContent = $("confirmWrap").hidden ? t("unlock") : t("create");
  document.querySelectorAll("button[data-tab]").forEach((button) => {
    const tab = (button as HTMLButtonElement).dataset.tab;
    if (tab === "gen") button.textContent = labels[0];
    if (tab === "hist") button.textContent = labels[1];
    if (tab === "set") button.setAttribute("aria-label", t("settings"));
  });
  $("generateBtn").textContent = t("generate");
  $("lockBtn").textContent = t("lock");
  $("nativeSync").textContent = t("sync");
  $("saveMeta").textContent = t("saveMeta");
  $("deleteHist").textContent = t("delete");
  $("copyLogin").textContent = t("copyLogin");
  $("copyPassword").textContent = t("copyPassword");
  $("copyBoth").textContent = t("copyBoth");
  $("copyHistLogin").textContent = t("copyLogin");
  $("copyHistPassword").textContent = t("copyPassword");
  $("useTab").textContent = t("useTab");
  $("grantClipboardRead").textContent = t("clipPerm");
  $("masterLabel").textContent = t("master");
  $("confirmLabel").textContent = t("confirm");
  $("languageLabel").textContent = t("language");
  $("themeLabel").textContent = t("theme");
  $("clipHint").textContent = t("clipHint");
  ($("domain") as HTMLInputElement).placeholder = t("domain");
  ($("search") as HTMLInputElement).placeholder = t("search");
  ($("histTitle") as HTMLInputElement).placeholder = t("title");
  ($("histDomain") as HTMLInputElement).placeholder = t("domainShort");
  ($("histNote") as HTMLInputElement).placeholder = t("note");
  const theme = $("theme") as HTMLSelectElement;
  theme.options[0].text = t("themeSystem");
  theme.options[1].text = t("themeLight");
  theme.options[2].text = t("themeDark");
}

function applyTheme(theme: string): void {
  const dark = theme === "dark" || (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.body.classList.toggle("dark", dark);
}

function showApp(): void {
  $("unlock").hidden = true;
  $("app").hidden = false;
}

async function refreshHistory(): Promise<void> {
  const items = await listRecords(($("search") as HTMLInputElement).value);
  const list = $("history");
  list.innerHTML = "";
  for (const item of items) {
    const li = document.createElement("li");
    li.textContent = `${item.createdAt} ${item.type} ${item.domain ?? ""} ${item.login ?? ""}`;
    li.addEventListener("click", () => {
      selectedHistoryId = item.id;
      selectedHistoryLogin = item.login ?? "";
      selectedHistoryPassword = item.password ?? "";
      const field = $("histPassword") as HTMLInputElement;
      field.hidden = false;
      field.type = "password";
      field.value = selectedHistoryPassword;
      ($("histTitle") as HTMLInputElement).value = item.title ?? "";
      ($("histDomain") as HTMLInputElement).value = item.domain ?? "";
      ($("histNote") as HTMLInputElement).value = item.note ?? "";
    });
    list.appendChild(li);
  }
}

async function clearClipboardIfOwned(): Promise<void> {
  const copy = owned;
  if (!copy) return;
  try {
    const granted = await navigator.permissions.query({ name: "clipboard-read" as PermissionName });
    if (granted.state !== "granted") return;
    const items = await navigator.clipboard.read();
    if (items.length !== 1 || !items[0].types.includes(markerType)) return;
    const token = await (await items[0].getType(markerType)).text();
    if (token !== copy.token) return;
    const text = await (await items[0].getType("text/plain")).text();
    if (owned === copy && text === copy.value) await navigator.clipboard.writeText("");
  } catch {
    // Ownership cannot be verified; leave the clipboard unchanged.
  } finally {
    if (owned === copy) owned = undefined;
  }
}

async function copyOwned(value: string): Promise<void> {
  if (!value) return;
  const copy = { token: crypto.randomUUID(), value };
  owned = undefined;
  if (clearTimer) window.clearTimeout(clearTimer);
  try {
    await navigator.clipboard.write([new ClipboardItem({
      "text/plain": new Blob([value], { type: "text/plain" }),
      [markerType]: new Blob([copy.token], { type: markerType.slice(4) })
    })]);
  } catch {
    // Plain text alone cannot establish ownership.
    await navigator.clipboard.writeText(value);
    return;
  }
  owned = copy;
  if (clearTimer) window.clearTimeout(clearTimer);
  clearTimer = window.setTimeout(() => {
    if (owned === copy) void clearClipboardIfOwned();
  }, 30000);
}

function clearHistorySelection(): void {
  $("histPassword").hidden = true;
  ($("histPassword") as HTMLInputElement).value = "";
  selectedHistoryId = "";
  selectedHistoryLogin = "";
  selectedHistoryPassword = "";
  ($("histTitle") as HTMLInputElement).value = "";
  ($("histDomain") as HTMLInputElement).value = "";
  ($("histNote") as HTMLInputElement).value = "";
}

document.addEventListener("DOMContentLoaded", async () => {
  await loadWords();
  const settings = await readSettings();
  ($("lang") as HTMLSelectElement).value = settings.language;
  ($("theme") as HTMLSelectElement).value = settings.theme;
  applyTheme(settings.theme);
  let exists = await vaultExists();
  $("confirmWrap").hidden = exists;
  applyLanguage(settings.language);
  $("unlockBtn").addEventListener("click", async () => {
    try {
      const master = ($("master") as HTMLInputElement).value;
      if (!exists) {
        if (master.length < 10) throw new Error(t("minPassword"));
        if (master !== ($("confirm") as HTMLInputElement).value) throw new Error(t("mismatch"));
        await createVault(master);
        exists = true;
        $("confirmWrap").hidden = true;
        $("unlockBtn").textContent = t("unlock");
      } else {
        await unlockVault(master);
      }
      ($("master") as HTMLInputElement).value = "";
      ($("confirm") as HTMLInputElement).value = "";
      $("unlockError").textContent = "";
      showApp();
      await refreshHistory();
    } catch (error) {
      $("unlockError").textContent = error instanceof Error ? error.message : t("unlockFailed");
    }
  });

  document.querySelectorAll("button[data-tab]").forEach((button) => {
    button.addEventListener("click", () => {
      const tab = (button as HTMLButtonElement).dataset.tab;
      document.querySelectorAll<HTMLButtonElement>("button[data-tab]").forEach(el => el.setAttribute("aria-pressed", String(el.dataset.tab === tab)));
      $("tab-gen").hidden = tab !== "gen";
      $("tab-hist").hidden = tab !== "hist";
      $("tab-set").hidden = tab !== "set";
      if (tab === "hist") void refreshHistory();
    });
  });

  $("useTab").addEventListener("click", async () => {
    const response = await chrome.runtime.sendMessage({ type: "activeDomain" });
    ($("domain") as HTMLInputElement).value = response?.domain ?? "";
  });

  $("generateBtn").addEventListener("click", async () => {
    try {
      const choice = (name: string) => Number(document.querySelector<HTMLInputElement>(`input[name="${name}"]:checked`)!.value);
      const login = choice("loginLevel");
      const password = choice("passwordLevel");
      const sizes = [5, 8, 10];
      const passwordOpts = mixedOptions(sizes[password]);
      const loginOpts = { ...defaultLogin(), mixed: true, length: sizes[login] };
      const record = await generateAndStore("pair", ($("domain") as HTMLInputElement).value, words, passwordOpts.length, passwordOpts, loginOpts);
      ($("loginOut") as HTMLInputElement).value = record.login ?? "";
      ($("passwordOut") as HTMLInputElement).value = record.password ?? "";
      $("status").textContent = t("saved");
      await refreshHistory();
    } catch (error) {
      $("status").textContent = error instanceof Error ? error.message : t("generateFailed");
    }
  });

  $("copyLogin").addEventListener("click", () => copyOwned(($("loginOut") as HTMLInputElement).value));
  $("copyPassword").addEventListener("click", () => copyOwned(($("passwordOut") as HTMLInputElement).value));
  $("copyBoth").addEventListener("click", () => copyOwned([($("loginOut") as HTMLInputElement).value, ($("passwordOut") as HTMLInputElement).value].filter(Boolean).join("\n")));
  $("search").addEventListener("input", () => refreshHistory());
  $("saveMeta").addEventListener("click", async () => {
    if (!selectedHistoryId) return;
    try {
      await updateMetadata(selectedHistoryId, ($("histDomain") as HTMLInputElement).value, ($("histTitle") as HTMLInputElement).value, ($("histNote") as HTMLInputElement).value);
      $("histStatus").textContent = t("savedMeta");
      await refreshHistory();
    } catch (error) {
      $("histStatus").textContent = error instanceof Error ? error.message : t("saveFailed");
    }
  });
  $("copyHistLogin").addEventListener("click", () => copyOwned(selectedHistoryLogin));
  $("copyHistPassword").addEventListener("click", () => copyOwned(selectedHistoryPassword));
  $("deleteHist").addEventListener("click", async () => {
    if (!selectedHistoryId) return;
    if (!window.confirm(t("deleteConfirm"))) return;
    try {
      await deleteRecord(selectedHistoryId);
      clearHistorySelection();
      $("histStatus").textContent = t("deleted");
      await refreshHistory();
    } catch (error) {
      $("histStatus").textContent = error instanceof Error ? error.message : t("deleteFailed");
    }
  });
  $("grantClipboardRead").addEventListener("click", async () => {
    try {
      const ok = await chrome.permissions.request({ permissions: ["clipboardRead"] });
      $("syncStatus").textContent = ok ? t("clipOn") : t("clipDenied");
    } catch {
      $("syncStatus").textContent = t("clipUnavailable");
    }
  });
  $("histPassword").addEventListener("click", () => {
    const field = $("histPassword") as HTMLInputElement;
    field.type = field.type === "password" ? "text" : "password";
  });
  $("lockBtn").addEventListener("click", async () => {
    if (clearTimer) window.clearTimeout(clearTimer);
    await clearClipboardIfOwned();
    lockVault();
    clearHistorySelection();
    ($("loginOut") as HTMLInputElement).value = "";
    ($("passwordOut") as HTMLInputElement).value = "";
    $("history").innerHTML = "";
    $("app").hidden = true;
    $("unlock").hidden = false;
  });
  $("theme").addEventListener("change", async () => {
    const theme = ($("theme") as HTMLSelectElement).value;
    applyTheme(theme);
    await saveSettings({ language: ($("lang") as HTMLSelectElement).value, theme });
  });
  $("lang").addEventListener("change", async () => {
    const language = ($("lang") as HTMLSelectElement).value;
    applyLanguage(language);
    await saveSettings({ language, theme: ($("theme") as HTMLSelectElement).value });
  });
  $("nativeSync").addEventListener("click", async () => {
    try {
      const status = await chrome.runtime.sendMessage({ type: "native", payload: { cmd: "status" } });
      if (!status?.ok || !status.unlocked) {
        $("syncStatus").textContent = t("windowsLocked");
        return;
      }
      const keyResponse = await chrome.runtime.sendMessage({ type: "native", payload: { cmd: "vaultKey" } });
      if (!keyResponse?.ok || !keyResponse.vaultKeyB64) {
        $("syncStatus").textContent = t("keyUnavailable");
        return;
      }
      await adoptVaultKey(fromB64(keyResponse.vaultKeyB64));
      const local = await exportEnvelopes();
      for (const item of local) {
        const imported = await chrome.runtime.sendMessage({ type: "native", payload: { cmd: "import", id: item.id, envelopeB64: item.envelopeB64 } });
        if (!imported?.ok) {
          $("syncStatus").textContent = t("sendFailed");
          return;
        }
      }
      const remote = await chrome.runtime.sendMessage({ type: "native", payload: { cmd: "exportAll" } });
      if (!remote?.ok) {
        $("syncStatus").textContent = t("readFailed");
        return;
      }
      for (const item of remote.records as { id: string; envelopeB64: string }[]) {
        await importEnvelope(item.id, item.envelopeB64);
      }
      await refreshHistory();
      $("syncStatus").textContent = `${t("synced")} Local: ${(await exportEnvelopes()).length}. Windows: ${remote.records.length}.`;
    } catch (error) {
      $("syncStatus").textContent = error instanceof Error ? error.message : t("nativeFailed");
    }
  });
});
