# Secure Generator Protocol v1

Ідентифікатор протоколу: `secure-generator/1`.

## 1. Запис історії

Кожна генерація створює новий запис. Попередні паролі не перезаписуються.

Поля відкритого JSON до шифрування:

| Поле | Тип | Обов’язково | Опис |
| --- | --- | --- | --- |
| `id` | UUID string | так | Стабільний ідентифікатор |
| `version` | integer ≥ 1 | так | Монотонна версія запису |
| `createdAt` | ISO-8601 UTC | так | Час створення |
| `updatedAt` | ISO-8601 UTC | так | Час останньої зміни |
| `type` | `login` \| `password` \| `pair` | так | Режим генерації |
| `login` | string \| null | так | Логін або `null` |
| `password` | string \| null | так | Пароль, PIN або фраза, або `null` |
| `domain` | string \| null | ні | Домен або ім’я застосунку |
| `title` | string \| null | ні | Користувацька назва |
| `note` | string \| null | ні | Нотатка |
| `tombstone` | boolean | так | Мітка видалення |
| `deviceId` | UUID string | так | Пристрій, що створив версію |
| `conflictOf` | UUID string \| null | ні | Вихідний запис при конфлікті |
| `origin` | `generated` \| `edited` \| `conflict` | так | Походження версії |

Редагуються лише метадані: `domain`, `title`, `note`. Зміна логіна або пароля створює новий запис, якщо користувач явно генерує знову. Ручне виправлення логіна/пароля в історії допускається як `edited` зі зростанням `version`. Локально зберігається поточна версія і конфліктні копії.

За замовчуванням записи автоматично не видаляються. Видалення ставить `tombstone=true`.

## 2. Конверт AES-256-GCM

Бінарний формат файлу і мережевого об’єкта запису:

```
offset  size  field
0       4     magic = ASCII "SG1\0"
4       1     envelopeVersion = 1
5       1     alg = 1 (AES-256-GCM)
6       2     reserved = 0
8       16    record UUID, RFC 4122 big-endian
24      4     record version, big-endian
28      12    nonce
40      4     ciphertextLength, big-endian
44      N     ciphertext
44+N    16    tag
```

AAD = UTF-8 `id + "|" + version`.  
Ключ = vault key, 32 байти.  
Nonce = 12 байт CSPRNG, повторне використання з тим самим ключем заборонене.

UUID і `version` у заголовку потрібні для AAD, ідемпотентності і синхронізації. Логін, пароль і метадані містяться лише в шифротексті. На диску і в мережі не можна зберігати відкритий JSON запису.

Повторна доставка того самого `(id, version)` ідемпотентна, якщо відкритий вміст збігається, навіть коли шифротекст відрізняється через новий nonce.

## 3. Файл vault.json

Відкриті поля:

```json
{
  "protocol": "secure-generator/1",
  "formatVersion": 1,
  "kdf": {
    "alg": "argon2id",
    "saltB64": "<16 bytes>",
    "memoryKiB": 65536,
    "iterations": 3,
    "parallelism": 1,
    "hashLength": 32
  },
  "wrappedVaultKey": {
    "nonceB64": "<12 bytes>",
    "ciphertextB64": "<32 bytes>",
    "tagB64": "<16 bytes>"
  },
  "createdAt": "2026-12-30T00:00:00Z"
}
```

`memoryKiB`, `iterations`, `parallelism` для production фіксуються після заміру і записуються в `protocol/kdf-params.json`. Тестові вектори використовують окремі ослаблені параметри з позначкою `testOnly: true`.

Обгортка vault key: AES-256-GCM, AAD = UTF-8 `vault-key|1`.

## 4. Резервна копія

Файл `.sgbackup`:

```
magic "SGB1"
formatVersion u8 = 1
vault.json length u32be
vault.json bytes
recordCount u32be
repeat:
  id utf8 length u16be
  id utf8
  envelope length u32be
  envelope bytes
```

Усередині немає майстер-пароля. Відновлення вимагає майстер-пароль і перевіряє AEAD кожного запису.

## 5. Генерація

### 5.1 CSPRNG і рівномірність

`uniform(n)` повертає ціле в `[0, n)`:

1. Взяти 4 байти CSPRNG як big-endian `uint32`.
2. `limit = floor(2^32 / n) * n`.
3. Якщо значення `>= limit`, повторити.
4. Повернути `value % n`.

Заборонені `Math.random`, `Random.Shared` без криптостійкості і `byte % n` без відбракування для `n`, що не ділять 256, крім випадку коли байт відбраковується при `byte >= floor(256/n)*n`.

### 5.2 Пароль

Параметри:

- `length` 4..256
- `upper`, `lower`, `digits`, `symbols` — увімкнення класів
- `excludeAmbiguous` — виключити `O0Il1|` і схожі
- `minUpper`, `minLower`, `minDigits`, `minSymbols`
- набір символів за замовчуванням: `!@#$%^&*()-_=+[]{};:,.?/`

Алгоритм:

1. Перевірити, що кожен увімкнений клас непорожній після фільтра.
2. Перевірити `sum(min) <= length` і що мінімум заданий лише для увімкнених класів.
3. Заповнити обов’язкові мінімуми символами відповідних класів.
4. Добити довжину символами з об’єднання класів.
5. Перемішати Fisher–Yates на CSPRNG.
6. Перевірити підсумкові лічильники. При порушенні — помилка, без повтору з послабленням правил.

### 5.3 PIN

Лише цифри `0-9`, довжина 4..32, рівномірний вибір кожної цифри.

### 5.4 Парольна фраза

`wordCount` 3..12, словник `protocol/wordlists/english.txt`, роздільник за замовчуванням `-`. Опційно додати число і/або символ в кінець.

### 5.5 Логін

Режими:

- `words`: `wordCount` слів зі словника, роздільник, опційно цифри.
- `alnum`: довжина, алфавіт з вибраних класів `lower`, `upper`, `digits`.
- `custom`: довжина і явний набір символів.

Додатково: `prefix`, `suffix`. Підсумкова довжина після префікса і суфікса 1..128. Порожній алфавіт — помилка.

### 5.6 Пресети

Пресет: `id`, `name`, `domainPattern`, параметри генератора. Зіставлення домену — точне або суфікс `*.example.com`. Правила невідомого сайту автоматично не визначаються.

## 6. Сполучення

1. Ініціатор слухає TLS.
2. Відповідач відкриває TLS і перевіряє pinning, якщо вже знає сертифікат; при першому сполученні показує fingerprint користувачу разом із SAS.
3. Сторони обмінюються X25519 public keys і випадковими 16-байтовими nonce.
4. `shared = X25519(localSecret, remotePublic)`.
5. `prk = HKDF-SHA256(shared, salt=initiatorNonce||responderNonce, info="sg-pair-v1")`.
6. `sas = decimal( first4bytes(HKDF-Expand(prk, "sas", 4)) mod 1000000 )`, 6 цифр із провідними нулями.
7. Обидва користувачі підтверджують збіг SAS.
8. Передача vault key: AES-256-GCM ключем `HKDF-Expand(prk, "vault-transfer", 32)`.

Відмова або незбіг SAS знищує сесію. Поки одна сесія сполучення активна, хаб відхиляє паралельну спробу.

## 7. Синхронізація

Транспорт: TLS, порт за замовчуванням `17843`. Сервер Windows перевіряє клієнтський сертифікат зі списку сполучених і не відкликаних пристроїв.

Прикладні повідомлення — JSON UTF-8 у кадрах:

```
u32be length
json bytes
```

Максимальний кадр: 1 MiB.

Типи: `hello`, `helloAck`, `need`, `push`, `ack`, `error`.

`push.records[]` містить `id`, `version`, `contentHash` (SHA-256 конверта, hex), `envelopeB64`.

Конфлікт: якщо локальна `version` і вхідна `version` розійшлися від відомої спільної бази і вміст різниться, вхідний запис зберігається як новий із `conflictOf=<originalId>`.

Tombstone з більшою версією перемагає старішу живу копію. Живий запис із більшою версією перемагає старіший tombstone.

## 8. Ідентичність пристрою

- `deviceId`: UUID
- Ed25519 keypair для підпису `hello`
- X25519 keypair для сполучення
- TLS certificate: самопідписаний, pin = SHA-256 SPKI

Підпис `hello`: Ed25519 над UTF-8 `deviceId|unixMs|sha256(versionVectorCanonical)`.

## 9. Міграції

`formatVersion = 1` — поточний. Невідома версія відхиляється з явною помилкою. Тест міграції перевіряє відмову на `formatVersion = 99` і успішне читання v1.
