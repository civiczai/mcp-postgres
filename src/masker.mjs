const HARD_SECRET_EXACT = new Set([
  "password",
  "passwd",
  "pwd",
  "password_hash",
  "pass_hash",
  "hashed_password",
  "secret",
  "client_secret",
  "api_key",
  "apikey",
  "access_token",
  "refresh_token",
  "auth_token",
  "bearer_token",
  "private_key",
  "signing_key",
  "encryption_key",
  "authorization",
  "credential",
  "credentials",
  "token_a",
  "token_b",
  "token_c",
  "cvv",
  "pin",
  "salt",
]);

const HARD_SECRET_SUFFIXES = [
  "_password",
  "_secret",
  "_api_key",
  "_access_token",
  "_refresh_token",
  "_private_key",
  "_auth_token",
];

const EMAIL_EXACT = new Set(["email", "e_mail"]);
const EMAIL_SUFFIXES = ["_email"];

const PHONE_EXACT = new Set([
  "phone",
  "phone_number",
  "mobile",
  "mobile_number",
  "tel",
  "telephone",
  "msisdn",
]);
const PHONE_SUFFIXES = ["_phone", "_mobile"];

const GENERAL_PII_EXACT = new Set([
  "full_name",
  "first_name",
  "last_name",
  "customer_name",
  "driver_name",
  "user_name",
  "ic_number",
  "nric",
  "passport",
  "passport_number",
  "ssn",
  "national_id",
  "tax_id",
  "card_number",
  "pan",
  "bank_account",
  "iban",
  "address",
  "street_address",
  "home_address",
  "billing_address",
  "license_plate",
  "plate_number",
  "vehicle_plate",
  "vin",
  "rfid",
  "id_tag",
  "id_token",
  "auth_id",
  "contract_id",
  "emaid",
  "visual_number",
]);

function isEnabledFlag(value) {
  if (value === undefined || value === null || value === "") return true;
  const norm = String(value).trim().toLowerCase();
  return !["false", "0", "off", "no"].includes(norm);
}

function parseCsvList(value) {
  if (!value) return [];
  return String(value)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function normalizeKey(key) {
  if (typeof key !== "string" || !key) return "";
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

export function createMasker(env = process.env) {
  const enabled = isEnabledFlag(env.PII_MASK_ENABLED);
  const allowKeys = new Set(parseCsvList(env.PII_MASK_ALLOW_KEYS).map(normalizeKey));
  const extraSecretKeys = parseCsvList(env.PII_MASK_EXTRA_SECRET_KEYS).map(normalizeKey);
  const extraPiiKeys = parseCsvList(env.PII_MASK_EXTRA_PII_KEYS).map(normalizeKey);
  return {
    enabled,
    allowKeys,
    extraSecretKeys,
    extraPiiKeys,
  };
}

function classifyKey(keyName, masker) {
  const norm = normalizeKey(keyName);
  if (!norm) return "none";
  if (masker.allowKeys.has(norm)) return "none";

  if (
    HARD_SECRET_EXACT.has(norm) ||
    HARD_SECRET_SUFFIXES.some((suf) => norm.endsWith(suf)) ||
    masker.extraSecretKeys.some((pat) => pat && (norm === pat || norm.endsWith("_" + pat)))
  ) {
    return "secret";
  }

  if (EMAIL_EXACT.has(norm) || EMAIL_SUFFIXES.some((suf) => norm.endsWith(suf))) {
    return "email";
  }

  if (PHONE_EXACT.has(norm) || PHONE_SUFFIXES.some((suf) => norm.endsWith(suf))) {
    return "phone";
  }

  if (
    GENERAL_PII_EXACT.has(norm) ||
    masker.extraPiiKeys.some((pat) => pat && (norm === pat || norm.endsWith("_" + pat)))
  ) {
    return "pii";
  }

  return "none";
}

function maskEmail(str) {
  const at = str.indexOf("@");
  if (at <= 0 || at === str.length - 1) return "***";
  const local = str.slice(0, at);
  const domain = str.slice(at + 1);
  const maskedLocal = local.length <= 2 ? local[0] + "***" : local.slice(0, 2) + "***";
  const dot = domain.lastIndexOf(".");
  if (dot <= 0) {
    const maskedDom = domain.length <= 2 ? domain[0] + "***" : domain.slice(0, 2) + "***";
    return `${maskedLocal}@${maskedDom}`;
  }
  const domName = domain.slice(0, dot);
  const tld = domain.slice(dot);
  const maskedDomName = domName.length <= 2 ? domName[0] + "***" : domName.slice(0, 2) + "***";
  return `${maskedLocal}@${maskedDomName}${tld}`;
}

function maskPhone(str) {
  if (str.length < 6) return "***";
  return `${str.slice(0, 3)}***${str.slice(-2)}`;
}

function maskGeneralPii(str) {
  if (str.length < 6) return "***";
  return `${str.slice(0, 2)}***${str.slice(-2)}`;
}

export function scrubInlineSecrets(str) {
  if (typeof str !== "string" || !str) return str;
  let out = str;
  out = out.replace(
    /\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)\S+/gi,
    "$1[REDACTED]"
  );
  out = out.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, "$1[REDACTED]");
  out = out.replace(/\b(Token\s+)[A-Za-z0-9._~+/=-]{16,}/gi, "$1[REDACTED]");
  out = out.replace(/\b(postgres(?:ql)?:\/\/[^:@/\s]+:)[^@/\s]+(@)/gi, "$1[REDACTED]$2");
  return out;
}

function maskValueInternal(value, masker, keyName, state) {
  if (value === null || value === undefined) return value;

  if (Array.isArray(value)) {
    const next = value.map((item) => maskValueInternal(item, masker, keyName, state));
    return next;
  }

  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = maskValueInternal(v, masker, k, state);
    }
    return out;
  }

  const kind = classifyKey(keyName, masker);
  if (kind === "secret") {
    if (value === "") return value;
    state.changed = true;
    return "[REDACTED]";
  }

  if (typeof value !== "string") {
    return value;
  }

  if (value === "") return value;

  if (kind === "email") {
    state.changed = true;
    return maskEmail(value);
  }
  if (kind === "phone") {
    state.changed = true;
    return maskPhone(value);
  }
  if (kind === "pii") {
    state.changed = true;
    return maskGeneralPii(value);
  }

  const trimmed = value.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object") {
        const innerState = { changed: false };
        const maskedInner = maskValueInternal(parsed, masker, "", innerState);
        if (innerState.changed) {
          state.changed = true;
          return JSON.stringify(maskedInner);
        }
        return value;
      }
    } catch {
      // Fall through to inline credential scrubbing
    }
  }

  const scrubbed = scrubInlineSecrets(value);
  if (scrubbed !== value) {
    state.changed = true;
    return scrubbed;
  }
  return value;
}

export function maskData(value, masker = createMasker(), keyName = "") {
  if (!masker.enabled) return value;
  const state = { changed: false };
  return maskValueInternal(value, masker, keyName, state);
}

export function maskJsonRpcLine(line, masker = createMasker()) {
  if (!masker.enabled || typeof line !== "string" || !line.trim()) {
    return line;
  }

  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return line;
  }

  if (!msg || typeof msg !== "object" || !msg.result || !Array.isArray(msg.result.content)) {
    return line;
  }

  let lineChanged = false;
  for (const item of msg.result.content) {
    if (!item || item.type !== "text" || typeof item.text !== "string") continue;
    const raw = item.text;
    const trimmed = raw.trim();
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      try {
        const parsed = JSON.parse(trimmed);
        const state = { changed: false };
        const masked = maskValueInternal(parsed, masker, "", state);
        if (state.changed) {
          const hasPretty = raw.includes("\n");
          item.text = hasPretty ? JSON.stringify(masked, null, 2) : JSON.stringify(masked);
          lineChanged = true;
        }
        continue;
      } catch {
        // Fall through to inline credential scrubbing
      }
    }
    const scrubbed = scrubInlineSecrets(raw);
    if (scrubbed !== raw) {
      item.text = scrubbed;
      lineChanged = true;
    }
  }

  return lineChanged ? JSON.stringify(msg) : line;
}
