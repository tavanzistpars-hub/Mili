/**
 * Owner-directed, local-only wallet password recovery candidate generation.
 * Candidates are derived solely from user-entered hints and tightly capped.
 * This module never reads files, accesses accounts, or transmits data.
 */
const MAX_HINTS = 10;
const MAX_CANDIDATES = 80;

function variants(value: string): string[] {
  const clean = value.trim();
  if (!clean) return [];
  const firstUpper = clean.charAt(0).toUpperCase() + clean.slice(1).toLowerCase();
  return [...new Set([clean, clean.toLowerCase(), clean.toUpperCase(), firstUpper])];
}

export function generateRecoveryCandidates(input: string, requestedLimit = MAX_CANDIDATES): string[] {
  const limit = Math.max(1, Math.min(MAX_CANDIDATES, Math.floor(requestedLimit)));
  const hints = [...new Set(input.split(/[\s,;|]+/)
    .map(value => value.trim())
    .filter(value => value.length >= 2 && value.length <= 32)
    .slice(0, MAX_HINTS))];
  if (!hints.length) return [];

  const candidates: string[] = [];
  const seen = new Set<string>();
  const add = (value: string) => {
    if (value.length < 4 || value.length > 64 || seen.has(value) || candidates.length >= limit) return;
    seen.add(value);
    candidates.push(value);
  };

  const bases = hints.flatMap(variants);
  for (const base of bases) add(base);
  for (let i = 0; i < hints.length; i++) {
    for (let j = i + 1; j < hints.length; j++) {
      add(hints[i] + hints[j]);
      add(hints[j] + hints[i]);
      add(hints[i] + "_" + hints[j]);
      add(hints[i] + "-" + hints[j]);
      if (candidates.length >= limit) return candidates;
    }
  }
  for (const base of bases) {
    for (const suffix of ["1", "12", "123", "!", "@", "#", "01", "99", "00", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027", "2028", "2029", "2030"]) {
      add(base + suffix);
      if (candidates.length >= limit) return candidates;
    }
  }
  // Common owner-recalled formatting differences: separators and word order.
  for (let i = 0; i < hints.length; i++) {
    for (let j = i + 1; j < hints.length; j++) {
      for (const separator of ["", "_", "-", ".", "@"]) {
        add(hints[i] + separator + hints[j]);
        add(hints[j] + separator + hints[i]);
        if (candidates.length >= limit) return candidates;
      }
    }
  }
  return candidates;
}

/** Read only public encryption metadata from an owner-selected Ethereum V3 JSON keystore. */
export function inspectKeystoreMetadata(raw: string): {
  valid: boolean; format: string; cipher?: string; kdf?: string; dklen?: number;
  n?: number; r?: number; p?: number; saltBytes?: number; ivBytes?: number; address?: string; note: string;
} {
  try {
    const data = JSON.parse(raw);
    const crypto = data.crypto ?? data.Crypto;
    if (!crypto || typeof crypto !== "object" || !crypto.kdfparams) {
      return {valid:false,format:"JSON ناشناخته یا Keystore پشتیبانی‌نشده",note:"ساختار رمزگذاری استاندارد Ethereum V3 تشخیص داده نشد."};
    }
    const kdf = String(crypto.kdf ?? "unknown").toLowerCase();
    const params = crypto.kdfparams;
    const salt = typeof params.salt === "string" ? params.salt : "";
    const iv = typeof crypto.cipherparams?.iv === "string" ? crypto.cipherparams.iv : "";
    return {
      valid:true, format:"Ethereum Web3 Secret Storage / V3",
      cipher:String(crypto.cipher ?? "unknown"), kdf,
      dklen:Number(params.dklen) || undefined,
      n:Number(params.n) || undefined, r:Number(params.r) || undefined, p:Number(params.p) || undefined,
      saltBytes:salt.length/2, ivBytes:iv.length/2,
      address:typeof data.address === "string" ? data.address : undefined,
      note:kdf === "scrypt" || kdf === "pbkdf2"
        ? "پارامترهای KDF شناسایی شدند؛ این فایل با آزمون محلی رمزهای هدفمند قابل بررسی است."
        : "الگوریتم مشتق‌سازی کلید ناشناخته است؛ ممکن است رمزگشایی در نسخه فعلی پشتیبانی نشود."
    };
  } catch {
    return {valid:false,format:"فایل JSON معتبر نیست",note:"فایل انتخاب‌شده قابل تجزیه به‌عنوان Keystore JSON نیست."};
  }
}
