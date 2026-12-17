/**
 * Owner-directed, local-only wallet password recovery candidate generation.
 * Candidates are derived solely from user-entered hints and tightly capped.
 * This module never reads files, accesses accounts, or transmits data.
 */
const MAX_HINTS = 10;
const MAX_CANDIDATES = 20;

function variants(value: string): string[] {
  const clean = value.trim();
  if (!clean) return [];
  const firstUpper = clean.charAt(0).toUpperCase() + clean.slice(1).toLowerCase();
  return [...new Set([clean, clean.toLowerCase(), clean.toUpperCase(), firstUpper])];
}

export function generateRecoveryCandidates(input: string, requestedLimit = MAX_CANDIDATES): string[] {
  const limit = Math.max(1, Math.min(MAX_CANDIDATES, Math.floor(requestedLimit)));
  const hints = [...new Set(input.split(/[\\s,;|]+/)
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
  for (const base of bases) {
    for (const suffix of ["1", "12", "123", "!", "@", "2020", "2021", "2022", "2023", "2024", "2025", "2026"]) {
      add(base + suffix);
      if (candidates.length >= limit) return candidates;
    }
  }
  for (let i = 0; i < hints.length; i++) {
    for (let j = i + 1; j < hints.length; j++) {
      add(hints[i] + hints[j]);
      add(hints[j] + hints[i]);
      add(hints[i] + "_" + hints[j]);
      add(hints[i] + "-" + hints[j]);
      if (candidates.length >= limit) return candidates;
    }
  }
  return candidates;
}
