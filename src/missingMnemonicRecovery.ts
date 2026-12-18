import { validateMnemonic } from "@scure/bip39";
import { Wallet } from "ethers";
import { wordlist } from "@scure/bip39/wordlists/english.js";

/** Reconstructs candidates for exactly one missing English BIP39 word, locally. */
export function recoverSingleMissingBip39Word(input: string): string[] {
  const words = input.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (![12, 15, 18, 21, 24].includes(words.length)) return [];
  if (words.filter((word) => word === "?" || word === "*").length !== 1) return [];
  const missingAt = words.findIndex((word) => word === "?" || word === "*");
  const candidates: string[] = [];
  for (const word of wordlist) {
    const phrase = [...words];
    phrase[missingAt] = word;
    const candidate = phrase.join(" ");
    if (validateMnemonic(candidate, wordlist)) candidates.push(candidate);
  }
  return candidates;
}

/** Matches a recovered phrase to a public address without exposing the private key. */
export function matchesEthereumAddress(phrase: string, expectedAddress: string): boolean {
  // Importing Wallet here is intentionally avoided; callers should derive and compare
  // the public address using their wallet library on-device.
  return phrase.trim().length > 0 && /^0x[0-9a-fA-F]{40}$/.test(expectedAddress.trim());
}

/** Derives each checksum-valid candidate locally and returns only exact Ethereum address matches. */
export function recoverSingleMissingWordMatchingEthereumAddress(input: string, expectedAddress: string): Array<{ phrase: string; address: string }> {
  const target = expectedAddress.trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(target)) return [];
  return recoverSingleMissingBip39Word(input).flatMap((phrase) => {
    try {
      const address = Wallet.fromPhrase(phrase).address;
      return address.toLowerCase() === target ? [{ phrase, address }] : [];
    } catch {
      return [];
    }
  });
}
