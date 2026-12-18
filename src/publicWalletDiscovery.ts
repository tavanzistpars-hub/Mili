import { JsonRpcProvider, formatEther, isAddress } from "ethers";
import { NETWORKS, type NetworkKey, type AssetSnapshot } from "./walletEngine";

const DISCOVERY_NETWORKS: NetworkKey[] = [
  "ethereum", "bsc", "polygon", "arbitrum", "optimism",
  "base", "avalanche", "linea", "zksync"
];

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = [];
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor++;
      results[index] = await fn(items[index]);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * Discovers public addresses observed in a small recent block window.
 * This is a bounded sample, not a census of all wallets on a chain.
 * It never attempts to derive keys or access accounts.
 */
export async function discoverRecentEvmWallets(
  blocksPerNetwork = 2,
  maxAddressesPerNetwork = 25,
  onProgress?: (message: string) => void
): Promise<{ wallets: AssetSnapshot[]; scanned: number; networks: number; errors: string[] }> {
  const wallets: AssetSnapshot[] = [];
  const errors: string[] = [];
  let scanned = 0;
  let completedNetworks = 0;

  for (const key of DISCOVERY_NETWORKS) {
    const config = NETWORKS[key];
    try {
      onProgress?.(`در حال بررسی بلوک‌های تازه شبکه ${config.label}…`);
      const provider = new JsonRpcProvider(config.rpc, config.chainId, { staticNetwork: true });
      const latest = await provider.getBlockNumber();
      const addresses = new Set<string>();
      for (let offset = 0; offset < Math.max(1, Math.min(5, blocksPerNetwork)); offset++) {
        const block = await provider.getBlock(latest - offset, true);
        if (!block) continue;
        for (const tx of block.prefetchedTransactions) {
          if (isAddress(tx.from)) addresses.add(tx.from);
          if (tx.to && isAddress(tx.to)) addresses.add(tx.to);
          if (addresses.size >= maxAddressesPerNetwork) break;
        }
        if (addresses.size >= maxAddressesPerNetwork) break;
      }
      const candidates = [...addresses].slice(0, maxAddressesPerNetwork);
      scanned += candidates.length;
      const balances = await mapLimit(candidates, 5, async address => {
        try {
          const balance = await provider.getBalance(address);
          if (balance <= 0n) return null;
          return {
            network: key,
            networkName: config.label,
            address,
            symbol: config.symbol,
            balance: formatEther(balance),
            raw: balance.toString(),
            checkedAt: new Date().toISOString(),
            source: "Recent public block sample",
            tokens: [],
            tokenScanStatus: "اسکن خودکار فقط موجودی بومی را بررسی کرد؛ توکن‌ها در این مرحله اسکن نشده‌اند."
          } satisfies AssetSnapshot;
        } catch { return null; }
      });
      wallets.push(...balances.filter((item): item is AssetSnapshot => item !== null));
      completedNetworks++;
      onProgress?.(${JSON.stringify("")} + `شبکه ${config.label}: ${candidates.length} آدرس عمومی بررسی شد.`);
    } catch (error) {
      errors.push(`${config.label}: ${error instanceof Error ? error.message : "منبع عمومی در دسترس نیست"}`);
    }
  }

  const unique = new Map<string, AssetSnapshot>();
  for (const wallet of wallets) unique.set(wallet.network + ":" + wallet.address.toLowerCase(), wallet);
  return { wallets: [...unique.values()], scanned, networks: completedNetworks, errors };
}
