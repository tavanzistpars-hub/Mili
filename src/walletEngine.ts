import { formatEther, JsonRpcProvider, isAddress } from "ethers";

export type NetworkKey = "ethereum" | "bsc" | "polygon" | "arbitrum" | "optimism" | "base" | "avalanche" | "linea" | "zksync" | "bitcoin" | "solana";

export const NETWORKS: Record<NetworkKey, {label:string; symbol:string; kind:"evm"|"btc"|"sol"; rpc?:string; chainId?:number}> = {
  ethereum:{label:"Ethereum",symbol:"ETH",kind:"evm",rpc:"https://ethereum-rpc.publicnode.com",chainId:1},
  bsc:{label:"BNB Chain",symbol:"BNB",kind:"evm",rpc:"https://bsc-rpc.publicnode.com",chainId:56},
  polygon:{label:"Polygon",symbol:"POL",kind:"evm",rpc:"https://polygon-bor-rpc.publicnode.com",chainId:137},
  arbitrum:{label:"Arbitrum One",symbol:"ETH",kind:"evm",rpc:"https://arbitrum-one-rpc.publicnode.com",chainId:42161},
  optimism:{label:"Optimism",symbol:"ETH",kind:"evm",rpc:"https://optimism-rpc.publicnode.com",chainId:10},
  base:{label:"Base",symbol:"ETH",kind:"evm",rpc:"https://base-rpc.publicnode.com",chainId:8453},
  avalanche:{label:"Avalanche C-Chain",symbol:"AVAX",kind:"evm",rpc:"https://avalanche-c-chain-rpc.publicnode.com",chainId:43114},
  linea:{label:"Linea",symbol:"ETH",kind:"evm",rpc:"https://rpc.linea.build",chainId:59144},
  zksync:{label:"zkSync Era",symbol:"ETH",kind:"evm",rpc:"https://mainnet.era.zksync.io",chainId:324},
  bitcoin:{label:"Bitcoin",symbol:"BTC",kind:"btc"},
  solana:{label:"Solana",symbol:"SOL",kind:"sol"}
};

export type AssetSnapshot = {network:NetworkKey; networkName:string; address:string; symbol:string; balance:string; raw:string; checkedAt:string; source:string};

export async function inspectPublicAddress(address:string, network:NetworkKey):Promise<AssetSnapshot>{
  const cfg=NETWORKS[network];
  if(cfg.kind==="evm"){
    if(!isAddress(address)) throw new Error("فرمت آدرس EVM معتبر نیست.");
    const provider=new JsonRpcProvider(cfg.rpc, cfg.chainId, {staticNetwork:true});
    const [balance, chain]=await Promise.all([provider.getBalance(address),provider.getNetwork()]);
    if(Number(chain.chainId)!==cfg.chainId) throw new Error("شبکه RPC با شبکه انتخاب‌شده مطابقت ندارد.");
    return {network,networkName:cfg.label,address,symbol:cfg.symbol,balance:formatEther(balance),raw:balance.toString(),checkedAt:new Date().toISOString(),source:"Public JSON-RPC"};
  }
  if(cfg.kind==="btc"){
    if(!/^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(address)) throw new Error("فرمت آدرس بیت‌کوین معتبر نیست.");
    const response=await fetch("https://mempool.space/api/address/"+encodeURIComponent(address));
    if(!response.ok) throw new Error("سرویس داده بیت‌کوین پاسخ نداد.");
    const data=await response.json();
    const sats=(data.chain_stats.funded_txo_sum-data.chain_stats.spent_txo_sum)+(data.mempool_stats.funded_txo_sum-data.mempool_stats.spent_txo_sum);
    return {network,networkName:cfg.label,address,symbol:"BTC",balance:(sats/1e8).toFixed(8),raw:String(sats),checkedAt:new Date().toISOString(),source:"mempool.space"};
  }
  if(!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) throw new Error("فرمت آدرس سولانا معتبر نیست.");
  const response=await fetch("https://api.mainnet-beta.solana.com",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"getBalance",params:[address]})});
  if(!response.ok) throw new Error("سرویس داده سولانا پاسخ نداد.");
  const data=await response.json();
  if(data.error) throw new Error("خطای شبکه سولانا.");
  return {network,networkName:cfg.label,address,symbol:"SOL",balance:(data.result.value/1e9).toFixed(9),raw:String(data.result.value),checkedAt:new Date().toISOString(),source:"Solana JSON-RPC"};
}
