import { formatEther, formatUnits, JsonRpcProvider, isAddress } from "ethers";

export type NetworkKey = "ethereum" | "bsc" | "polygon" | "arbitrum" | "optimism" | "base" | "avalanche" | "linea" | "zksync" | "bitcoin" | "solana";
export type TokenHolding = { name:string; symbol:string; balance:string; contract:string; decimals:number };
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

export type AssetSnapshot = {
  network:NetworkKey; networkName:string; address:string; symbol:string; balance:string;
  raw:string; checkedAt:string; source:string; tokens:TokenHolding[]; tokenScanStatus:string
};

const BLOCKSCOUT: Partial<Record<NetworkKey,string>> = {
  ethereum:"https://eth.blockscout.com",
  polygon:"https://polygon.blockscout.com",
  arbitrum:"https://arbitrum.blockscout.com",
  optimism:"https://optimism.blockscout.com",
  base:"https://base.blockscout.com",
  linea:"https://linea.blockscout.com",
  zksync:"https://zksync.blockscout.com"
};

function decimalAmount(raw:string, decimals:number):string {
  try { return formatUnits(BigInt(raw),decimals); } catch { return "0"; }
}

async function getEvmTokens(address:string, network:NetworkKey):Promise<{tokens:TokenHolding[]; status:string}> {
  const explorer=BLOCKSCOUT[network];
  if (!explorer) return {tokens:[],status:"فهرست توکن برای این شبکه در حال حاضر از منبع عمومی پشتیبانی‌شده در دسترس نیست؛ موجودی بومی نمایش داده می‌شود."};
  try {
    const response=await fetch(explorer+"/api/v2/addresses/"+encodeURIComponent(address)+"/token-balances");
    if (!response.ok) throw new Error("token index unavailable");
    const rows=await response.json() as Array<{token?:{address_hash?:string;name?:string;symbol?:string;decimals?:string|null;type?:string};value?:string|null}>;
    const tokens=rows.filter(row=>row.token && row.token.type!=="ERC-721" && row.token.type!=="ERC-1155" && row.value && BigInt(row.value)>0n)
      .slice(0,100).map(row=>{
        const decimals=Number(row.token?.decimals ?? 0);
        const raw=row.value ?? "0";
        return {name:row.token?.name || "Unknown token",symbol:row.token?.symbol || "TOKEN",balance:decimalAmount(raw,Number.isFinite(decimals)?decimals:0),contract:row.token?.address_hash || "",decimals:Number.isFinite(decimals)?decimals:0};
      }).filter(token=>token.contract);
    return {tokens,status:tokens.length? `${tokens.length} موجودی توکن از نمایه‌گر عمومی دریافت شد.`:"نمایه‌گر عمومی توکن دارای موجودی ثبت‌شده‌ای برنگرداند."};
  } catch {
    return {tokens:[],status:"منبع نمایه‌گر توکن موقتاً در دسترس نیست؛ موجودی بومی همچنان معتبر است."};
  }
}

async function getSolanaTokens(address:string):Promise<{tokens:TokenHolding[];status:string}> {
  try {
    const response=await fetch("https://api.mainnet-beta.solana.com",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:2,method:"getTokenAccountsByOwner",params:[address,{programId:"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},{encoding:"jsonParsed"}]})});
    if(!response.ok) throw new Error("token api unavailable");
    const data=await response.json();
    if(data.error) throw new Error("token rpc error");
    const aggregate=new Map<string,{raw:bigint;decimals:number}>();
    for(const row of data.result?.value ?? []){
      const info=row.account?.data?.parsed?.info;
      const mint=info?.mint as string|undefined;
      const amount=info?.tokenAmount;
      if(!mint || !amount) continue;
      const previous=aggregate.get(mint) ?? {raw:0n,decimals:Number(amount.decimals??0)};
      previous.raw+=BigInt(amount.amount??"0");
      aggregate.set(mint,previous);
    }
    const tokens=[...aggregate.entries()].filter(([,v])=>v.raw>0n).slice(0,100).map(([mint,v])=>({name:"SPL Token",symbol:mint.slice(0,5)+"…",balance:decimalAmount(v.raw.toString(),v.decimals),contract:mint,decimals:v.decimals}));
    return {tokens,status:`${tokens.length} موجودی توکن SPL از شبکه دریافت شد؛ نام نمادها از آدرس Mint نمایش داده می‌شوند.`};
  }catch{return {tokens:[],status:"فهرست توکن‌های سولانا موقتاً دریافت نشد؛ موجودی SOL جداگانه نمایش داده می‌شود."};}
}

export async function inspectPublicAddress(address:string, network:NetworkKey):Promise<AssetSnapshot>{
  const cfg=NETWORKS[network];
  if(cfg.kind==="evm"){
    if(!isAddress(address)) throw new Error("فرمت آدرس EVM معتبر نیست.");
    const provider=new JsonRpcProvider(cfg.rpc, cfg.chainId, {staticNetwork:true});
    const [balance, chain, tokenResult]=await Promise.all([provider.getBalance(address),provider.getNetwork(),getEvmTokens(address,network)]);
    if(Number(chain.chainId)!==cfg.chainId) throw new Error("شبکه RPC با شبکه انتخاب‌شده مطابقت ندارد.");
    return {network,networkName:cfg.label,address,symbol:cfg.symbol,balance:formatEther(balance),raw:balance.toString(),checkedAt:new Date().toISOString(),source:"Public JSON-RPC",tokens:tokenResult.tokens,tokenScanStatus:tokenResult.status};
  }
  if(cfg.kind==="btc"){
    if(!/^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(address)) throw new Error("فرمت آدرس بیت‌کوین معتبر نیست.");
    const response=await fetch("https://mempool.space/api/address/"+encodeURIComponent(address));
    if(!response.ok) throw new Error("سرویس داده بیت‌کوین پاسخ نداد.");
    const data=await response.json();
    const sats=(data.chain_stats.funded_txo_sum-data.chain_stats.spent_txo_sum)+(data.mempool_stats.funded_txo_sum-data.mempool_stats.spent_txo_sum);
    return {network,networkName:cfg.label,address,symbol:"BTC",balance:(sats/1e8).toFixed(8),raw:String(sats),checkedAt:new Date().toISOString(),source:"mempool.space",tokens:[],tokenScanStatus:"بیت‌کوین بومی است و موجودی توکن قراردادمحور ندارد."};
  }
  if(!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) throw new Error("فرمت آدرس سولانا معتبر نیست.");
  const [response,tokenResult]=await Promise.all([
    fetch("https://api.mainnet-beta.solana.com",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"getBalance",params:[address]})}),
    getSolanaTokens(address)
  ]);
  if(!response.ok) throw new Error("سرویس داده سولانا پاسخ نداد.");
  const data=await response.json();
  if(data.error) throw new Error("خطای شبکه سولانا.");
  return {network,networkName:cfg.label,address,symbol:"SOL",balance:(data.result.value/1e9).toFixed(9),raw:String(data.result.value),checkedAt:new Date().toISOString(),source:"Solana JSON-RPC",tokens:tokenResult.tokens,tokenScanStatus:tokenResult.status};
}
