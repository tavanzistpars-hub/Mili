import React, { useMemo, useRef, useState } from "react";
import { AlertTriangle, ArrowUpRight, CheckCircle2, ChevronLeft, CircleHelp, FileArchive, FileSearch, Fingerprint, FolderSearch, Gauge, KeyRound, LockKeyhole, Network, Plus, ScanLine, Shield, ShieldCheck, Wallet as WalletIcon, X } from "lucide-react";
import styles from "./_index.module.css";
import { BrowserProvider, Contract, formatEther, parseEther, parseUnits, Wallet } from "ethers";
import { inspectPublicAddress, NETWORKS, type NetworkKey, type AssetSnapshot } from "./walletEngine";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { generateRecoveryCandidates, inspectKeystoreMetadata } from "./recoveryIntelligence";
import { recoverSingleMissingBip39Word, recoverSingleMissingWordMatchingEthereumAddress } from "./missingMnemonicRecovery";
import { discoverRecentEvmWallets } from "./publicWalletDiscovery";

type ScanFile = { name: string; size: number; kind: string; confidence: string; modified: string };

const networks = ["Bitcoin", "Ethereum", "BNB Chain", "Polygon", "Arbitrum", "Optimism", "Base", "Avalanche", "Solana", "XRP Ledger", "Cardano", "Tron", "Litecoin", "Dogecoin", "Bitcoin Cash", "Cosmos", "Stellar", "NEAR", "Sui", "Aptos", "zkSync Era", "Linea", "TON", "Polkadot"];

function classifyFile(name: string, bytes: Uint8Array) {
  const n = name.toLowerCase();
  const header = new TextDecoder().decode(bytes);
  const starts = (...values: number[]) => values.every((v, i) => bytes[i] === v);
  if (starts(0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33)) return ["پایگاه داده SQLite؛ نیازمند تحلیل قالب", "زیاد"];
  if (starts(0x50, 0x4b, 0x03, 0x04) || starts(0x50, 0x4b, 0x05, 0x06)) return ["آرشیو ZIP؛ محتوا هنوز استخراج نشده", "زیاد"];
  if (starts(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c)) return ["آرشیو 7z؛ محتوا هنوز استخراج نشده", "زیاد"];
  if (starts(0x1f, 0x8b)) return ["آرشیو GZIP؛ محتوا هنوز استخراج نشده", "زیاد"];
  if (bytes.length >= 16) {
    const le = (bytes[12] | bytes[13] << 8 | bytes[14] << 16 | bytes[15] << 24) >>> 0;
    const be = (bytes[12] << 24 | bytes[13] << 16 | bytes[14] << 8 | bytes[15]) >>> 0;
    if (le === 0x00053162 || be === 0x00053162) return ["پایگاه داده Berkeley DB؛ احتمالاً wallet.dat", "زیاد"];
  }
  if (n.endsWith(".json") && (header.includes('"crypto"') || header.includes('"Crypto"') || header.includes('"version"'))) return ["احتمالاً Ethereum Keystore JSON", "زیاد"];
  if (n.endsWith(".dat") || n.endsWith("wallet.dat")) return ["فایل داده؛ احتمال پایگاه داده کیف‌پول", "متوسط"];
  if (n.endsWith(".wallet") || n.includes("electrum")) return ["فایل مرتبط با کیف‌پول؛ قالب نیازمند بررسی", "متوسط"];
  if (n.endsWith(".bak") || n.endsWith(".backup")) return ["فایل پشتیبان؛ قالب نیازمند بررسی", "متوسط"];
  if (n.endsWith(".txt") || n.endsWith(".csv")) return ["فایل متنی؛ بررسی فقط با انتخاب مالک", "کم"];
  return ["نوع ناشناخته؛ فقط سرآیند بررسی شد", "کم"];
}

export default function HomePage() {
  const [active, setActive] = useState("scan");
  const [files, setFiles] = useState<ScanFile[]>([]);
  const [scanning, setScanning] = useState(false);
  const [address, setAddress] = useState("");
  const [notice, setNotice] = useState("فایل‌ها فقط پس از انتخاب شما بررسی می‌شوند؛ هیچ عبارت بازیابی یا کلید خصوصی ارسال نمی‌شود.");
  const [keystoreFile, setKeystoreFile] = useState<File | null>(null);
  const [keystorePassword, setKeystorePassword] = useState("");
  const [showKeystorePassword, setShowKeystorePassword] = useState(false);
  const [originalBackupText, setOriginalBackupText] = useState("");
  const [showOriginalBackup, setShowOriginalBackup] = useState(false);
  const [keystoreStatus, setKeystoreStatus] = useState("");
  const [recoveredWallet, setRecoveredWallet] = useState<{address:string; privateKey:string} | null>(null);
  const [wallets, setWallets] = useState<AssetSnapshot[]>([]);
  const [selectedWallet, setSelectedWallet] = useState<AssetSnapshot | null>(null);
  const [selectedNetwork, setSelectedNetwork] = useState<NetworkKey>("ethereum");
  const [walletBusy, setWalletBusy] = useState(false);
  const [discoveryBusy, setDiscoveryBusy] = useState(false);
  const [discoveryMessage, setDiscoveryMessage] = useState("");
  const [discoveryScanned, setDiscoveryScanned] = useState(0);
  const [discoveryErrors, setDiscoveryErrors] = useState<string[]>([]);
  const [walletMessage, setWalletMessage] = useState("");
  const [connectedAddress, setConnectedAddress] = useState("");
  const [txRecipient, setTxRecipient] = useState("");
  const [txAmount, setTxAmount] = useState("");
  const [txAsset, setTxAsset] = useState("native");
  const [txPreview, setTxPreview] = useState<{gas:string; fee:string; asset:string} | null>(null);
  const [txStatus, setTxStatus] = useState("");
  const [txBusy, setTxBusy] = useState(false);
  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [backupPassword, setBackupPassword] = useState("");
  const [showBackupPassword, setShowBackupPassword] = useState(false);
  const [backupStatus, setBackupStatus] = useState("");
  const [mnemonicInput, setMnemonicInput] = useState("");
  const [mnemonicStatus, setMnemonicStatus] = useState("");
  const [missingWordInput, setMissingWordInput] = useState("");
  const [missingWordCandidates, setMissingWordCandidates] = useState<string[]>([]);
  const [missingWordStatus, setMissingWordStatus] = useState("");
  const [missingWordExpectedAddress, setMissingWordExpectedAddress] = useState("");
  const [recoveryHints, setRecoveryHints] = useState("");
  const [recoveryCandidates, setRecoveryCandidates] = useState<string[]>([]);
  const [recoveryStatus, setRecoveryStatus] = useState("");
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [recoveryFileProfile, setRecoveryFileProfile] = useState<ReturnType<typeof inspectKeystoreMetadata> | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);

  const totalSize = useMemo(() => files.reduce((s, f) => s + f.size, 0), [files]);

  async function inspectFiles(list: FileList | null) {
    if (!list?.length) return;
    setScanning(true);
    setNotice("در حال بررسی محلی نام، اندازه و سرآیند فایل‌های انتخاب‌شده…");
    const found: ScanFile[] = [];
    for (const file of Array.from(list).slice(0, 100)) {
      let header = new Uint8Array();
      try { header = new Uint8Array(await file.slice(0, 4096).arrayBuffer()); } catch {}
      const [kind, confidence] = classifyFile(file.name, header);
      found.push({ name: file.name, size: file.size, kind, confidence, modified: new Date(file.lastModified).toLocaleDateString("fa-IR") });
    }
    setFiles(prev => [...found, ...prev].slice(0, 100));
    setScanning(false);
    setNotice(`${found.length} فایل انتخاب‌شده در همین دستگاه بررسی شد. فقط نام، اندازه و حداکثر ۴ کیلوبایت ابتدایی هر فایل خوانده شد؛ هیچ فایل آرشیوی استخراج و هیچ رمز عبوری حدس زده نشد.`);
  }

  async function inspectAddress() {
    if (!address.trim()) { setWalletMessage("ابتدا آدرس عمومی را وارد کنید."); return; }
    setWalletBusy(true); setWalletMessage("در حال دریافت موجودی شبکه…");
    try {
      const snapshot = await inspectPublicAddress(address.trim(), selectedNetwork);
      setWallets(prev => [snapshot, ...prev.filter(w => !(w.address.toLowerCase() === snapshot.address.toLowerCase() && w.network === snapshot.network))]);
      setSelectedWallet(snapshot);
      setWalletMessage("موجودی بومی و دارایی‌های توکنی قابل‌شناسایی دریافت شدند.");
      setTxPreview(null); setTxStatus(""); setTxAsset("native");
    } catch (error) { setWalletMessage(error instanceof Error ? error.message : "بررسی آدرس ناموفق بود."); }
    finally { setWalletBusy(false); }
  }

  async function runPublicDiscovery() {
    setDiscoveryBusy(true);
    setDiscoveryErrors([]);
    setDiscoveryScanned(0);
    setDiscoveryMessage("شروع اسکن نمونه‌ای از بلوک‌های عمومی شبکه‌ها…");
    try {
      const result = await discoverRecentEvmWallets(2, 25, setDiscoveryMessage);
      setDiscoveryScanned(result.scanned);
      setDiscoveryErrors(result.errors);
      setWallets(prev => {
        const merged = new Map(prev.map(w => [w.network + ":" + w.address.toLowerCase(), w]));
        for (const item of result.wallets) merged.set(item.network + ":" + item.address.toLowerCase(), item);
        return [...merged.values()].slice(0, 300);
      });
      setDiscoveryMessage(`اسکن تمام شد: ${result.scanned} آدرس از ${result.networks} شبکه بررسی شد؛ ${result.wallets.length} آدرس دارای موجودی بومی در فهرست قرار گرفت.`);
    } catch (error) {
      setDiscoveryMessage(error instanceof Error ? error.message : "اسکن عمومی ناموفق بود.");
    } finally { setDiscoveryBusy(false); }
  }

  async function connectExternalWallet() {
    const ethereum = (window as unknown as { ethereum?: { request: (args:{method:string;params?:unknown[]})=>Promise<unknown> } }).ethereum;
    if (!ethereum) { setTxStatus("کیف‌پول سازگار با EIP-1193 در این مرورگر پیدا نشد. برنامه را از مرورگر داخلی کیف‌پول باز کنید."); return; }
    if (!selectedWallet || NETWORKS[selectedWallet.network].kind !== "evm") { setTxStatus("برای بازکردن و اتصال، ابتدا یک آدرس EVM را انتخاب کنید."); return; }
    try {
      const accounts = await ethereum.request({method:"eth_requestAccounts"}) as string[];
      const account = accounts?.[0] ?? "";
      if (!account || account.toLowerCase() !== selectedWallet.address.toLowerCase()) {
        setConnectedAddress("");
        setTxStatus("آدرس کیف‌پول متصل با کیف‌پول انتخاب‌شده یکی نیست؛ دسترسی باز نشد.");
        return;
      }
      setConnectedAddress(account);
      setTxStatus("کیف‌پول انتخاب‌شده در افزونه/برنامه کیف‌پول شما باز و تطبیق داده شد. کلید خصوصی به این برنامه منتقل نشده است.");
    } catch { setTxStatus("اتصال یا اجازه دسترسی در کیف‌پول لغو شد."); }
  }

  async function previewTransfer() {
    if (!selectedWallet || NETWORKS[selectedWallet.network].kind !== "evm") { setTxStatus("ارسال در این نسخه فقط برای شبکه‌های EVM فعال است."); return; }
    if (!connectedAddress || connectedAddress.toLowerCase() !== selectedWallet.address.toLowerCase()) { setTxStatus("ابتدا همان آدرس انتخاب‌شده را در کیف‌پول خارجی متصل کنید."); return; }
    if (!txRecipient || !txAmount || !Number.isFinite(Number(txAmount)) || Number(txAmount) <= 0) { setTxStatus("مقصد و مقدار معتبر وارد کنید."); return; }
    try {
      const ethereum = (window as unknown as { ethereum?: unknown }).ethereum;
      if (!ethereum) throw new Error("کیف‌پول خارجی متصل نیست.");
      const provider = new BrowserProvider(ethereum as never);
      const network = await provider.getNetwork();
      if (Number(network.chainId) !== NETWORKS[selectedWallet.network].chainId) throw new Error("شبکه کیف‌پول خارجی با شبکه انتخاب‌شده یکی نیست.");
      const signer = await provider.getSigner();
      let gas: bigint;
      if (txAsset === "native") {
        gas = await signer.estimateGas({to:txRecipient,value:parseEther(txAmount)});
      } else {
        const token = selectedWallet.tokens.find(item=>item.contract.toLowerCase()===txAsset.toLowerCase());
        if (!token) throw new Error("توکن انتخاب‌شده در فهرست این کیف‌پول نیست.");
        const contract = new Contract(token.contract,["function transfer(address to,uint256 amount) returns (bool)"],signer);
        gas = await contract.getFunction("transfer").estimateGas(txRecipient,parseUnits(txAmount,token.decimals));
      }
      const feeData = await provider.getFeeData();
      const fee = gas * (feeData.maxFeePerGas ?? feeData.gasPrice ?? 0n);
      setTxPreview({gas:gas.toString(),fee:formatEther(fee),asset:txAsset});
      setTxStatus("پیش‌نمایش آماده است. شبکه، مقصد، مقدار و کارمزد را بررسی کنید؛ ارسال هنوز انجام نشده است.");
    } catch (error) { setTxPreview(null); setTxStatus(error instanceof Error ? error.message : "ساخت پیش‌نمایش ناموفق بود."); }
  }

  async function confirmTransfer() {
    if (!selectedWallet || !txPreview || !connectedAddress || connectedAddress.toLowerCase() !== selectedWallet.address.toLowerCase()) return;
    setTxBusy(true); setTxStatus("در انتظار تأیید نهایی در کیف‌پول متصل…");
    try {
      const ethereum = (window as unknown as { ethereum?: unknown }).ethereum;
      if (!ethereum) throw new Error("کیف‌پول خارجی قطع شده است.");
      const provider = new BrowserProvider(ethereum as never);
      const network = await provider.getNetwork();
      if (Number(network.chainId) !== NETWORKS[selectedWallet.network].chainId) throw new Error("شبکه تغییر کرده؛ دوباره پیش‌نمایش بگیرید.");
      const signer = await provider.getSigner();
      const signerAddress = await signer.getAddress();
      if (signerAddress.toLowerCase() !== selectedWallet.address.toLowerCase()) throw new Error("حساب متصل با کیف‌پول انتخاب‌شده مطابقت ندارد.");
      let tx;
      if (txPreview.asset === "native") {
        tx = await signer.sendTransaction({to:txRecipient,value:parseEther(txAmount)});
      } else {
        const token = selectedWallet.tokens.find(item=>item.contract.toLowerCase()===txPreview.asset.toLowerCase());
        if (!token) throw new Error("توکن انتخاب‌شده دیگر در فهرست موجود نیست؛ دوباره موجودی را بررسی کنید.");
        const contract = new Contract(token.contract,["function transfer(address to,uint256 amount) returns (bool)"],signer);
        tx = await contract.getFunction("transfer")(txRecipient,parseUnits(txAmount,token.decimals));
      }
      setTxStatus("تراکنش ارسال شد؛ در انتظار تأیید شبکه: "+tx.hash);
      const receipt = await tx.wait();
      setTxStatus(receipt?.status === 1 ? "انتقال تأیید شد: "+tx.hash : "تراکنش ناموفق بود: "+tx.hash);
      setTxPreview(null);
      await inspectPublicAddress(selectedWallet.address,selectedWallet.network).then(snapshot => {setSelectedWallet(snapshot);setWallets(prev=>[snapshot,...prev.filter(w=>!(w.address.toLowerCase()===snapshot.address.toLowerCase()&&w.network===snapshot.network))]);});
    } catch (error) { setTxStatus(error instanceof Error ? error.message : "انتقال انجام نشد."); }
    finally { setTxBusy(false); }
  }

  async function verifyKeystore() {
    if (!keystoreFile || !keystorePassword) { setKeystoreStatus("فایل Keystore و رمز آن را وارد کنید."); return; }
    setRecoveredWallet(null); setOriginalBackupText(""); setShowOriginalBackup(false); setShowPrivateKey(false);
    setKeystoreStatus("در حال بررسی رمز به‌صورت محلی…");
    try {
      const json = await keystoreFile.text();
      const wallet = await Wallet.fromEncryptedJson(json, keystorePassword);
      setRecoveredWallet({address:wallet.address, privateKey:wallet.privateKey});
      setOriginalBackupText(json); setShowOriginalBackup(false);
      setAddress(wallet.address); setSelectedNetwork("ethereum");
      void inspectPublicAddress(wallet.address,"ethereum").then(snapshot => {setSelectedWallet(snapshot);setWallets(prev=>[snapshot,...prev.filter(w=>!(w.address.toLowerCase()===snapshot.address.toLowerCase()&&w.network===snapshot.network))]);}).catch(()=>{});
      setKeystoreStatus("رمز صحیح است. آدرس بازیابی شد؛ کلید خصوصی فقط با درخواست صریح شما در همین صفحه نمایش داده می‌شود.");
    } catch {
      setKeystoreStatus("رمز نادرست است یا فایل با قالب پشتیبانی‌شده سازگار نیست.");
    } finally {
      setKeystorePassword("");
    }
  }

  async function exportEncryptedBackup() {
    if (!recoveredWallet) { setBackupStatus("ابتدا کیف‌پول را با فایل و رمز معتبر بازیابی کنید."); return; }
    if (backupPassword.length < 12) { setBackupStatus("برای بکاپ جدید، رمز تازه با حداقل ۱۲ نویسه انتخاب کنید."); return; }
    try {
      const json = await new Wallet(recoveredWallet.privateKey).encrypt(backupPassword);
      const blob = new Blob([json], {type:"application/json"});
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url; link.download = "crypto-recovery-ai-backup.json";
      document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
      setBackupStatus("بکاپ رمزگذاری‌شده جدید ساخته و برای ذخیره در دستگاه آماده شد. رمز انتخابی را در جای امن نگه دارید.");
      setBackupPassword(""); setShowBackupPassword(false);
    } catch { setBackupStatus("ساخت بکاپ رمزگذاری‌شده ناموفق بود."); }
  }

  function findMissingMnemonicWord() {
    const matches = recoverSingleMissingWordMatchingEthereumAddress(missingWordInput, missingWordExpectedAddress);
    if (missingWordExpectedAddress.trim()) {
      setMissingWordCandidates(matches.map(item => item.phrase));
      setMissingWordStatus(matches.length ? "تطبیق دقیق پیدا شد: " + matches[0].address : "هیچ گزینه‌ای با این آدرس اتریوم و مسیر استاندارد پیش‌فرض تطبیق نداشت.");
      return;
    }
    const candidates = recoverSingleMissingBip39Word(missingWordInput);
    setMissingWordCandidates(candidates);
    setMissingWordStatus(candidates.length ? String(candidates.length) + " عبارت checksum معتبر پیدا شد؛ برای تطبیق خودکار، آدرس عمومی اتریوم را نیز وارد کنید." : "یک جای خالی با ? یا * وارد کنید؛ تعداد کلمات باید ۱۲، ۱۵، ۱۸، ۲۱ یا ۲۴ و واژه‌نامه انگلیسی باشد.");
  }

  function verifyMnemonic() {
    const candidate = mnemonicInput.trim().toLowerCase().replace(/\s+/g, " ");
    if (!candidate) { setMnemonicStatus("عبارت بازیابی را در همین دستگاه وارد کنید."); return; }
    try {
      const valid = validateMnemonic(candidate, wordlist);
      if (valid) {
        const wallet = Wallet.fromPhrase(candidate);
        setRecoveredWallet({address:wallet.address,privateKey:wallet.privateKey});
        setOriginalBackupText(""); setShowOriginalBackup(false); setShowPrivateKey(false);
        setAddress(wallet.address); setSelectedNetwork("ethereum");
        void inspectPublicAddress(wallet.address,"ethereum").then(snapshot=>{setSelectedWallet(snapshot);setWallets(prev=>[snapshot,...prev.filter(w=>!(w.address.toLowerCase()===snapshot.address.toLowerCase()&&w.network===snapshot.network))]);}).catch(()=>{});
        setMnemonicStatus(`عبارت معتبر است و کیف‌پول اتریوم در همین دستگاه باز شد: ${wallet.address}. کلید خصوصی پنهان می‌ماند تا خودتان درخواست نمایش دهید.`);
      } else setMnemonicStatus("عبارت با checksum استاندارد انگلیسی BIP39 معتبر نیست.");
    } catch { setMnemonicStatus("عبارت قابل بررسی نیست؛ تعداد کلمات یا واژه‌ها را کنترل کنید."); }
    setMnemonicInput("");
  }

  function buildRecoveryCandidates() {
    const generated = generateRecoveryCandidates(recoveryHints, 80);
    setRecoveryCandidates(generated);
    setRecoveryStatus(generated.length
      ? `${generated.length} رمز احتمالی از سرنخ‌های واردشده ساخته شد؛ همه پردازش‌ها محلی هستند.`
      : "برای ساخت گزینه‌ها، چند سرنخ غیرحساس مثل واژه‌های احتمالی، الگوی نوشتار یا سال مرتبط وارد کنید.");
  }

  async function tryRecoveryCandidates() {
    if (!keystoreFile) { setRecoveryStatus("ابتدا فایل Keystore متعلق به خودتان را انتخاب کنید."); return; }
    const candidates = recoveryCandidates.length ? recoveryCandidates : generateRecoveryCandidates(recoveryHints, 80);
    if (!candidates.length) { setRecoveryStatus("ابتدا سرنخ‌ها را وارد و گزینه‌های احتمالی را بسازید."); return; }
    setRecoveryBusy(true);
    setRecoveredWallet(null);
    setShowPrivateKey(false);
    setRecoveryStatus(`آزمایش محلی ${candidates.length} گزینه هدفمند روی فایل انتخاب‌شده آغاز شد؛ هیچ درخواست شبکه‌ای انجام نمی‌شود…`);
    try {
      const json = await keystoreFile.text();
      const profile = inspectKeystoreMetadata(json);
      setRecoveryFileProfile(profile);
      if (!profile.valid) throw new Error(profile.note);
      for (let i = 0; i < candidates.length; i++) {
        try {
          const wallet = await Wallet.fromEncryptedJson(json, candidates[i]);
          setRecoveredWallet({ address: wallet.address, privateKey: wallet.privateKey });
          setOriginalBackupText(json); setShowOriginalBackup(false);
          setAddress(wallet.address); setSelectedNetwork("ethereum");
          void inspectPublicAddress(wallet.address,"ethereum").then(snapshot => {setSelectedWallet(snapshot);setWallets(prev=>[snapshot,...prev.filter(w=>!(w.address.toLowerCase()===snapshot.address.toLowerCase()&&w.network===snapshot.network))]);}).catch(()=>{});
          setRecoveryStatus(`رمز در گزینه ${i + 1} از ${candidates.length} پیدا شد. رمز از حافظه موقت برنامه پاک شد؛ کلید فقط با درخواست شما نمایش داده می‌شود.`);
          return;
        } catch { /* Wrong candidate or unsupported keystore: continue locally. */ }
      }
      setRecoveryStatus(`هیچ‌یک از ${candidates.length} گزینه محدود جواب نداد. سرنخ‌های دقیق‌تر یا بکاپ دیگری لازم است.`);
    } catch (error) {
      setRecoveryStatus(error instanceof Error ? error.message : "تحلیل فایل یا آزمون محلی ناموفق بود.");
    } finally {
      setRecoveryBusy(false);
      setRecoveryCandidates([]);
    }
  }

  const nav = [
    { id: "scan", label: "اسکن فایل‌ها", icon: FolderSearch },
    { id: "address", label: "کیف‌پول‌ها و دارایی‌ها", icon: Network },
    { id: "guide", label: "راهنمای بازیابی", icon: CircleHelp },
    { id: "security", label: "مرکز امنیت", icon: ShieldCheck },
  ];

  return <main className={styles.app} dir="rtl">
    <aside className={styles.sidebar}>
      <div className={styles.brand}><div className={styles.brandMark}><Fingerprint size={23}/></div><div><b>CRYPTO</b><span>RECOVERY AI</span></div></div>
      <div className={styles.workspace}><span className={styles.liveDot}/><span>محیط خصوصی بازیابی</span><span className={styles.localTag}>LOCAL</span></div>
      <div className={styles.navLabel}>ابزارها</div>
      <nav>{nav.map(item => <button key={item.id} className={`${styles.navItem} ${active === item.id ? styles.navActive : ""}`} onClick={() => setActive(item.id)}><item.icon size={18}/><span>{item.label}</span>{active === item.id && <ChevronLeft size={15}/>}</button>)}</nav>
      <div className={styles.sidebarBottom}><div className={styles.secureCard}><Shield size={18}/><b>حریم خصوصی اولویت ماست</b><p>اطلاعات حساس کیف‌پول نباید از دستگاه شما خارج شود.</p></div><div className={styles.version}>نسخه آزمایشی · 0.1.0</div></div>
    </aside>

    <section className={styles.main}>
      <header className={styles.topbar}><div className={styles.breadcrumb}>فضای کاری <span>/</span> {nav.find(n => n.id === active)?.label}</div><div className={styles.topActions}><span className={styles.protected}><LockKeyhole size={14}/> پردازش محلی</span><div className={styles.avatar}>CR</div></div></header>
      <div className={styles.content}>
        <div className={styles.welcome}><div><div className={styles.eyebrow}><span/> ابزار تحلیل و بازیابی امن</div><h1>{active === "scan" ? "بازیابی را از اینجا آغاز کنید" : nav.find(n => n.id === active)?.label}</h1><p>فایل‌های پشتیبان خود را بررسی کنید و مسیرهای امن بازیابی را بشناسید.</p></div><div className={styles.statusPill}><span/> سامانه آماده است</div></div>

        {active === "scan" && <>
          <div className={styles.stats}><div className={styles.stat}><div className={styles.statIcon}><FileSearch size={18}/></div><div><small>فایل‌های بررسی‌شده</small><strong>{files.length.toLocaleString("fa-IR")}</strong></div><span className={styles.statFoot}>در این نشست</span></div><div className={styles.stat}><div className={styles.statIcon}><Gauge size={18}/></div><div><small>حجم انتخاب‌شده</small><strong>{(totalSize / 1024 / 1024).toFixed(2)} <em>MB</em></strong></div><span className={styles.statFoot}>حداکثر ۵۰۰ فایل</span></div><div className={styles.stat}><div className={styles.statIcon}><ShieldCheck size={18}/></div><div><small>وضعیت حریم خصوصی</small><strong className={styles.safe}>محلی</strong></div><span className={styles.statFoot}>بدون ارسال فایل</span></div></div>
          <div className={styles.scanGrid}>
            <section className={styles.panel}><div className={styles.panelHead}><div><h2>اسکن بکاپ کیف‌پول</h2><p>فقط فایل‌ها و پوشه‌هایی که خودتان صریحاً انتخاب می‌کنید؛ دسترسی مخفی به کل حافظه وجود ندارد.</p></div><span className={styles.step}>مرحله 01</span></div>
              <button className={styles.dropzone} onClick={() => fileInput.current?.click()} disabled={scanning}><div className={styles.uploadIcon}><FolderSearch size={25}/></div><b>{scanning ? "در حال بررسی فایل‌ها…" : "فایل‌ها یا بکاپ خود را انتخاب کنید"}</b><span>انتخاب دستی از حافظه دستگاه · ZIP، JSON، DAT، WALLET و موارد دیگر</span><span className={styles.chooseBtn}><Plus size={16}/> انتخاب فایل‌ها</span><input ref={fileInput} type="file" multiple className={styles.hiddenInput} onChange={e => inspectFiles(e.target.files)} /></button>\n              <button className={styles.folderButton} onClick={() => folderInput.current?.click()} disabled={scanning}><FolderSearch size={15}/> انتخاب پوشه پشتیبان</button><input ref={el => { if (el) el.setAttribute("webkitdirectory", ""); folderInput.current = el; }} type="file" multiple className={styles.hiddenInput} onChange={e => inspectFiles(e.target.files)} />
              <div className={styles.notice}><LockKeyhole size={16}/><span>{notice}</span></div>
              <div className={styles.panelFoot}><span><CheckCircle2 size={15}/> بدون بارگذاری خودکار</span><span>حداکثر ۵۰۰ فایل در هر انتخاب</span></div>
            </section>
            <section className={styles.panel}><div className={styles.panelHead}><div><h2>مسیرهای بازیابی</h2><p>بر اساس نوع فایل، مسیر مناسب را انتخاب کنید.</p></div><span className={styles.step}>راهنما</span></div>
              <div className={styles.route}><div className={styles.routeIcon}><KeyRound size={19}/></div><div><b>Keystore اتریوم</b><small>بررسی فایل JSON و رمز مالک</small></div><span className={styles.routeStatus}>پشتیبانی محدود</span></div>
              <div className={styles.route}><div className={styles.routeIcon}><WalletIcon size={19}/></div><div><b>عبارت بازیابی BIP39</b><small>اعتبارسنجی ساختار و checksum</small></div><span className={styles.routeStatus}>راهنمایی</span></div>
              <div className={styles.route}><div className={styles.routeIcon}><FileArchive size={19}/></div><div><b>بکاپ خراب یا ناشناخته</b><small>تشخیص قالب و سلامت اولیه</small></div><span className={styles.routeStatus}>تحلیل اولیه</span></div>
              <div className={styles.route}><div className={styles.routeIcon}><Network size={19}/></div><div><b>آدرس عمومی</b><small>بررسی موجودی و سابقه زنجیره</small></div><span className={styles.routeStatus}>کاوشگر</span></div>
            </section>
          </div>
          <div className={styles.scanGrid}>
            <section className={styles.panel}><div className={styles.panelHead}><div><h2>بررسی رمز Keystore اتریوم</h2><p>فایل و رمز فقط در مرورگر همین دستگاه پردازش می‌شوند.</p></div><span className={styles.step}>LOCAL DECRYPT</span></div>
              <label className={styles.fieldLabel}>فایل JSON کیف‌پول</label><input className={styles.localInput} type="file" accept=".json,application/json" onChange={e => setKeystoreFile(e.target.files?.[0] ?? null)}/>
              <label className={styles.fieldLabel}>رمز فایل (فقط محلی)</label><div className={styles.secretActions}><input className={styles.localInput} type={showKeystorePassword?"text":"password"} autoComplete="off" value={keystorePassword} onChange={e => setKeystorePassword(e.target.value)} placeholder="رمز را فقط اینجا وارد کنید"/><button className={styles.clearButton} onClick={()=>setShowKeystorePassword(v=>!v)}>{showKeystorePassword?"پنهان":"نمایش رمز واردشده"}</button></div>
              <button className={styles.actionButton} onClick={verifyKeystore}>آزمایش رمز روی دستگاه</button>
              {keystoreStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{keystoreStatus}</span></div>}
              {recoveredWallet && <div className={styles.recoveredBox}><b>اطلاعات بازیابی‌شده روی همین دستگاه</b><small>آدرس عمومی: {recoveredWallet.address}</small><div className={styles.secretActions}><button className={styles.actionButton} onClick={() => setShowPrivateKey(v => !v)}>{showPrivateKey ? "پنهان‌کردن کلید خصوصی" : "نمایش کلید خصوصی برای من"}</button><button className={styles.clearButton} onClick={() => {setRecoveredWallet(null);setOriginalBackupText("");setShowOriginalBackup(false);setShowPrivateKey(false);setKeystoreStatus("اطلاعات بازیابی‌شده از حافظه صفحه پاک شد.");}}>پاک‌کردن</button><button className={styles.clearButton} onClick={()=>setShowOriginalBackup(v=>!v)}>{showOriginalBackup?"پنهان‌کردن بکاپ":"نمایش بکاپ رمزگذاری‌شده"}</button></div>{showOriginalBackup && <code className={styles.secretValue} dir="ltr">{originalBackupText}</code>}{showPrivateKey && <><code className={styles.secretValue} dir="ltr">{recoveredWallet.privateKey}</code><small className={styles.secretWarning}>این کلید هرگز نباید با شخص دیگری به اشتراک گذاشته شود؛ هرکس آن را داشته باشد می‌تواند دارایی را کنترل کند.</small></>}<label className={styles.fieldLabel}>رمز تازه برای ساخت بکاپ رمزگذاری‌شده</label><div className={styles.secretActions}><input className={styles.localInput} type={showBackupPassword?"text":"password"} autoComplete="new-password" value={backupPassword} onChange={e=>setBackupPassword(e.target.value)} placeholder="حداقل ۱۲ نویسه"/><button className={styles.clearButton} onClick={()=>setShowBackupPassword(v=>!v)}>{showBackupPassword?"پنهان":"نمایش"}</button></div><button className={styles.actionButton} onClick={exportEncryptedBackup}>ساخت و ذخیره بکاپ رمزگذاری‌شده جدید</button>{backupStatus&&<div className={styles.notice}><LockKeyhole size={16}/><span>{backupStatus}</span></div>}<small className={styles.secretWarning}>رمز اصلی فایل قبلی در برنامه نگهداری نمی‌شود و قابل نمایش نیست. اینجا فقط با رمز تازه‌ای که خودتان انتخاب می‌کنید، بکاپ جدید ساخته می‌شود.</small></div>}
            </section>
            <section className={styles.panel}><div className={styles.panelHead}><div><h2>اعتبارسنجی عبارت BIP39</h2><p>فعلاً واژه‌نامه انگلیسی؛ فقط بررسی checksum، نه بازیابی کلید.</p></div><span className={styles.step}>BIP39</span></div>
              <label className={styles.fieldLabel}>عبارت بازیابی را فقط در این کادر محلی وارد کنید</label><textarea className={styles.localTextarea} value={mnemonicInput} onChange={e => setMnemonicInput(e.target.value)} placeholder="کلمات را با فاصله وارد کنید؛ پس از بررسی پاک می‌شوند." rows={4} autoComplete="off" spellCheck={false}/>
              <button className={styles.actionButton} onClick={verifyMnemonic}>اعتبارسنجی محلی</button>
              {mnemonicStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{mnemonicStatus}</span></div>}
            </section>
            <section className={styles.panel}>
              <div className={styles.panelHead}><div><h2>بازیابی یک واژه گمشده BIP39</h2><p>بازسازی محلی یک واژه با بررسی checksum استاندارد انگلیسی.</p></div><span className={styles.step}>MNEMONIC REPAIR</span></div>
              <label className={styles.fieldLabel}>عبارت بازیابی ناقص را با ? به‌جای واژه گمشده وارد کنید</label>
              <textarea className={styles.localTextarea} value={missingWordInput} onChange={e=>setMissingWordInput(e.target.value)} placeholder="word1 word2 ? word4 …" rows={3} autoComplete="off" spellCheck={false}/>
              <label className={styles.fieldLabel}>آدرس عمومی اتریوم برای تطبیق دقیق (اختیاری)</label>
              <input className={styles.localInput} value={missingWordExpectedAddress} onChange={e=>setMissingWordExpectedAddress(e.target.value)} placeholder="0x…" autoComplete="off" spellCheck={false}/>
              <button className={styles.actionButton} onClick={findMissingMnemonicWord}>بازیابی و تطبیق محلی با آدرس</button>
              {missingWordStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{missingWordStatus}</span></div>}
              {missingWordCandidates.length>0 && <div className={styles.tokenList}><div className={styles.tokenHeading}>گزینه‌های پیدا‌شده — فقط روی دستگاه</div>{missingWordCandidates.map((phrase,index)=><div className={styles.tokenRow} key={index}><span><small>{index+1}. {phrase}</small></span><button className={styles.clearButton} onClick={()=>{setMnemonicInput(phrase);setMnemonicStatus("عبارت به بخش اعتبارسنجی منتقل شد؛ برای بررسی آدرس، اعتبارسنجی محلی را اجرا کنید.");}}>انتخاب</button></div>)}</div>}
              <small className={styles.secretWarning}>checksum معتبر به‌تنهایی درستی عبارت را ثابت نمی‌کند. گزینه‌ها را با آدرس عمومی شناخته‌شده خودتان تطبیق دهید و هرگز عبارت را به سایت یا چت ارسال نکنید.</small>
            </section>
          </div>
          <section className={styles.panel}>
            <div className={styles.panelHead}><div><h2>موتور هوشمند تحلیل و بازیابی رمز</h2><p>تحلیل ساختار فایل و آزمون حداکثر ۸۰ گزینه هدفمند ساخته‌شده از سرنخ‌های مالک، فقط روی فایل انتخاب‌شده و در همین دستگاه.</p></div><span className={styles.step}>LOCAL RECOVERY</span></div>
            <label className={styles.fieldLabel}>سرنخ‌های غیرحساس که خودتان به خاطر دارید</label>
            <textarea className={styles.localTextarea} value={recoveryHints} onChange={e => setRecoveryHints(e.target.value)} placeholder="مثلاً چند واژه مرتبط، نام مستعار قدیمی، سال تقریبی یا الگوی جداکننده؛ اطلاعات محرمانه را اینجا ننویسید." rows={3}/>
            <div className={styles.secretActions}>
              <button className={styles.actionButton} onClick={buildRecoveryCandidates} disabled={recoveryBusy}>تحلیل سرنخ‌ها و ساخت گزینه‌ها</button>
              <button className={styles.actionButton} onClick={tryRecoveryCandidates} disabled={recoveryBusy || !keystoreFile}>{recoveryBusy ? "در حال آزمایش محلی…" : "آزمایش گزینه‌ها روی Keystore"}</button>
            </div>
            {recoveryStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{recoveryStatus}</span></div>}
            {recoveryFileProfile && <div className={styles.tokenList}><div className={styles.tokenHeading}>گزارش فنی فایل رمزگذاری‌شده</div><div className={styles.tokenRow}><span><b>{recoveryFileProfile.format}</b><small>قالب و ساختار</small></span><strong>{recoveryFileProfile.valid?"شناسایی شد":"نامشخص"}</strong></div>{recoveryFileProfile.cipher && <div className={styles.tokenRow}><span><b>Cipher</b><small>{recoveryFileProfile.cipher}</small></span><strong>—</strong></div>}{recoveryFileProfile.kdf && <div className={styles.tokenRow}><span><b>KDF</b><small>{recoveryFileProfile.kdf} · dklen {recoveryFileProfile.dklen ?? "?"}</small></span><strong>{recoveryFileProfile.n ? "scrypt":"—"}</strong></div>}{recoveryFileProfile.n && <div className={styles.tokenRow}><span><b>پارامترهای scrypt</b><small>r={recoveryFileProfile.r} · p={recoveryFileProfile.p}</small></span><strong>N={recoveryFileProfile.n}</strong></div>}<small>{recoveryFileProfile.note}</small></div>}
            <div className={styles.notice}><ShieldCheck size={16}/><span>موتور قالب، Cipher و KDF را از فایل انتخاب‌شده شناسایی می‌کند و حداکثر ۸۰ رمز هدفمند از سرنخ‌ها، حالت حروف، جداکننده‌ها و پسوندهای محدود می‌سازد. آزمون فقط آفلاین روی فایل انتخاب‌شده انجام می‌شود؛ حدس نامحدود یا شکستن رمزنگاری قوی وعده داده نمی‌شود.</span></div>
          </section>
          <section className={styles.panel + " " + styles.results}><div className={styles.panelHead}><div><h2>نتایج اسکن</h2><p>نتایج شناسایی اولیه فایل‌های انتخاب‌شده</p></div><span className={styles.count}>{files.length.toLocaleString("fa-IR")} مورد</span></div>
            {files.length === 0 ? <div className={styles.empty}><div><ScanLine size={25}/></div><b>هنوز فایلی بررسی نشده است</b><span>برای شروع، فایل بکاپ را از حافظه خود انتخاب کنید.</span></div> : <div className={styles.fileList}>{files.map((f, i) => <div className={styles.fileRow} key={`${f.name}-${i}`}><div className={styles.fileIcon}><FileArchive size={18}/></div><div className={styles.fileInfo}><b>{f.name}</b><small>{f.kind} · {f.modified}</small></div><span className={styles.confidence}>{f.confidence}</span><small>{(f.size / 1024).toFixed(1)} KB</small></div>)}</div>}
          </section>
        </>}

        {active === "address" && <>
          <section className={styles.panel}>
            <div className={styles.panelHead}><div><h2>کشف خودکار آدرس‌های عمومی کیف‌پول</h2><p>بدون واردکردن آدرس، فایل یا رمز؛ نمونه‌برداری از تراکنش‌های تازه ۹ شبکه EVM و فهرست‌کردن آدرس‌های دارای موجودی بومی.</p></div><span className={styles.step}>PUBLIC DISCOVERY</span></div>
            <button className={styles.actionButton} onClick={runPublicDiscovery} disabled={discoveryBusy}>{discoveryBusy ? "در حال اسکن شبکه‌ها…" : "شروع کشف خودکار کیف‌پول‌ها"}</button>
            {discoveryMessage && <div className={styles.notice}><Network size={16}/><span>{discoveryMessage}</span></div>}
            {discoveryScanned > 0 && <small className={styles.secretWarning}>تعداد آدرس‌های بررسی‌شده: {discoveryScanned.toLocaleString("fa-IR")}. فقط آدرس‌هایی که در بلوک‌های نمونه اخیر دیده شده‌اند؛ این اسکن تمام تاریخچه شبکه نیست.</small>}
            {discoveryErrors.length > 0 && <div className={styles.notice}><AlertTriangle size={16}/><span>{discoveryErrors.join(" · ")}</span></div>}
          </section>
          <section className={styles.panel}>
            <div className={styles.panelHead}><div><h2>شناسایی کیف‌پول و موجودی شبکه</h2><p>آدرس عمومی را انتخاب کنید؛ اطلاعات فقط‌خواندنی از RPC عمومی دریافت می‌شود.</p></div><span className={styles.step}>ASSET SCANNER</span></div>
            <label className={styles.fieldLabel}>شبکه</label>
            <select className={styles.localInput} value={selectedNetwork} onChange={e=>{setSelectedNetwork(e.target.value as NetworkKey);setTxPreview(null);}}>{Object.entries(NETWORKS).map(([key,n])=><option key={key} value={key}>{n.label} · {n.symbol}</option>)}</select>
            <label className={styles.fieldLabel}>آدرس عمومی کیف‌پول</label>
            <div className={styles.addressForm}><input value={address} onChange={e=>setAddress(e.target.value)} placeholder="آدرس عمومی را وارد کنید…"/><button onClick={inspectAddress} disabled={walletBusy}>{walletBusy?"در حال بررسی…":"بررسی موجودی"} <ArrowUpRight size={16}/></button></div>
            {walletMessage && <div className={styles.notice}><AlertTriangle size={16}/><span>{walletMessage}</span></div>}
            {wallets.length>0 && <div className={styles.walletList}>{wallets.map((w,i)=><button className={styles.walletCard} key={w.network+":"+w.address} onClick={()=>{setSelectedWallet(w);setAddress(w.address);setSelectedNetwork(w.network);setTxPreview(null);}}><span><b>{NETWORKS[w.network].label}</b><small dir="ltr">{w.address.slice(0,10)}…{w.address.slice(-8)}</small></span><strong>{w.balance} {w.symbol}</strong></button>)}</div>}
          </section>
          {selectedWallet && <section className={styles.panel}>
            <div className={styles.panelHead}><div><h2>جزئیات کیف‌پول انتخاب‌شده</h2><p>{selectedWallet.networkName} · داده عمومی · {new Date(selectedWallet.checkedAt).toLocaleString("fa-IR")}</p></div><span className={styles.step}>WATCH ONLY</span></div>
            <div className={styles.assetBalance}><small>موجودی بومی شبکه</small><strong>{selectedWallet.balance} {selectedWallet.symbol}</strong><small dir="ltr">{selectedWallet.address}</small></div>
            <button className={styles.actionButton} onClick={()=>setActive("scan")}>بازگشایی با فایل پشتیبان یا عبارت بازیابی</button>
            <div className={styles.tokenList}><div className={styles.tokenHeading}>دارایی‌های توکنی شناسایی‌شده</div>{selectedWallet.tokens.length ? selectedWallet.tokens.map(token=><div className={styles.tokenRow} key={token.contract}><span><b>{token.symbol}</b><small>{token.name}</small><small dir="ltr">{token.contract}</small></span><strong>{token.balance}</strong></div>) : <div className={styles.emptyToken}>توکن دارای موجودی از نمایه‌گر عمومی دریافت نشد.</div>}</div>
            <div className={styles.notice}><ShieldCheck size={16}/><span>{selectedWallet.tokenScanStatus} · این فهرست موجودی عمومی است و مالکیت یا امکان خرج‌کردن را اثبات نمی‌کند.</span></div>
            <div className={styles.transferPanel}>
              <div className={styles.panelHead}><div><h3>انتقال دارایی</h3><p>ارسال فقط از طریق کیف‌پول خارجی متصل و پس از تأیید در همان کیف‌پول.</p></div></div>
              <button className={styles.actionButton} onClick={connectExternalWallet}>بازکردن و اتصال کیف‌پول انتخاب‌شده</button>
              {connectedAddress && <div className={styles.notice}><ShieldCheck size={16}/><span>حساب متصل: {connectedAddress}</span></div>}
              <label className={styles.fieldLabel}>آدرس مقصد</label><input className={styles.localInput} value={txRecipient} onChange={e=>{setTxRecipient(e.target.value);setTxPreview(null);}} placeholder="آدرس عمومی مقصد"/>
              <label className={styles.fieldLabel}>دارایی برای انتقال</label><select className={styles.localInput} value={txAsset} onChange={e=>{setTxAsset(e.target.value);setTxPreview(null);}}><option value="native">{selectedWallet.symbol} · دارایی بومی</option>{selectedWallet.tokens.map(token=><option key={token.contract} value={token.contract}>{token.symbol} · {token.name}</option>)}</select><label className={styles.fieldLabel}>مقدار انتقال</label><input className={styles.localInput} inputMode="decimal" value={txAmount} onChange={e=>{setTxAmount(e.target.value);setTxPreview(null);}} placeholder="مثلاً 0.01"/>
              <button className={styles.actionButton} onClick={previewTransfer} disabled={txBusy}>محاسبه کارمزد و پیش‌نمایش</button>
              {txPreview && <div className={styles.transferReview}><b>بازبینی پیش از ارسال</b><span>شبکه: {selectedWallet.networkName}</span><span>مقصد: {txRecipient}</span><span>دارایی: {txPreview.asset === "native" ? selectedWallet.symbol : selectedWallet.tokens.find(token=>token.contract===txPreview.asset)?.symbol ?? "Token"}</span><span>مقدار: {txAmount}</span><span>کارمزد تقریبی: {txPreview.fee} {selectedWallet.symbol}</span><button className={styles.actionButton} onClick={confirmTransfer} disabled={txBusy}>{txBusy?"در حال ارسال…":"تأیید نهایی و درخواست ارسال در کیف‌پول"}</button></div>}
              {txStatus && <div className={styles.notice}><AlertTriangle size={16}/><span>{txStatus}</span></div>}
              <div className={styles.notice}><LockKeyhole size={16}/><span>برنامه کلید خصوصی کیف‌پول متصل را دریافت نمی‌کند. انتقال دارایی بومی و توکن‌های ERC-20 در شبکه‌های EVM پشتیبانی‌شده پس از پیش‌نمایش و تأیید داخل کیف‌پول انجام می‌شود؛ Bitcoin و Solana فعلاً فقط موجودی‌خوانی دارند.</span></div>
            </div>
          </section>}
        </>}

        {active === "guide" && <section className={styles.panel}><div className={styles.panelHead}><div><h2>چک‌لیست بازیابی امن</h2><p>مراحل پیشنهادی برای بازیابی کیف‌پول متعلق به خودتان</p></div></div>{["نسخه‌های پشتیبان قدیمی را در حافظه‌ها و دستگاه‌های خود پیدا کنید.","نام فایل، تاریخ ایجاد و نرم‌افزار سازنده بکاپ را مشخص کنید.","رمزهای احتمالی را فقط به‌صورت محلی و در نرم‌افزار معتبر کیف‌پول آزمایش کنید.","از فایل اصلی یک کپی فقط‌خواندنی تهیه کنید و روی نسخه کپی کار کنید.","پس از بازیابی، دارایی را به کیف‌پول امن جدید منتقل کنید؛ ابتدا مالکیت و مقصد را بررسی کنید."].map((s,i)=><div className={styles.checkRow} key={s}><span>{String(i+1).padStart(2,"0")}</span><p>{s}</p><CheckCircle2 size={17}/></div>)}</section>}

        {active === "security" && <section className={styles.panel}><div className={styles.panelHead}><div><h2>مرکز امنیت و محدودیت‌ها</h2><p>کنترل اطلاعات حساس و شفافیت قابلیت‌ها</p></div></div><div className={styles.securityGrid}><div className={styles.securityItem}><ShieldCheck/><b>عدم ارسال اسرار</b><p>عبارت بازیابی، رمز و کلید خصوصی نباید در چت یا سرور وارد شوند.</p></div><div className={styles.securityItem}><LockKeyhole/><b>انتخاب آگاهانه فایل</b><p>اسکن فقط روی فایل‌ها یا پوشه‌هایی انجام می‌شود که خودتان انتخاب کرده‌اید؛ سیستم‌عامل دسترسی مخفی و سراسری نمی‌دهد.</p></div><div className={styles.securityItem}><AlertTriangle/><b>بدون تضمین شکستن رمز</b><p>هیچ ابزاری قادر به بازکردن تضمینی تمام کیف‌پول‌ها نیست.</p></div><div className={styles.securityItem}><Network/><b>انتقال با تأیید کیف‌پول</b><p>ارسال بومی شبکه‌های EVM پس از پیش‌نمایش و تأیید داخل کیف‌پول خارجی انجام می‌شود.</p></div></div><div className={styles.notice}><Shield size={16}/><span>این نسخه شناسایی فایل، رمزگشایی محلی Ethereum Keystore، اعتبارسنجی BIP39 و خواندن موجودی بومی ۹ شبکه EVM به‌علاوه Bitcoin و Solana را فراهم می‌کند. توکن‌ها، NFTها، شبکه‌های غیر EVM برای انتقال و بازیابی عمومی همه قالب‌ها هنوز کامل نیستند.</span></div></section>}
      </div>
      <footer className={styles.footer}><span>CRYPTO RECOVERY AI</span><span>ابزار کمکی بازیابی · مسئولیت کنترل کلیدها با مالک کیف‌پول است</span></footer>
    </section>
  </main>;
}