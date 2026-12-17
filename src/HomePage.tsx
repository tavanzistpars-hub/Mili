import React, { useMemo, useRef, useState } from "react";
import { AlertTriangle, ArrowUpRight, CheckCircle2, ChevronLeft, CircleHelp, FileArchive, FileSearch, Fingerprint, FolderSearch, Gauge, KeyRound, LockKeyhole, Network, Plus, ScanLine, Shield, ShieldCheck, Wallet as WalletIcon, X } from "lucide-react";
import styles from "./_index.module.css";
import { Wallet } from "ethers";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { generateRecoveryCandidates } from "./recoveryIntelligence";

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
  const [keystoreStatus, setKeystoreStatus] = useState("");
  const [recoveredWallet, setRecoveredWallet] = useState<{address:string; privateKey:string} | null>(null);
  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [mnemonicInput, setMnemonicInput] = useState("");
  const [mnemonicStatus, setMnemonicStatus] = useState("");
  const [recoveryHints, setRecoveryHints] = useState("");
  const [recoveryCandidates, setRecoveryCandidates] = useState<string[]>([]);
  const [recoveryStatus, setRecoveryStatus] = useState("");
  const [recoveryBusy, setRecoveryBusy] = useState(false);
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

  async function verifyKeystore() {
    if (!keystoreFile || !keystorePassword) { setKeystoreStatus("فایل Keystore و رمز آن را وارد کنید."); return; }
    setRecoveredWallet(null); setShowPrivateKey(false);
    setKeystoreStatus("در حال بررسی رمز به‌صورت محلی…");
    try {
      const json = await keystoreFile.text();
      const wallet = await Wallet.fromEncryptedJson(json, keystorePassword);
      setRecoveredWallet({address:wallet.address, privateKey:wallet.privateKey});
      setKeystoreStatus("رمز صحیح است. آدرس بازیابی شد؛ کلید خصوصی فقط با درخواست صریح شما در همین صفحه نمایش داده می‌شود.");
    } catch {
      setKeystoreStatus("رمز نادرست است یا فایل با قالب پشتیبانی‌شده سازگار نیست.");
    } finally {
      setKeystorePassword("");
    }
  }

  function verifyMnemonic() {
    const candidate = mnemonicInput.trim().toLowerCase().replace(/\s+/g, " ");
    if (!candidate) { setMnemonicStatus("عبارت بازیابی را در همین دستگاه وارد کنید."); return; }
    try {
      const valid = validateMnemonic(candidate, wordlist);
      if (valid) { const wallet = Wallet.fromPhrase(candidate); setMnemonicStatus(`عبارت معتبر است. آدرس اتریوم مشتق‌شده: ${wallet.address}. این بررسی مالکیت یا موجودی را اثبات نمی‌کند.`); }
      else setMnemonicStatus("عبارت با checksum استاندارد انگلیسی BIP39 معتبر نیست.");
    } catch { setMnemonicStatus("عبارت قابل بررسی نیست؛ تعداد کلمات یا واژه‌ها را کنترل کنید."); }
    setMnemonicInput("");
  }

  function buildRecoveryCandidates() {
    const generated = generateRecoveryCandidates(recoveryHints, 20);
    setRecoveryCandidates(generated);
    setRecoveryStatus(generated.length
      ? `${generated.length} رمز احتمالی از سرنخ‌های واردشده ساخته شد؛ همه پردازش‌ها محلی هستند.`
      : "برای ساخت گزینه‌ها، چند سرنخ غیرحساس مثل واژه‌های احتمالی، الگوی نوشتار یا سال مرتبط وارد کنید.");
  }

  async function tryRecoveryCandidates() {
    if (!keystoreFile) { setRecoveryStatus("ابتدا فایل Keystore متعلق به خودتان را انتخاب کنید."); return; }
    const candidates = recoveryCandidates.length ? recoveryCandidates : generateRecoveryCandidates(recoveryHints, 20);
    if (!candidates.length) { setRecoveryStatus("ابتدا سرنخ‌ها را وارد و گزینه‌های احتمالی را بسازید."); return; }
    setRecoveryBusy(true);
    setRecoveredWallet(null);
    setShowPrivateKey(false);
    setRecoveryStatus(`آزمایش محلی ${candidates.length} گزینه محدود روی فایل انتخاب‌شده آغاز شد…`);
    try {
      const json = await keystoreFile.text();
      for (let i = 0; i < candidates.length; i++) {
        try {
          const wallet = await Wallet.fromEncryptedJson(json, candidates[i]);
          setRecoveredWallet({ address: wallet.address, privateKey: wallet.privateKey });
          setRecoveryStatus(`رمز در گزینه ${i + 1} از ${candidates.length} پیدا شد. رمز از حافظه موقت برنامه پاک شد؛ کلید فقط با درخواست شما نمایش داده می‌شود.`);
          return;
        } catch { /* Wrong candidate or unsupported keystore: continue locally. */ }
      }
      setRecoveryStatus(`هیچ‌یک از ${candidates.length} گزینه محدود جواب نداد. سرنخ‌های دقیق‌تر یا بکاپ دیگری لازم است.`);
    } finally {
      setRecoveryBusy(false);
      setRecoveryCandidates([]);
    }
  }

  const nav = [
    { id: "scan", label: "اسکن فایل‌ها", icon: FolderSearch },
    { id: "address", label: "بررسی آدرس عمومی", icon: Network },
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
              <label className={styles.fieldLabel}>رمز فایل (فقط محلی)</label><input className={styles.localInput} type="password" autoComplete="off" value={keystorePassword} onChange={e => setKeystorePassword(e.target.value)} placeholder="رمز را فقط اینجا وارد کنید"/>
              <button className={styles.actionButton} onClick={verifyKeystore}>آزمایش رمز روی دستگاه</button>
              {keystoreStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{keystoreStatus}</span></div>}
              {recoveredWallet && <div className={styles.recoveredBox}><b>اطلاعات بازیابی‌شده روی همین دستگاه</b><small>آدرس عمومی: {recoveredWallet.address}</small><div className={styles.secretActions}><button className={styles.actionButton} onClick={() => setShowPrivateKey(v => !v)}>{showPrivateKey ? "پنهان‌کردن کلید خصوصی" : "نمایش کلید خصوصی برای من"}</button><button className={styles.clearButton} onClick={() => {setRecoveredWallet(null);setShowPrivateKey(false);setKeystoreStatus("اطلاعات بازیابی‌شده از حافظه صفحه پاک شد.");}}>پاک‌کردن</button></div>{showPrivateKey && <><code className={styles.secretValue} dir="ltr">{recoveredWallet.privateKey}</code><small className={styles.secretWarning}>این کلید هرگز نباید با شخص دیگری به اشتراک گذاشته شود؛ هرکس آن را داشته باشد می‌تواند دارایی را کنترل کند.</small></>}</div>}
            </section>
            <section className={styles.panel}><div className={styles.panelHead}><div><h2>اعتبارسنجی عبارت BIP39</h2><p>فعلاً واژه‌نامه انگلیسی؛ فقط بررسی checksum، نه بازیابی کلید.</p></div><span className={styles.step}>BIP39</span></div>
              <label className={styles.fieldLabel}>عبارت بازیابی را فقط در این کادر محلی وارد کنید</label><textarea className={styles.localTextarea} value={mnemonicInput} onChange={e => setMnemonicInput(e.target.value)} placeholder="کلمات را با فاصله وارد کنید؛ پس از بررسی پاک می‌شوند." rows={4} autoComplete="off" spellCheck={false}/>
              <button className={styles.actionButton} onClick={verifyMnemonic}>اعتبارسنجی محلی</button>
              {mnemonicStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{mnemonicStatus}</span></div>}
            </section>
          </div>
          <section className={styles.panel}>
            <div className={styles.panelHead}><div><h2>موتور هوشمند سرنخ‌یابی رمز</h2><p>ساخت و آزمون حداکثر ۲۰ گزینه هدفمند، فقط روی Keystore انتخاب‌شده و در همین دستگاه.</p></div><span className={styles.step}>LOCAL RECOVERY</span></div>
            <label className={styles.fieldLabel}>سرنخ‌های غیرحساس که خودتان به خاطر دارید</label>
            <textarea className={styles.localTextarea} value={recoveryHints} onChange={e => setRecoveryHints(e.target.value)} placeholder="مثلاً چند واژه مرتبط، نام مستعار قدیمی، سال تقریبی یا الگوی جداکننده؛ اطلاعات محرمانه را اینجا ننویسید." rows={3}/>
            <div className={styles.secretActions}>
              <button className={styles.actionButton} onClick={buildRecoveryCandidates} disabled={recoveryBusy}>تحلیل سرنخ‌ها و ساخت گزینه‌ها</button>
              <button className={styles.actionButton} onClick={tryRecoveryCandidates} disabled={recoveryBusy || !keystoreFile}>{recoveryBusy ? "در حال آزمایش محلی…" : "آزمایش گزینه‌ها روی Keystore"}</button>
            </div>
            {recoveryStatus && <div className={styles.notice}><LockKeyhole size={16}/><span>{recoveryStatus}</span></div>}
            <div className={styles.notice}><ShieldCheck size={16}/><span>این موتور فقط از سرنخ‌هایی که خودتان وارد می‌کنید، گونه‌های ساده نوشتاری و پسوندهای محدود می‌سازد. هیچ حمله نامحدود، واژه‌نامه مخفی یا ارسال اطلاعاتی وجود ندارد؛ رمزهای آزمایش‌شده در رابط نمایش داده نمی‌شوند.</span></div>
          </section>
          <section className={styles.panel + " " + styles.results}><div className={styles.panelHead}><div><h2>نتایج اسکن</h2><p>نتایج شناسایی اولیه فایل‌های انتخاب‌شده</p></div><span className={styles.count}>{files.length.toLocaleString("fa-IR")} مورد</span></div>
            {files.length === 0 ? <div className={styles.empty}><div><ScanLine size={25}/></div><b>هنوز فایلی بررسی نشده است</b><span>برای شروع، فایل بکاپ را از حافظه خود انتخاب کنید.</span></div> : <div className={styles.fileList}>{files.map((f, i) => <div className={styles.fileRow} key={`${f.name}-${i}`}><div className={styles.fileIcon}><FileArchive size={18}/></div><div className={styles.fileInfo}><b>{f.name}</b><small>{f.kind} · {f.modified}</small></div><span className={styles.confidence}>{f.confidence}</span><small>{(f.size / 1024).toFixed(1)} KB</small></div>)}</div>}
          </section>
        </>}

        {active === "address" && <section className={styles.panel}><div className={styles.panelHead}><div><h2>بررسی آدرس عمومی</h2><p>آدرس عمومی را وارد کنید؛ هرگز کلید خصوصی یا عبارت بازیابی را وارد نکنید.</p></div><span className={styles.step}>PUBLIC DATA</span></div><label className={styles.fieldLabel}>آدرس کیف‌پول عمومی</label><div className={styles.addressForm}><input value={address} onChange={e => setAddress(e.target.value)} placeholder="آدرس عمومی را وارد کنید…"/><button onClick={() => setNotice(address.trim() ? "آدرس ثبت شد؛ اتصال به سرویس‌های داده زنجیره هنوز در این نسخه فعال نشده است." : "ابتدا یک آدرس عمومی وارد کنید.")}>بررسی آدرس <ArrowUpRight size={16}/></button></div><div className={styles.notice}><AlertTriangle size={16}/><span>از روی آدرس عمومی نمی‌توان کلید خصوصی یا رمز کیف‌پول را استخراج کرد. نمایش داده زنجیره در این نسخه هنوز به API زنده متصل نیست.</span></div></section>}

        {active === "guide" && <section className={styles.panel}><div className={styles.panelHead}><div><h2>چک‌لیست بازیابی امن</h2><p>مراحل پیشنهادی برای بازیابی کیف‌پول متعلق به خودتان</p></div></div>{["نسخه‌های پشتیبان قدیمی را در حافظه‌ها و دستگاه‌های خود پیدا کنید.","نام فایل، تاریخ ایجاد و نرم‌افزار سازنده بکاپ را مشخص کنید.","رمزهای احتمالی را فقط به‌صورت محلی و در نرم‌افزار معتبر کیف‌پول آزمایش کنید.","از فایل اصلی یک کپی فقط‌خواندنی تهیه کنید و روی نسخه کپی کار کنید.","پس از بازیابی، دارایی را به کیف‌پول امن جدید منتقل کنید؛ ابتدا مالکیت و مقصد را بررسی کنید."].map((s,i)=><div className={styles.checkRow} key={s}><span>{String(i+1).padStart(2,"0")}</span><p>{s}</p><CheckCircle2 size={17}/></div>)}</section>}

        {active === "security" && <section className={styles.panel}><div className={styles.panelHead}><div><h2>مرکز امنیت و محدودیت‌ها</h2><p>کنترل اطلاعات حساس و شفافیت قابلیت‌ها</p></div></div><div className={styles.securityGrid}><div className={styles.securityItem}><ShieldCheck/><b>عدم ارسال اسرار</b><p>عبارت بازیابی، رمز و کلید خصوصی نباید در چت یا سرور وارد شوند.</p></div><div className={styles.securityItem}><LockKeyhole/><b>انتخاب آگاهانه فایل</b><p>اسکن فقط روی فایل‌ها یا پوشه‌هایی انجام می‌شود که خودتان انتخاب کرده‌اید؛ سیستم‌عامل دسترسی مخفی و سراسری نمی‌دهد.</p></div><div className={styles.securityItem}><AlertTriangle/><b>بدون تضمین شکستن رمز</b><p>هیچ ابزاری قادر به بازکردن تضمینی تمام کیف‌پول‌ها نیست.</p></div><div className={styles.securityItem}><X/><b>تراکنش غیرفعال</b><p>امضای تراکنش، ارسال، دریافت و انتقال دارایی در این نسخه وجود ندارد.</p></div></div><div className={styles.notice}><Shield size={16}/><span>این نسخه شناسایی سرآیند فایل، رمزگشایی محلی Ethereum Keystore و اعتبارسنجی BIP39 را در مرورگر پیاده می‌کند. استخراج امن آرشیوها، رمزگشایی wallet.dat، بازیابی خودکار رمز و اتصال زنده شبکه‌ها هنوز پیاده‌سازی و آزمون نشده‌اند.</span></div></section>}
      </div>
      <footer className={styles.footer}><span>CRYPTO RECOVERY AI</span><span>ابزار کمکی بازیابی · مسئولیت کنترل کلیدها با مالک کیف‌پول است</span></footer>
    </section>
  </main>;
}