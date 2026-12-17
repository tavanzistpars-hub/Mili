# CRYPTO RECOVERY AI

Privacy-first wallet recovery assistant. This repository contains a portable web/PWA build of the current application and an Android APK workflow.

## Build locally
```bash
npm install
npm run build
```

## Android APK
GitHub Actions builds a debug APK on every push to `main`. Open **Actions → Android APK → latest successful run → Artifacts** to download it.

## Current scope
- User-selected files only; local metadata inspection.
- Ethereum V3 keystore password verification in the browser.
- BIP39 English mnemonic checksum validation.
- Public address entry UI; live blockchain explorer APIs are not connected yet.
- No transaction signing or asset transfers.

## Security
Never commit wallet backups, passwords, seed phrases, private keys, or other recovery secrets. Use only wallets you own or are explicitly authorized to recover. Public addresses cannot reveal private keys. Recovery is not guaranteed.
