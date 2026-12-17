# Build and capability status

## Android package
The GitHub Actions workflow builds a **debug APK wrapper for the React/Capacitor application**. A successful CI run is required before an APK can be distributed. The package is not yet a production-signed release and has not been device-tested.

## Implemented application scope
- User-selected file inspection in the app; Android-wide silent scanning is not implemented.
- Ethereum V3 JSON keystore decryption using a password supplied locally by the owner.
- BIP-39 phrase checksum validation and Ethereum address derivation.
- Public address lookups are separate from private-key recovery.

## Explicit limitations
- There is no universal method to discover or decrypt every wallet automatically.
- A public address cannot be used to derive its private key.
- Recovery requires valid owner-provided recovery material (for example, a backup, seed words, or password).
- Chain coverage and live network adapters must be individually implemented and tested; a configured network list is not proof of working integrations.
- No transaction signing, sending, or transfer is enabled.
- Do not enter seed phrases, private keys, or passwords into chat or remote services.

## Current CI repair
The Android build previously failed because `vite.config.ts` imports `@vitejs/plugin-react`, which was missing from `package.json`. That dependency has now been added. The next Actions run must confirm the complete APK build and artifact upload.
