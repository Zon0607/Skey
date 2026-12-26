# SKey Pro Code Review Styleguide

When reviewing pull requests for this repository (ESP32-S3 hardware password manager / FIDO2 CTAP2.1 authenticator / BLE HID AutoType / WebUSB console), prioritize security, correctness, and embedded reliability over cosmetic formatting.

## Critical Security Rules

1. **Memory & Crypto Hygiene**
   - Sensitive buffers (PINs, recovery codes, master seeds, private keys, plaintext passwords/TOTP secrets, session tokens) must be wiped after use with `skey::secureZero(...)` or `ScopedStringWipe`.
   - Compare secrets, MACs, hashes, and PINs in constant time (never `memcmp` or `strcmp` on secrets).
   - Use hardware CSPRNG (`esp_fill_random` / `esp_random` via crypto abstraction); never use `rand()` or predictable seeds for security values.
   - Never log plaintext secrets, PINs, TOTP seeds, master secrets, or recovery codes over UART/Serial or USB responses.

2. **Storage Atomicity & Fail-Closed State**
   - Writes to NVS (`Preferences`) or LittleFS affecting vault credentials, FIDO2 master seed, resident keys, PIN hashes, or retry counters must be atomic/rollback-safe (e.g., temp-file + rename, phase-marker recovery, or preserving existing data until the new write commits).
   - PIN/recovery retry counters and lockouts must fail closed: if reading or decrementing a counter fails, reject the operation rather than granting access or skipping the decrement.
   - Never bypass power-cycle reset windows, permanent lockout flags, or `recoverInterruptedRestore()` checks.

3. **FIDO2 CTAP2.1 & BLE HID Security**
   - Enforce canonical CBOR decoding and strict bounds checks on all CTAPHID / CTAP2.1 / WebUSB inputs.
   - Enforce User Presence (UP) and User Verification (UV) / `pinUvAuthParam` rules per CTAP2.1; do not skip physical K3 confirmation prompts.
   - BLE HID (`src/skey_ble_kbd.cpp`) must enforce bonding + MITM + LE Secure Connections and transmit keystrokes only when the link is encrypted and authenticated/bonded.
   - Respect Wi-Fi AP / BLE mutual exclusion and heap/SRAM safety on ESP32-S3 (`NimBLEDevice::deinit` callback lifetime, FreeRTOS task stack sizes).

4. **WebUSB & AP Web UI (`web/skey-web.html`)**
   - Prevent XSS and DOM injection: avoid unsanitized `innerHTML` with vault labels, usernames, RP IDs, or error strings; prefer `textContent` and safe DOM construction.
   - Validate all user inputs and `.skeybak` backup envelopes before sending commands or overwriting device state.

5. **Public Repo Hygiene (Hard Block)**
   - Reject any commit introducing `SKEY_HIL_TEST`, virtual button injection hooks, hardcoded test PINs/keys, or debug backdoors into public branches.
   - Ignore `.vscode/extensions.json` unless explicitly part of a PR.

## Review Output Preference
- Flag real bugs, security vulnerabilities, race conditions, heap/stack risks, and edge-case regressions with clear impact and concrete minimal fixes.
- Skip nitpicks that do not affect correctness, security, or maintainability.
