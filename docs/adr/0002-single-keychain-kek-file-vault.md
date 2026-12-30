# One Keychain KEK over an AEAD file vault

The macOS Keychain holds a single 32-byte key-encryption key (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`); every secret lives in one `0600` vault file encrypted with AES-256-GCM under a key derived per write by HKDF-SHA256 from a fresh 32-byte salt, with versioned AAD (`varco-vault-v1`). The Keychain item never syncs off the device, and the number of Keychain items stays at one however many credentials the vault holds.

- **Constraint:** this is a persisted format. Changing the cipher, KDF, or record layout requires a new AAD version and a read path for `varco-vault-v1` files.
