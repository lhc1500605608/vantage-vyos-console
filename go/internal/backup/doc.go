// Package backup implements verifiable, passphrase-encrypted backups of the
// native VyOS configuration stored in guardd's last-known-good snapshots.
//
// A backup file is self-contained ciphertext: an authenticated header
// (version, KDF parameters, salt, nonce, creation time, hostname, source
// snapshot and fingerprint) followed by an AES-256-GCM sealed payload that
// carries the native VyOS configuration plus the same fingerprint. The header
// is bound to the ciphertext as additional authenticated data, so neither the
// metadata nor the configuration can be changed without detection.
//
// The package never needs a VyOS shell for Create or Verify. Restore loads the
// decrypted native configuration through the existing vyos.Backend
// (LoadCommit, then live fingerprint verification, then Confirm, then Save)
// and only confirms after the running configuration matches the backup
// fingerprint.
package backup
