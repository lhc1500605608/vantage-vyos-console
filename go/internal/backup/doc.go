// Package backup implements verifiable, passphrase-encrypted backups of the
// native VyOS configuration stored in guardd's last-known-good snapshots.
//
// Two containers are supported. The legacy .vngbak envelope is self-contained
// ciphertext: an authenticated header (version, KDF parameters, salt, nonce,
// creation time, hostname, source snapshot and fingerprint) followed by an
// AES-256-GCM sealed payload that carries the native VyOS configuration plus
// the same fingerprint. The header is bound to the ciphertext as additional
// authenticated data, so neither the metadata nor the configuration can be
// changed without detection. Package-internal data is organized as a
// consolidated .tar.gz archive: a bounded plaintext manifest plus the same
// encrypted router-config envelope as its only payload. Archives never contain
// a plaintext configuration, credential, passphrase or the Vantage SQLite
// database; unknown members, non-regular tar entries and path traversal shapes
// are rejected without extracting anything to disk.
//
// New managed backups (Run / CreateArchive) produce one .tar.gz archive.
// Legacy .vngbak files stay readable, verifiable, prunable and restorable.
// Create writes a legacy envelope unless the output name ends in .tar.gz.
//
// The package never needs a VyOS shell for Create, CreateArchive, Verify or
// InspectFile. Restore loads the decrypted native configuration through the
// existing vyos.Backend (LoadCommit, then live fingerprint verification, then
// Confirm, then Save) and only confirms after the running configuration
// matches the backup fingerprint. Restore only replaces the router
// configuration; database/users/audit restoration is out of scope.
//
// Run can optionally upload each successful archive to a root-configured
// HTTPS WebDAV directory with an HTTPS PUT and Basic Auth. Upload credentials
// live only in the invoking process, never in the API, UI, manifest or logs;
// an upload failure is recorded but never deletes the local backup.
package backup
