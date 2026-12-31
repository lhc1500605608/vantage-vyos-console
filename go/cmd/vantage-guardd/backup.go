package main

import (
	"strconv"
	"strings"

	"vantage/internal/backup"
)

const defaultBackupDir = "/config/vantage/backups"

// loadGuardBackupService builds the guardd-side encrypted-backup service from
// root-controlled environment only. Missing or invalid configuration yields a
// disabled service with a static notice: guardd still starts, no passphrase is
// generated, and no passphrase, path or raw file error is logged or returned.
func loadGuardBackupService(store backup.SnapshotSource, env func(string) string) *backup.Service {
	if env == nil {
		env = func(string) string { return "" }
	}
	webdav := backup.LoadWebDAVSettings(env)
	dir := strings.TrimSpace(env("VANTAGE_BACKUP_DIR"))
	if dir == "" {
		dir = defaultBackupDir
	}
	dbPath := strings.TrimSpace(env("VANTAGE_BACKUP_DB_PATH"))
	keep := backup.DefaultServiceKeep
	if raw := strings.TrimSpace(env("VANTAGE_BACKUP_KEEP")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return backup.NewService(backup.ServiceOptions{
				Dir: dir, Keep: 0, Source: store,
				DisabledCode:   "DISABLED_INVALID_RETENTION",
				DisabledNotice: "VANTAGE_BACKUP_KEEP must be an integer between 1 and 1000. Web backup management is disabled.",
				WebDAV:         webdav,
			})
		}
		keep = parsed
	}
	passEnv := env("VANTAGE_BACKUP_PASSPHRASE")
	passFile := strings.TrimSpace(env("VANTAGE_BACKUP_PASSPHRASE_FILE"))
	var passphrase []byte
	switch {
	case passEnv != "" && passFile != "":
		return backup.NewService(backup.ServiceOptions{
			Dir: dir, Keep: keep, Source: store,
			DisabledCode:   "DISABLED_AMBIGUOUS_PASSPHRASE",
			DisabledNotice: "Both VANTAGE_BACKUP_PASSPHRASE and VANTAGE_BACKUP_PASSPHRASE_FILE are set; configure exactly one. Web backup management is disabled.",
			WebDAV:         webdav,
		})
	case passFile != "":
		read, err := backup.ReadPassphraseFile(passFile)
		if err != nil {
			return backup.NewService(backup.ServiceOptions{
				Dir: dir, Keep: keep, Source: store,
				DisabledCode:   "DISABLED_PASSPHRASE_FILE",
				DisabledNotice: "The configured backup passphrase file is unusable: it must be an owner-only 0600 regular file readable by guardd containing a valid passphrase (at least 12 characters). Web backup management is disabled.",
				WebDAV:         webdav,
			})
		}
		passphrase = read
	case passEnv != "":
		passphrase = []byte(passEnv)
	default:
		// No passphrase configured: NewService returns a disabled service that
		// still reports retention, the directory state and manifest metadata.
		return backup.NewService(backup.ServiceOptions{Dir: dir, Keep: keep, Source: store, WebDAV: webdav})
	}
	svc := backup.NewService(backup.ServiceOptions{
		Dir:        dir,
		Keep:       keep,
		Passphrase: passphrase,
		Source:     store,
		WebDAV:     webdav,
		DBPath:     dbPath,
	})
	for i := range passphrase {
		passphrase[i] = 0
	}
	return svc
}
