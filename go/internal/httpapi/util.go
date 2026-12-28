package httpapi

import (
	"strconv"

	"vantage/internal/config"
	"vantage/internal/store"
)

var configBuiltinDemoPasswords = config.BuiltinDemoPasswords

func itoa(v int) string { return strconv.Itoa(v) }

func truncateRunes(value string, max int) string {
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

func storeAuditEntry(actorID *int64, actorName, action, target, result, detail, ip string) store.AuditEntry {
	return store.AuditEntry{ActorID: actorID, ActorName: actorName, Action: action, Target: target, Result: result, Detail: detail, IP: ip}
}

func storeAuditLoginFailure(username, detail, ip string) store.AuditEntry {
	return store.AuditEntry{ActorName: username, Action: "auth.login.failure", Target: username, Result: "failure", Detail: detail, IP: ip}
}
