package httpapi

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"strings"
	"testing"
)

func testPNG(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 7), G: uint8(y * 5), B: 120, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func testJPEG(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: 200, G: uint8(x * 9), B: uint8(y * 3), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

const testWebPBase64 = "UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA=="

func testWebP(t *testing.T) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(testWebPBase64)
	if err != nil {
		t.Fatalf("decode webp fixture: %v", err)
	}
	return data
}

func avatarDataURL(mime string, data []byte) string {
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
}

func TestProfileSelfServiceAllRolesAndAvatars(t *testing.T) {
	e := newAPI(t, nil)

	// Anonymous requests are rejected before any profile mutation.
	expectError(t, e.do(e.newClient(), http.MethodPut, "/api/auth/profile", map[string]any{"displayName": "Anon"}, nil), 401, "UNAUTHENTICATED")

	admin := e.newClient()
	adminAuth := e.mustLogin(admin, "admin", "admin")
	adminID := jsonID(t, adminAuth["user"].(map[string]any))

	// Admin edits own display name, email and PNG avatar. Role/permissions and session stay intact.
	adminPNG := testPNG(t, 24, 24)
	resp := e.do(admin, http.MethodPut, "/api/auth/profile", map[string]any{
		"displayName":   "  陈默（管理员）  ",
		"email":         "Admin@Example.COM",
		"avatarDataUrl": avatarDataURL("image/png", adminPNG),
	}, nil)
	expectStatus(t, resp, 200)
	updated := resp.JSON(t)
	expectField(t, updated, "id", float64(adminID))
	expectField(t, updated, "username", "admin")
	expectField(t, updated, "displayName", "陈默（管理员）")
	expectField(t, updated, "email", "Admin@example.com")
	expectField(t, updated, "role", "admin")
	expectField(t, updated, "enabled", true)
	if perms, _ := updated["permissions"].([]any); len(perms) != 8 {
		t.Fatalf("admin permissions changed after profile update: %v", updated["permissions"])
	}
	adminAvatarURL, _ := updated["avatarUrl"].(string)
	if !strings.HasPrefix(adminAvatarURL, fmt.Sprintf("/api/users/%d/avatar?v=", adminID)) {
		t.Fatalf("unexpected avatarUrl: %q", adminAvatarURL)
	}
	// /api/auth/me and avatar endpoint reflect the change for the existing session.
	me := e.do(admin, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	meUser := me["user"].(map[string]any)
	expectField(t, meUser, "displayName", "陈默（管理员）")
	expectField(t, meUser, "email", "Admin@example.com")
	expectField(t, meUser, "avatarUrl", adminAvatarURL)
	avatarResp := e.do(admin, http.MethodGet, adminAvatarURL, nil, nil)
	expectStatus(t, avatarResp, 200)
	if !bytes.Equal(avatarResp.Body, adminPNG) {
		t.Fatalf("served avatar bytes differ from uploaded PNG")
	}
	if got := avatarResp.Header.Get("Content-Type"); got != "image/png" {
		t.Fatalf("avatar content-type = %q", got)
	}
	if got := avatarResp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("avatar nosniff = %q", got)
	}
	if got := avatarResp.Header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("avatar cache-control = %q", got)
	}
	if got := avatarResp.Header.Get("Content-Disposition"); got != "inline" {
		t.Fatalf("avatar content-disposition = %q", got)
	}

	// Operator (non-admin) edits own profile with JPEG avatar.
	op := e.newClient()
	e.mustLogin(op, "operator", "ops-demo")
	opJPEG := testJPEG(t, 32, 20)
	resp = e.do(op, http.MethodPut, "/api/auth/profile", map[string]any{
		"displayName":   "周奕（值班）",
		"avatarDataUrl": avatarDataURL("image/jpeg", opJPEG),
	}, nil)
	expectStatus(t, resp, 200)
	opUpdated := resp.JSON(t)
	expectField(t, opUpdated, "displayName", "周奕（值班）")
	expectField(t, opUpdated, "role", "operator")
	opAvatarURL, _ := opUpdated["avatarUrl"].(string)
	if opAvatarURL == "" {
		t.Fatalf("operator avatarUrl missing: %v", opUpdated)
	}
	opAvatar := e.do(op, http.MethodGet, opAvatarURL, nil, nil)
	expectStatus(t, opAvatar, 200)
	if !bytes.Equal(opAvatar.Body, opJPEG) || opAvatar.Header.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("operator avatar fetch mismatch: type=%q len=%d", opAvatar.Header.Get("Content-Type"), len(opAvatar.Body))
	}

	// Viewer edits own profile with WebP avatar.
	viewer := e.newClient()
	e.mustLogin(viewer, "viewer", "view-demo")
	webp := testWebP(t)
	resp = e.do(viewer, http.MethodPut, "/api/auth/profile", map[string]any{
		"displayName":   "林夏（访客）",
		"avatarDataUrl": avatarDataURL("image/webp", webp),
	}, nil)
	expectStatus(t, resp, 200)
	viewerUpdated := resp.JSON(t)
	expectField(t, viewerUpdated, "displayName", "林夏（访客）")
	expectField(t, viewerUpdated, "role", "viewer")
	viewerAvatarURL, _ := viewerUpdated["avatarUrl"].(string)
	viewerAvatar := e.do(viewer, http.MethodGet, viewerAvatarURL, nil, nil)
	expectStatus(t, viewerAvatar, 200)
	if !bytes.Equal(viewerAvatar.Body, webp) || viewerAvatar.Header.Get("Content-Type") != "image/webp" {
		t.Fatalf("viewer webp avatar mismatch: type=%q len=%d", viewerAvatar.Header.Get("Content-Type"), len(viewerAvatar.Body))
	}

	// Avatar access control: self and admin only.
	expectError(t, e.do(viewer, http.MethodGet, opAvatarURL, nil, nil), 403, "FORBIDDEN")
	expectError(t, e.do(op, http.MethodGet, adminAvatarURL, nil, nil), 403, "FORBIDDEN")
	expectStatus(t, e.do(admin, http.MethodGet, opAvatarURL, nil, nil), 200)
	expectError(t, e.do(e.newClient(), http.MethodGet, adminAvatarURL, nil, nil), 401, "UNAUTHENTICATED")
	expectError(t, e.do(admin, http.MethodGet, "/api/users/not-a-number/avatar", nil, nil), 404, "USER_NOT_FOUND")
	expectError(t, e.do(admin, http.MethodGet, "/api/users/999999/avatar", nil, nil), 404, "AVATAR_NOT_FOUND")

	// Clearing email and removing the avatar works and leaves the session valid.
	resp = e.do(op, http.MethodPut, "/api/auth/profile", map[string]any{"email": "", "avatarDataUrl": ""}, nil)
	expectStatus(t, resp, 200)
	cleared := resp.JSON(t)
	expectField(t, cleared, "email", "")
	if _, ok := cleared["avatarUrl"]; ok {
		t.Fatalf("removed avatar still exposes avatarUrl: %v", cleared)
	}
	expectError(t, e.do(op, http.MethodGet, opAvatarURL, nil, nil), 404, "AVATAR_NOT_FOUND")
	expectStatus(t, e.do(op, http.MethodGet, "/api/auth/me", nil, nil), 200)

	// Privilege escalation via self-service is impossible: unknown fields are rejected.
	viewerID := jsonID(t, viewerUpdated)
	expectError(t, e.do(viewer, http.MethodPut, "/api/auth/profile", map[string]any{"role": "admin"}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(viewer, http.MethodPut, "/api/auth/profile", map[string]any{"permissions": []string{"changes.apply"}}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(viewer, http.MethodPut, "/api/auth/profile", map[string]any{"username": "root"}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(viewer, http.MethodPut, "/api/auth/profile", map[string]any{}, nil), 400, "VALIDATION_ERROR")
	var role string
	var perms int
	if err := e.srv.Store.DB().QueryRow("SELECT role FROM users WHERE id = ?", viewerID).Scan(&role); err != nil || role != "viewer" {
		t.Fatalf("viewer role changed: role=%q err=%v", role, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM user_permissions WHERE user_id = ?", viewerID).Scan(&perms); err != nil || perms != 0 {
		t.Fatalf("viewer permissions changed: count=%d err=%v", perms, err)
	}
}

func TestProfileValidationAndAvatarRejection(t *testing.T) {
	e := newAPI(t, nil)
	c := e.newClient()
	e.mustLogin(c, "viewer", "view-demo")

	// Establish a baseline avatar so rejections can prove nothing was mutated.
	baseline := testPNG(t, 8, 8)
	resp := e.do(c, http.MethodPut, "/api/auth/profile", map[string]any{"displayName": "林夏", "avatarDataUrl": avatarDataURL("image/png", baseline)}, nil)
	expectStatus(t, resp, 200)
	baselineURL, _ := resp.JSON(t)["avatarUrl"].(string)
	if baselineURL == "" {
		t.Fatalf("baseline avatar missing")
	}

	cases := []struct {
		name   string
		body   map[string]any
		status int
		code   string
	}{
		{"empty display name", map[string]any{"displayName": "   "}, 400, "VALIDATION_ERROR"},
		{"display name too long", map[string]any{"displayName": strings.Repeat("名", 65)}, 400, "VALIDATION_ERROR"},
		{"display name control char", map[string]any{"displayName": "bad\x01name"}, 400, "VALIDATION_ERROR"},
		{"email too long", map[string]any{"email": strings.Repeat("a", 64) + "@" + strings.Repeat("b", 62) + "." + strings.Repeat("c", 62) + "." + strings.Repeat("d", 62) + ".com"}, 400, "VALIDATION_ERROR"},
		{"email no at", map[string]any{"email": "not-an-email"}, 400, "VALIDATION_ERROR"},
		{"email double dot", map[string]any{"email": "a..b@example.com"}, 400, "VALIDATION_ERROR"},
		{"email spaces", map[string]any{"email": "a b@example.com"}, 400, "VALIDATION_ERROR"},
		{"email missing tld", map[string]any{"email": "user@localhost"}, 400, "VALIDATION_ERROR"},
		{"email control char", map[string]any{"email": "user@example.com\x00"}, 400, "VALIDATION_ERROR"},
		{"email wrong type", map[string]any{"email": 123}, 400, "VALIDATION_ERROR"},
		{"avatar svg rejected", map[string]any{"avatarDataUrl": "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte("<svg xmlns='http://www.w3.org/2000/svg'/>"))}, 400, "AVATAR_INVALID_TYPE"},
		{"avatar gif rejected", map[string]any{"avatarDataUrl": "data:image/gif;base64," + base64.StdEncoding.EncodeToString([]byte("GIF89a"))}, 400, "AVATAR_INVALID_TYPE"},
		{"avatar data url without base64", map[string]any{"avatarDataUrl": "data:image/png,hello"}, 400, "AVATAR_INVALID_TYPE"},
		{"avatar not data url", map[string]any{"avatarDataUrl": "https://example.com/a.png"}, 400, "AVATAR_INVALID_TYPE"},
		{"avatar bad base64", map[string]any{"avatarDataUrl": "data:image/png;base64,@@@@"}, 400, "AVATAR_INVALID_IMAGE"},
		{"avatar png magic with garbage", map[string]any{"avatarDataUrl": avatarDataURL("image/png", append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{1}, 32)...))}, 400, "AVATAR_INVALID_IMAGE"},
		{"avatar jpeg magic garbage", map[string]any{"avatarDataUrl": avatarDataURL("image/jpeg", []byte{0xFF, 0xD8, 0xFF, 0x00, 0x01, 0x02})}, 400, "AVATAR_INVALID_IMAGE"},
		{"avatar magic mismatch", map[string]any{"avatarDataUrl": avatarDataURL("image/jpeg", baseline)}, 400, "AVATAR_INVALID_TYPE"},
		{"avatar webp truncated", map[string]any{"avatarDataUrl": avatarDataURL("image/webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8L"))}, 400, "AVATAR_INVALID_IMAGE"},
		{"avatar dimension too wide", map[string]any{"avatarDataUrl": avatarDataURL("image/png", testPNG(t, 5000, 1))}, 400, "AVATAR_INVALID_IMAGE"},
		{"avatar too large", map[string]any{"avatarDataUrl": avatarDataURL("image/png", bytes.Repeat([]byte{'A'}, MaxAvatarTestBytes+1))}, 400, "AVATAR_TOO_LARGE"},
		{"avatar wrong type", map[string]any{"avatarDataUrl": 42}, 400, "VALIDATION_ERROR"},
		{"unknown field", map[string]any{"displayName": "X", "isAdmin": true}, 400, "VALIDATION_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := e.do(c, http.MethodPut, "/api/auth/profile", tc.body, nil)
			expectError(t, resp, tc.status, tc.code)
		})
	}

	// Oversized entire body -> 413 before parsing.
	huge := `{"avatarDataUrl":"data:image/png;base64,` + strings.Repeat("A", 4<<20) + `"}`
	expectError(t, e.do(c, http.MethodPut, "/api/auth/profile", huge, nil), 413, "PAYLOAD_TOO_LARGE")

	// Rejections were atomic: display name, avatar URL and stored bytes are unchanged.
	me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)["user"].(map[string]any)
	expectField(t, me, "displayName", "林夏")
	expectField(t, me, "avatarUrl", baselineURL)
	avatar := e.do(c, http.MethodGet, baselineURL, nil, nil)
	expectStatus(t, avatar, 200)
	if !bytes.Equal(avatar.Body, baseline) {
		t.Fatalf("baseline avatar mutated by rejected requests")
	}
}

// MaxAvatarTestBytes mirrors auth.MaxAvatarBytes without exporting test-only coupling.
const MaxAvatarTestBytes = 2 << 20

func TestAdminProfileManagementAndSecurity(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	adminAuth := e.mustLogin(admin, "admin", "admin")
	adminID := jsonID(t, adminAuth["user"].(map[string]any))

	zoePNG := testPNG(t, 16, 16)
	// Create accepts email + avatar and never leaks password hashes or bytes.
	resp := e.do(admin, http.MethodPost, "/api/admin/users", map[string]any{
		"username":      "zoe",
		"displayName":   "Zoe Viewer",
		"email":         "Zoe@Example.com",
		"avatarDataUrl": avatarDataURL("image/png", zoePNG),
		"password":      "zoe-long-password",
		"role":          "viewer",
	}, nil)
	expectStatus(t, resp, 201)
	zoe := resp.JSON(t)
	zoeID := jsonID(t, zoe)
	expectField(t, zoe, "displayName", "Zoe Viewer")
	expectField(t, zoe, "email", "Zoe@example.com")
	zoeAvatarURL, _ := zoe["avatarUrl"].(string)
	if !strings.HasPrefix(zoeAvatarURL, fmt.Sprintf("/api/users/%d/avatar?v=", zoeID)) {
		t.Fatalf("created user avatarUrl = %q", zoeAvatarURL)
	}
	for _, forbidden := range []string{"passwordHash", "password_hash", "avatarData", "password"} {
		if _, ok := zoe[forbidden]; ok {
			t.Fatalf("managed user leaked %q", forbidden)
		}
	}
	createdAvatar := e.do(admin, http.MethodGet, zoeAvatarURL, nil, nil)
	expectStatus(t, createdAvatar, 200)
	if !bytes.Equal(createdAvatar.Body, zoePNG) {
		t.Fatalf("created user's avatar mismatch")
	}

	// Invalid create input is rejected without creating the account.
	expectError(t, e.do(admin, http.MethodPost, "/api/admin/users", map[string]any{
		"username": "badmail", "password": "valid-long-password", "role": "viewer", "email": "not-an-email",
	}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/admin/users", map[string]any{
		"username": "badavatar", "password": "valid-long-password", "role": "viewer", "avatarDataUrl": "data:image/png;base64,bm90IGFuIGltYWdl",
	}, nil), 400, "AVATAR_INVALID_IMAGE")
	var createdCount int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM users WHERE username IN ('badmail','badavatar')").Scan(&createdCount); err != nil || createdCount != 0 {
		t.Fatalf("invalid create left rows behind: count=%d err=%v", createdCount, err)
	}

	// Zoe logs in before the admin edits her profile.
	zoeClient := e.newClient()
	zoeAuth := e.mustLogin(zoeClient, "zoe", "zoe-long-password")
	expectField(t, zoeAuth["user"].(map[string]any), "displayName", "Zoe Viewer")
	expectField(t, zoeAuth["user"].(map[string]any), "email", "Zoe@example.com")

	// Admin updates only profile fields via the permissions endpoint: role and permissions are preserved.
	zoeJPEG := testJPEG(t, 28, 28)
	resp = e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{
		"displayName":   "Zoe Renamed",
		"email":         "zoe2@example.com",
		"avatarDataUrl": avatarDataURL("image/jpeg", zoeJPEG),
	}, nil)
	expectStatus(t, resp, 200)
	managed := resp.JSON(t)
	expectField(t, managed, "displayName", "Zoe Renamed")
	expectField(t, managed, "email", "zoe2@example.com")
	expectField(t, managed, "role", "viewer")
	if perms, _ := managed["permissions"].([]any); len(perms) != 0 {
		t.Fatalf("viewer permissions changed: %v", managed["permissions"])
	}
	newAvatarURL, _ := managed["avatarUrl"].(string)
	if newAvatarURL == "" || newAvatarURL == zoeAvatarURL {
		t.Fatalf("avatarUrl not refreshed: old=%q new=%q", zoeAvatarURL, newAvatarURL)
	}
	// Profile-only admin edits do not revoke sessions.
	me := e.do(zoeClient, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)["user"].(map[string]any)
	expectField(t, me, "displayName", "Zoe Renamed")
	expectField(t, me, "email", "zoe2@example.com")
	expectField(t, me, "avatarUrl", newAvatarURL)
	zoeAvatar := e.do(zoeClient, http.MethodGet, newAvatarURL, nil, nil)
	expectStatus(t, zoeAvatar, 200)
	if !bytes.Equal(zoeAvatar.Body, zoeJPEG) || zoeAvatar.Header.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("updated avatar mismatch: type=%q len=%d", zoeAvatar.Header.Get("Content-Type"), len(zoeAvatar.Body))
	}

	// Admin removes the avatar; session remains valid.
	resp = e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{"avatarDataUrl": ""}, nil)
	expectStatus(t, resp, 200)
	if _, ok := resp.JSON(t)["avatarUrl"]; ok {
		t.Fatalf("avatarUrl still present after removal")
	}
	expectError(t, e.do(admin, http.MethodGet, newAvatarURL, nil, nil), 404, "AVATAR_NOT_FOUND")

	// Invalid profile change is rejected atomically (display name not partially applied).
	expectError(t, e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{
		"displayName": "Should Not Stick", "avatarDataUrl": "data:image/png;base64,bm90IGFuIGltYWdl",
	}, nil), 400, "AVATAR_INVALID_IMAGE")
	if got, _ := e.srv.Users.Get(zoeID); got.DisplayName != "Zoe Renamed" {
		t.Fatalf("display name partially applied: %q", got.DisplayName)
	}

	// Combined role + profile change still revokes sessions and applies both.
	resp = e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{
		"role": "operator", "permissions": []string{"containers.managed.operate"}, "displayName": "Zoe Operator",
	}, nil)
	expectStatus(t, resp, 200)
	expectField(t, resp.JSON(t), "role", "operator")
	expectField(t, resp.JSON(t), "displayName", "Zoe Operator")
	zoeMe := e.do(zoeClient, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	if zoeMe["user"] != nil {
		t.Fatalf("role change no longer revokes sessions: %v", zoeMe["user"])
	}
	expectError(t, e.do(zoeClient, http.MethodGet, "/api/auth/mfa", nil, nil), 401, "UNAUTHENTICATED")
	zoeRelogin := e.newClient()
	reloginAuth := e.mustLogin(zoeRelogin, "zoe", "zoe-long-password")
	expectField(t, reloginAuth["user"].(map[string]any), "displayName", "Zoe Operator")
	expectField(t, reloginAuth["user"].(map[string]any), "role", "operator")

	// Non-admins cannot use admin endpoints to edit anyone (including themselves).
	expectError(t, e.do(zoeRelogin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", adminID), map[string]any{"displayName": "Hacked"}, nil), 403, "FORBIDDEN")
	expectError(t, e.do(zoeRelogin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{"displayName": "Self Promo"}, nil), 403, "FORBIDDEN")
	expectError(t, e.do(zoeRelogin, http.MethodPost, "/api/admin/users", map[string]any{"username": "evil", "password": "valid-long-password", "role": "admin"}, nil), 403, "FORBIDDEN")

	// Admin edits own profile through user management without changing role/session.
	resp = e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", adminID), map[string]any{
		"displayName": "Root Admin", "avatarDataUrl": avatarDataURL("image/png", adminPNGForTest(t)),
	}, nil)
	expectStatus(t, resp, 200)
	selfManaged := resp.JSON(t)
	expectField(t, selfManaged, "displayName", "Root Admin")
	expectField(t, selfManaged, "role", "admin")
	expectField(t, e.do(admin, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)["user"].(map[string]any), "displayName", "Root Admin")

	// Last-admin/self-demotion guards still win and do not partially apply profile fields.
	expectError(t, e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", adminID), map[string]any{
		"role": "operator", "displayName": "Demoted Admin",
	}, nil), 409, "LAST_ADMIN")
	if got, _ := e.srv.Users.Get(adminID); got.DisplayName != "Root Admin" || got.Role != "admin" {
		t.Fatalf("self-demotion rejection partially applied: %+v", got)
	}

	// Unknown/empty admin updates are rejected.
	expectError(t, e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/users/999999/permissions", map[string]any{"displayName": "Nobody"}, nil), 404, "USER_NOT_FOUND")

	// Audit trail: profile actions exist, contain no email value, password, avatar bytes or base64 payloads.
	audit := e.do(admin, http.MethodGet, "/api/admin/audit?page=1&pageSize=100", nil, nil)
	expectStatus(t, audit, 200)
	actions := map[string]bool{}
	for _, item := range audit.JSON(t)["items"].([]any) {
		entry := item.(map[string]any)
		actions[entry["action"].(string)] = true
	}
	for _, want := range []string{"user.profile.updated", "user.created", "user.role.updated"} {
		if !actions[want] {
			t.Fatalf("audit missing action %q; have %v", want, actions)
		}
	}
	rawAudit := string(audit.Body)
	for _, secret := range []string{"zoe2@example.com", "Zoe@example.com", "zoe-long-password", base64.StdEncoding.EncodeToString(zoeJPEG)[:32], base64.StdEncoding.EncodeToString(zoePNG)[:32]} {
		if strings.Contains(rawAudit, secret) {
			t.Fatalf("audit leaked %q", secret)
		}
	}
}

func adminPNGForTest(t *testing.T) []byte {
	return testPNG(t, 12, 12)
}

func TestProfileAllowedWhileMfaEnrollmentRequired(t *testing.T) {
	e := newAPI(t, map[string]string{"MFA_ENFORCEMENT": "all"})
	c := e.newClient()
	auth := e.mustLogin(c, "viewer", "view-demo")
	user := auth["user"].(map[string]any)
	expectField(t, user, "mfaEnrollmentRequired", true)
	// Protected admin API is still blocked while enrollment is pending.
	expectError(t, e.do(c, http.MethodGet, "/api/admin/users", nil, nil), 403, "MFA_ENROLLMENT_REQUIRED")
	// Self-service profile editing and own avatar rendering are allowed.
	pngBytes := testPNG(t, 10, 10)
	resp := e.do(c, http.MethodPut, "/api/auth/profile", map[string]any{
		"displayName": "待绑定访客", "avatarDataUrl": avatarDataURL("image/png", pngBytes),
	}, nil)
	expectStatus(t, resp, 200)
	avatarURL, _ := resp.JSON(t)["avatarUrl"].(string)
	if avatarURL == "" {
		t.Fatalf("avatarUrl missing while enrollment required")
	}
	avatar := e.do(c, http.MethodGet, avatarURL, nil, nil)
	expectStatus(t, avatar, 200)
	if !bytes.Equal(avatar.Body, pngBytes) {
		t.Fatalf("avatar bytes mismatch while enrollment required")
	}
	// Still blocked from unrelated APIs after editing the profile.
	expectError(t, e.do(c, http.MethodGet, "/api/admin/users", nil, nil), 403, "MFA_ENROLLMENT_REQUIRED")
}

// Ensure the self-service audit action is recorded too.
func TestSelfProfileUpdateAudit(t *testing.T) {
	e := newAPI(t, nil)
	viewer := e.newClient()
	e.mustLogin(viewer, "viewer", "view-demo")
	resp := e.do(viewer, http.MethodPut, "/api/auth/profile", map[string]any{"displayName": "审计访客", "email": "viewer@example.com"}, nil)
	expectStatus(t, resp, 200)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	audit := e.do(admin, http.MethodGet, "/api/admin/audit?page=1&pageSize=50", nil, nil)
	expectStatus(t, audit, 200)
	raw := string(audit.Body)
	if !strings.Contains(raw, "auth.profile.updated") || !strings.Contains(raw, "已更新显示名称、邮箱") {
		t.Fatalf("self profile audit missing: %s", raw)
	}
	if strings.Contains(raw, "viewer@example.com") {
		t.Fatalf("self profile audit leaked email value")
	}
}
