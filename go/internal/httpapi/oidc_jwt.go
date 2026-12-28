package httpapi

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	oidcMaxJWTSegmentLength = 16 * 1024
	oidcMaxJWTLength        = oidcMaxJWTSegmentLength*3 + 2
	oidcExpSkewMs           = 60_000
	oidcIatSkewMs           = 120_000
	oidcNbfSkewMs           = 60_000
)

var (
	oidcBase64URLSegmentRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	oidcEmailPatternRe     = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	oidcLabelRe            = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type oidcAlgSpec struct {
	kty     string
	curves  []string
	hash    crypto.Hash
	useHash bool
	edwards bool
}

// Only asymmetric JWS algorithms are accepted; "none" and HMAC can never be selected.
var oidcSigningAlgorithms = map[string]oidcAlgSpec{
	"RS256": {kty: "RSA", hash: crypto.SHA256, useHash: true},
	"RS384": {kty: "RSA", hash: crypto.SHA384, useHash: true},
	"RS512": {kty: "RSA", hash: crypto.SHA512, useHash: true},
	"ES256": {kty: "EC", curves: []string{"P-256"}, hash: crypto.SHA256, useHash: true},
	"ES384": {kty: "EC", curves: []string{"P-384"}, hash: crypto.SHA384, useHash: true},
	"ES512": {kty: "EC", curves: []string{"P-521"}, hash: crypto.SHA512, useHash: true},
	"EdDSA": {kty: "OKP", curves: []string{"Ed25519", "Ed448"}, edwards: true},
}

type oidcJwk map[string]any

func oidcDecodeSegment(segment string) ([]byte, bool) {
	if len(segment) == 0 || len(segment) > oidcMaxJWTSegmentLength || !oidcBase64URLSegmentRe.MatchString(segment) {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, false
	}
	return data, true
}

func oidcDecodeJWTJSON(segment string) (any, bool) {
	raw, ok := oidcDecodeSegment(segment)
	if !ok || !utf8.Valid(raw) {
		return nil, false
	}
	var out any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, false
	}
	return out, true
}

func oidcSelectCandidateKeys(keys []oidcJwk, alg, kid string, hasKid bool) []oidcJwk {
	spec, ok := oidcSigningAlgorithms[alg]
	if !ok {
		return nil
	}
	usable := make([]oidcJwk, 0, len(keys))
	for _, key := range keys {
		if kty, _ := key["kty"].(string); kty != spec.kty {
			continue
		}
		if len(spec.curves) > 0 {
			crv, _ := key["crv"].(string)
			matched := false
			for _, c := range spec.curves {
				if crv == c {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if v, present := key["alg"]; present {
			if s, ok := v.(string); !ok || s != alg {
				continue
			}
		}
		if v, present := key["use"]; present {
			if s, ok := v.(string); !ok || s != "sig" {
				continue
			}
		}
		if v, present := key["key_ops"]; present {
			arr, ok := v.([]any)
			if !ok {
				continue
			}
			verify := false
			for _, item := range arr {
				if s, ok := item.(string); ok && s == "verify" {
					verify = true
					break
				}
			}
			if !verify {
				continue
			}
		}
		if v, present := key["kid"]; present {
			if _, ok := v.(string); !ok {
				continue
			}
		}
		usable = append(usable, key)
	}
	if hasKid {
		out := make([]oidcJwk, 0, 1)
		for _, key := range usable {
			if s, _ := key["kid"].(string); s == kid {
				out = append(out, key)
			}
		}
		return out
	}
	if len(usable) == 1 {
		return usable
	}
	return nil
}

func oidcDecodeB64Field(value any) ([]byte, bool) {
	s, ok := value.(string)
	if !ok || s == "" || !oidcBase64URLSegmentRe.MatchString(s) {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return data, true
}

func oidcPublicKeyFromJWK(jwk oidcJwk, spec oidcAlgSpec) (any, bool) {
	switch spec.kty {
	case "RSA":
		nBytes, ok := oidcDecodeB64Field(jwk["n"])
		if !ok {
			return nil, false
		}
		eBytes, ok := oidcDecodeB64Field(jwk["e"])
		if !ok || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, false
		}
		e := new(big.Int).SetBytes(eBytes)
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil, false
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 512 {
			return nil, false
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, true
	case "EC":
		crv, _ := jwk["crv"].(string)
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, false
		}
		xBytes, ok := oidcDecodeB64Field(jwk["x"])
		if !ok {
			return nil, false
		}
		yBytes, ok := oidcDecodeB64Field(jwk["y"])
		if !ok {
			return nil, false
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(xBytes) > size || len(yBytes) > size {
			return nil, false
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, false
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, true
	case "OKP":
		crv, _ := jwk["crv"].(string)
		if crv != "Ed25519" {
			return nil, false
		}
		xBytes, ok := oidcDecodeB64Field(jwk["x"])
		if !ok || len(xBytes) != ed25519.PublicKeySize {
			return nil, false
		}
		return ed25519.PublicKey(xBytes), true
	}
	return nil, false
}

func oidcHashFor(spec oidcAlgSpec, data []byte) ([]byte, bool) {
	if !spec.useHash || !spec.hash.Available() {
		return nil, false
	}
	h := spec.hash.New()
	_, _ = h.Write(data)
	return h.Sum(nil), true
}

func oidcVerifyWithJWK(jwk oidcJwk, spec oidcAlgSpec, data, signature []byte) bool {
	pub, ok := oidcPublicKeyFromJWK(jwk, spec)
	if !ok {
		return false
	}
	switch key := pub.(type) {
	case *rsa.PublicKey:
		digest, ok := oidcHashFor(spec, data)
		if !ok {
			return false
		}
		return rsa.VerifyPKCS1v15(key, spec.hash, digest, signature) == nil
	case *ecdsa.PublicKey:
		digest, ok := oidcHashFor(spec, data)
		if !ok {
			return false
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*size {
			return false
		}
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		return ecdsa.Verify(key, digest, r, s)
	case ed25519.PublicKey:
		if !spec.edwards || len(signature) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(key, data, signature)
	}
	return false
}

func oidcNumberClaim(value any) (float64, bool) {
	switch n := value.(type) {
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return 0, false
		}
		return f, true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

func oidcSecureEquals(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func oidcValidateClaims(claims map[string]any, opts oidcOptions, expectedNonce string, nowMs int64) error {
	invalid := func(message string) error { return &oidcFlowError{Reason: "id_token_invalid", Message: message} }
	if iss, _ := claims["iss"].(string); iss != opts.Issuer {
		return invalid("ID token issuer mismatch")
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 255 || strings.TrimSpace(sub) == "" {
		return invalid("ID token subject is invalid")
	}
	var audiences []string
	switch aud := claims["aud"].(type) {
	case string:
		audiences = []string{aud}
	case []any:
		if len(aud) == 0 {
			return invalid("ID token audience is invalid")
		}
		for _, item := range aud {
			s, ok := item.(string)
			if !ok {
				return invalid("ID token audience is invalid")
			}
			audiences = append(audiences, s)
		}
	default:
		return invalid("ID token audience is invalid")
	}
	audienceOK := false
	for _, a := range audiences {
		if a == opts.ClientID {
			audienceOK = true
			break
		}
	}
	if !audienceOK {
		return invalid("ID token audience does not include this client")
	}
	if len(audiences) > 1 {
		if azp, ok := claims["azp"].(string); !ok || azp != opts.ClientID {
			return invalid("ID token authorized party is missing or invalid")
		}
	}
	if rawAzp, present := claims["azp"]; present {
		azp, ok := rawAzp.(string)
		if !ok || azp != opts.ClientID {
			return invalid("ID token authorized party mismatch")
		}
	}
	exp, ok := oidcNumberClaim(claims["exp"])
	if !ok {
		return invalid("ID token expiry is invalid")
	}
	if !(float64(nowMs) < exp*1000+oidcExpSkewMs) {
		return invalid("ID token has expired")
	}
	iat, ok := oidcNumberClaim(claims["iat"])
	if !ok {
		return invalid("ID token issued-at time is invalid")
	}
	if iat*1000 > float64(nowMs)+oidcIatSkewMs {
		return invalid("ID token was issued in the future")
	}
	if rawNbf, present := claims["nbf"]; present {
		nbf, ok := oidcNumberClaim(rawNbf)
		if !ok {
			return invalid("ID token not-before time is invalid")
		}
		if float64(nowMs)+oidcNbfSkewMs < nbf*1000 {
			return invalid("ID token is not valid yet")
		}
	}
	nonce, ok := claims["nonce"].(string)
	if !ok || !oidcSecureEquals(nonce, expectedNonce) {
		return invalid("ID token nonce mismatch")
	}
	return nil
}

// oidcVerifyIDToken validates the compact JWS signature (via JWKS), time claims, issuer, audience and nonce.
func (o *oidcRuntime) verifyIDToken(idToken, expectedNonce string, nowMs int64) (map[string]any, error) {
	invalid := func(message string) error { return &oidcFlowError{Reason: "id_token_invalid", Message: message} }
	if idToken == "" || len(idToken) > oidcMaxJWTLength || strings.Count(idToken, ".") != 2 {
		return nil, invalid("ID token is not a compact JWS of valid size")
	}
	segments := strings.Split(idToken, ".")
	headerSegment, payloadSegment, signatureSegment := segments[0], segments[1], segments[2]
	for _, segment := range segments {
		if len(segment) == 0 || len(segment) > oidcMaxJWTSegmentLength || !oidcBase64URLSegmentRe.MatchString(segment) {
			return nil, invalid("ID token contains an invalid segment")
		}
	}
	headerAny, ok := oidcDecodeJWTJSON(headerSegment)
	if !ok {
		return nil, invalid("invalid ID token header encoding")
	}
	header, ok := headerAny.(map[string]any)
	if !ok {
		return nil, invalid("ID token header is not an object")
	}
	if _, present := header["crit"]; present {
		return nil, invalid("ID token uses unsupported critical headers")
	}
	alg, ok := header["alg"].(string)
	if !ok {
		return nil, invalid("ID token uses an unsupported signing algorithm")
	}
	spec, ok := oidcSigningAlgorithms[alg]
	if !ok {
		return nil, invalid("ID token uses an unsupported signing algorithm")
	}
	kid := ""
	hasKid := false
	if rawKid, present := header["kid"]; present {
		s, ok := rawKid.(string)
		if !ok || s == "" || len(s) > 512 {
			return nil, invalid("ID token key id is invalid")
		}
		kid, hasKid = s, true
	}
	signingInput := []byte(headerSegment + "." + payloadSegment)
	signature, err := base64.RawURLEncoding.DecodeString(signatureSegment)
	if err != nil {
		return nil, invalid("ID token signature encoding is invalid")
	}
	keys, err := o.getJWKS(false)
	if err != nil {
		return nil, err
	}
	candidates := oidcSelectCandidateKeys(keys, alg, kid, hasKid)
	if len(candidates) == 0 {
		// A key may have rotated since the JWKS was cached; retry the fetch once for this token.
		keys, err = o.getJWKS(true)
		if err != nil {
			return nil, err
		}
		candidates = oidcSelectCandidateKeys(keys, alg, kid, hasKid)
	}
	if len(candidates) == 0 {
		return nil, invalid("no matching signing key is published")
	}
	verified := false
	for _, candidate := range candidates {
		if oidcVerifyWithJWK(candidate, spec, signingInput, signature) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, invalid("ID token signature verification failed")
	}
	payloadAny, ok := oidcDecodeJWTJSON(payloadSegment)
	if !ok {
		return nil, invalid("invalid ID token payload encoding")
	}
	claims, ok := payloadAny.(map[string]any)
	if !ok {
		return nil, invalid("ID token claims are not an object")
	}
	if err := oidcValidateClaims(claims, o.opts, expectedNonce, nowMs); err != nil {
		return nil, err
	}
	return claims, nil
}

var _ = errors.New
