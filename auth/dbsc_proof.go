package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

const (
	dbscProofTyp  = "dbsc+jwt"
	maxProofBytes = 4096
)

type dbscProofMode int

const (
	dbscProofRegister dbscProofMode = iota
	dbscProofRefresh
)

var errInvalidProof = errors.New("auth: invalid DBSC proof")

// parseDBSCProof verifies a Secure-Session-Response JWT. On any error the
// public key and jti are empty. Register mode requires a P-256 jwk in the
// header; refresh mode rejects jwk and verifies with stored.
func parseDBSCProof(raw string, mode dbscProofMode, stored []byte) (pub []byte, jti string, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			pub = nil
			jti = ""
			err = errInvalidProof
		}
		if err != nil {
			pub = nil
			jti = ""
		}
	}()

	proof, err := parseSFString(raw)
	if err != nil {
		return nil, "", err
	}
	if len(proof) == 0 || len(proof) > maxProofBytes {
		return nil, "", errInvalidProof
	}

	var parsedPub []byte
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(
		proof,
		claims,
		func(tok *jwt.Token) (any, error) {
			if typ, _ := tok.Header["typ"].(string); typ != dbscProofTyp {
				return nil, errInvalidProof
			}
			alg, _ := tok.Header["alg"].(string)
			if alg != "ES256" {
				return nil, errInvalidProof
			}
			_, hasJWK := tok.Header["jwk"]
			switch mode {
			case dbscProofRegister:
				if !hasJWK {
					return nil, errInvalidProof
				}
				keyBytes, err := publicKeyFromJWK(tok.Header["jwk"])
				if err != nil {
					return nil, err
				}
				parsedPub = keyBytes
				return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), keyBytes)
			case dbscProofRefresh:
				if hasJWK {
					return nil, errInvalidProof
				}
				if len(stored) == 0 {
					return nil, errInvalidProof
				}
				return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), stored)
			default:
				return nil, errInvalidProof
			}
		},
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithStrictDecoding(),
	)
	if err != nil || tok == nil || !tok.Valid {
		return nil, "", errInvalidProof
	}
	jti, _ = claims["jti"].(string)
	if jti == "" {
		return nil, "", errInvalidProof
	}
	if mode == dbscProofRegister {
		return parsedPub, jti, nil
	}
	return nil, jti, nil
}

func parseSFString(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errInvalidProof
	}
	if raw[0] == '"' {
		s, err := strconv.Unquote(raw)
		if err != nil {
			return "", errInvalidProof
		}
		return s, nil
	}
	return raw, nil
}

func publicKeyFromJWK(raw any) ([]byte, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errInvalidProof
	}
	if _, ok := m["d"]; ok {
		return nil, errInvalidProof
	}
	kty, _ := m["kty"].(string)
	crv, _ := m["crv"].(string)
	if kty != "EC" || crv != "P-256" {
		return nil, errInvalidProof
	}
	xStr, _ := m["x"].(string)
	yStr, _ := m["y"].(string)
	x, err := decodeJWKCoord(xStr)
	if err != nil {
		return nil, err
	}
	y, err := decodeJWKCoord(yStr)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 65)
	buf[0] = 0x04
	copy(buf[1:33], x)
	copy(buf[33:65], y)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), buf)
	if err != nil {
		return nil, errInvalidProof
	}
	out, err := pub.Bytes()
	if err != nil {
		return nil, errInvalidProof
	}
	return out, nil
}

func decodeJWKCoord(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errInvalidProof
	}
	return b, nil
}
