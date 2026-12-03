package bom

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const PayloadTypeCycloneDX = "application/vnd.cyclonedx+json"

// DSSEEnvelope follows the Dead Simple Signing Envelope specification.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // base64-encoded payload
	Signatures  []DSSESignature `json:"signatures"`
}

type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"` // base64-encoded signature (Ed25519 or ECDSA)
}

// GenerateKeyPair creates a fresh Ed25519 key pair.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// GenerateECDSAKeyPair creates a fresh ECDSA key pair (elliptic.P256() or elliptic.P384()).
func GenerateECDSAKeyPair(curve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	if curve != elliptic.P256() && curve != elliptic.P384() {
		return nil, fmt.Errorf("unsupported ecdsa curve %v (expected P-256 or P-384)", curve)
	}
	return ecdsa.GenerateKey(curve, rand.Reader)
}

// EncodePrivateKeyPEM encodes an Ed25519 or ECDSA private key as PKCS#8 PEM.
func EncodePrivateKeyPEM(priv crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS8 private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// EncodePublicKeyPEM encodes an Ed25519 or ECDSA public key as PKIX/SPKI PEM.
func EncodePublicKeyPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// LoadSignPrivateKey parses a DSSE signing private key from PKCS#8 PEM (Ed25519 or ECDSA P-256/P-384),
// SEC1 EC PEM (ECDSA P-256/P-384), or raw base64-encoded Ed25519 bytes (standard agbom.key format).
func LoadSignPrivateKey(raw []byte) (crypto.Signer, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("empty private key")
	}
	if strings.HasPrefix(trimmed, "-----BEGIN ") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("invalid PEM private key block")
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			switch k := key.(type) {
			case ed25519.PrivateKey:
				return k, nil
			case *ecdsa.PrivateKey:
				if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
					return nil, fmt.Errorf("unsupported ecdsa curve %v (expected P-256 or P-384)", k.Curve)
				}
				return k, nil
			default:
				return nil, fmt.Errorf("unsupported PKCS8 private key type %T (expected Ed25519 or ECDSA)", key)
			}
		}
		if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			if ecKey.Curve != elliptic.P256() && ecKey.Curve != elliptic.P384() {
				return nil, fmt.Errorf("unsupported ecdsa curve %v (expected P-256 or P-384)", ecKey.Curve)
			}
			return ecKey, nil
		}
		return nil, errors.New("failed to parse PEM private key as PKCS8 or SEC1 EC key")
	}

	rawBytes, err := DecodeKey([]byte(trimmed))
	if err != nil {
		return nil, fmt.Errorf("decode base64 private key: %w", err)
	}
	if len(rawBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("unexpected raw private key length %d (expected %d for Ed25519)", len(rawBytes), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(rawBytes), nil
}

// SignPayloadAnyKey signs a DSSE envelope with either an Ed25519 or ECDSA (P-256/P-384) private key.
func SignPayloadAnyKey(payloadType string, payload []byte, priv crypto.Signer, keyID string) (*DSSEEnvelope, error) {
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		if strings.TrimSpace(keyID) == "" {
			return SignPayload(payloadType, payload, k)
		}
		if len(k) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid ed25519 private key size")
		}
		return SignPayloadWithFunc(payloadType, payload, keyID, func(paeBytes []byte) ([]byte, error) {
			return ed25519.Sign(k, paeBytes), nil
		})
	case *ecdsa.PrivateKey:
		return SignPayloadECDSA(payloadType, payload, k, keyID)
	default:
		return nil, fmt.Errorf("unsupported DSSE signing key type %T", priv)
	}
}

// PAE computes DSSEv1 Pre-Authentication Encoding:
// "DSSEv1" + SP + LEN(type) + SP + type + SP + LEN(body) + SP + body
func PAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

// SignPayloadWithFunc wraps payload in a DSSE envelope using an external signing callback
// (e.g., AWS/GCP KMS, HashiCorp Vault Transit, Sigstore Cosign, or hardware HSM).
func SignPayloadWithFunc(payloadType string, payload []byte, keyID string, signFn func(paeBytes []byte) ([]byte, error)) (*DSSEEnvelope, error) {
	if payloadType == "" {
		return nil, errors.New("payloadType must not be empty")
	}
	if signFn == nil {
		return nil, errors.New("nil signing callback")
	}
	sig, err := signFn(PAE(payloadType, payload))
	if err != nil {
		return nil, fmt.Errorf("external signer failed: %w", err)
	}
	if len(sig) == 0 {
		return nil, errors.New("external signer returned empty signature")
	}
	if strings.TrimSpace(keyID) == "" {
		keyID = "agbom-gate-external"
	}
	return &DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// SignPayload wraps payload in an Ed25519-signed DSSE envelope.
func SignPayload(payloadType string, payload []byte, priv ed25519.PrivateKey) (*DSSEEnvelope, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key size")
	}
	return SignPayloadWithFunc(payloadType, payload, "agbom-gate-ed25519", func(paeBytes []byte) ([]byte, error) {
		return ed25519.Sign(priv, paeBytes), nil
	})
}

// SignPayloadECDSA wraps payload in an ECDSA (P-256 / P-384) ASN.1-signed DSSE envelope,
// compatible with KMS (AWS/GCP/Vault) and Sigstore Fulcio ECDSA signing keys.
func SignPayloadECDSA(payloadType string, payload []byte, priv *ecdsa.PrivateKey, keyID string) (*DSSEEnvelope, error) {
	if priv == nil {
		return nil, errors.New("nil ecdsa private key")
	}
	if strings.TrimSpace(keyID) == "" {
		keyID = "agbom-gate-ecdsa"
	}
	return SignPayloadWithFunc(payloadType, payload, keyID, func(paeBytes []byte) ([]byte, error) {
		digest, err := ecdsaDigestForCurve(priv.Curve, paeBytes)
		if err != nil {
			return nil, err
		}
		return ecdsa.SignASN1(rand.Reader, priv, digest)
	})
}

// LoadVerifyPublicKey parses a public key for DSSE verification from PEM (PKIX/SPKI Ed25519 or ECDSA),
// JWK (Ed25519 or P-256), or raw base64-encoded Ed25519 bytes.
func LoadVerifyPublicKey(raw []byte) (crypto.PublicKey, error) {
	return LoadJWSVerifyKey(raw)
}

// VerifyEnvelope checks that:
// 1. The DSSE envelope payload matches expectedPayload byte-for-byte.
// 2. At least one signature verifies against pub over PAE(payloadType, expectedPayload).
func VerifyEnvelope(env *DSSEEnvelope, expectedPayload []byte, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key size")
	}
	return VerifyEnvelopeAnyKey(env, expectedPayload, pub)
}

// VerifyEnvelopeAnyKey verifies a DSSE envelope against either an Ed25519 or ECDSA (P-256/P-384) public key.
// For ECDSA keys, both ASN.1 DER (KMS/Cosign standard) and raw IEEE P1363 (r||s) signatures are accepted.
func VerifyEnvelopeAnyKey(env *DSSEEnvelope, expectedPayload []byte, pub crypto.PublicKey) error {
	if env == nil {
		return errors.New("nil dsse envelope")
	}
	if pub == nil {
		return errors.New("nil verification public key")
	}
	if env.PayloadType == "" {
		return errors.New("dsse envelope missing payloadType")
	}
	decodedPayload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return fmt.Errorf("decode envelope payload: %w", err)
	}
	if !bytes.Equal(decodedPayload, expectedPayload) {
		return errors.New("agbom payload mismatch against signed dsse envelope")
	}
	if len(env.Signatures) == 0 {
		return errors.New("dsse envelope contains no signatures")
	}
	msg := PAE(env.PayloadType, expectedPayload)

	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return errors.New("invalid ed25519 public key size")
		}
		for _, s := range env.Signatures {
			rawSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Sig))
			if err != nil {
				continue
			}
			if len(rawSig) == ed25519.SignatureSize && ed25519.Verify(k, msg, rawSig) {
				return nil
			}
		}
		return errors.New("ed25519 signature verification failed")

	case *ecdsa.PublicKey:
		digest, err := ecdsaDigestForCurve(k.Curve, msg)
		if err != nil {
			return err
		}
		coordLen := (k.Curve.Params().BitSize + 7) / 8
		for _, s := range env.Signatures {
			rawSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Sig))
			if err != nil {
				continue
			}
			if ecdsa.VerifyASN1(k, digest, rawSig) {
				return nil
			}
			if len(rawSig) == 2*coordLen {
				r := new(big.Int).SetBytes(rawSig[:coordLen])
				sv := new(big.Int).SetBytes(rawSig[coordLen:])
				if ecdsa.Verify(k, digest, r, sv) {
					return nil
				}
			}
		}
		return errors.New("ecdsa signature verification failed")

	default:
		return fmt.Errorf("unsupported DSSE public key type %T", pub)
	}
}

func ecdsaDigestForCurve(curve elliptic.Curve, msg []byte) ([]byte, error) {
	switch curve {
	case elliptic.P256():
		sum := sha256.Sum256(msg)
		return sum[:], nil
	case elliptic.P384():
		sum := sha512.Sum384(msg)
		return sum[:], nil
	default:
		return nil, fmt.Errorf("unsupported ecdsa curve %v (expected P-256 or P-384)", curve)
	}
}

// EncodeKey encodes raw key bytes to base64 text.
func EncodeKey(key []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(key) + "\n")
}

// DecodeKey decodes a base64-encoded key file.
func DecodeKey(raw []byte) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
}

func MarshalEnvelope(env *DSSEEnvelope) ([]byte, error) {
	return json.MarshalIndent(env, "", "  ")
}
