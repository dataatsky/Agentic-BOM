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
	"encoding/base64"
	"encoding/json"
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
