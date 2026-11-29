package bom

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestDSSESignAndTamperFailsClosed(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	payload := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	env, err := SignPayload(PayloadTypeCycloneDX, payload, priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyEnvelope(env, payload, pub); err != nil {
		t.Fatalf("expected valid signature to pass, got: %v", err)
	}

	tampered := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7"}`)
	if err := VerifyEnvelope(env, tampered, pub); err == nil {
		t.Fatal("expected tampered AgBOM payload to fail verification")
	}
}

func TestDSSEWrongKeyFailsClosed(t *testing.T) {
	_, priv1, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen 1: %v", err)
	}
	pub2, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen 2: %v", err)
	}
	payload := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	env, err := SignPayload(PayloadTypeCycloneDX, payload, priv1)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyEnvelope(env, payload, pub2); err == nil {
		t.Fatal("expected verification against wrong public key to fail")
	}
}

func TestDSSEECDSAP256SignVerifyAndExternalSigner(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pkix pub: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	payload := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`)
	env, err := SignPayloadECDSA(PayloadTypeCycloneDX, payload, priv, "arn:aws:kms:us-east-1:123456789012:key/test")
	if err != nil {
		t.Fatalf("SignPayloadECDSA: %v", err)
	}

	loadedPub, err := LoadVerifyPublicKey(pubPEM)
	if err != nil {
		t.Fatalf("LoadVerifyPublicKey(PEM): %v", err)
	}
	if err := VerifyEnvelopeAnyKey(env, payload, loadedPub); err != nil {
		t.Fatalf("expected valid ECDSA P-256 DSSE envelope to verify, got: %v", err)
	}

	// Tampered payload must fail closed.
	if err := VerifyEnvelopeAnyKey(env, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":2}`), loadedPub); err == nil {
		t.Fatal("expected tampered payload to fail ECDSA DSSE verification")
	}

	// Wrong ECDSA key must fail closed.
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := VerifyEnvelopeAnyKey(env, payload, &otherPriv.PublicKey); err == nil {
		t.Fatal("expected wrong ECDSA public key to fail verification")
	}
}
