// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package webauthnutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"

	"go.mau.fi/whatsmeow/types"
)

func newTestCredential(t *testing.T) *Credential {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return &Credential{
		ID:         []byte("test-credential-id"),
		PrivateKey: key,
		UserHandle: []byte("user-handle"),
	}
}

func newTestRequestOptions(cred *Credential) *types.WebAuthnPublicKey {
	return &types.WebAuthnPublicKey{
		Challenge:     []byte("some-random-challenge-bytes-1234"),
		RelyingPartID: "web.whatsapp.com",
		AllowCredentials: []types.AllowedCredential{{
			ID:   cred.ID,
			Type: "public-key",
		}},
		UserVerification: "required",
	}
}

// TestGenerateAssertionResponse verifies the generated assertion the same way a
// WebAuthn relying party would.
func TestGenerateAssertionResponse(t *testing.T) {
	cred := newTestCredential(t)
	pubKey := newTestRequestOptions(cred)

	resp, err := GenerateAssertionResponse(cred, pubKey, "")
	if err != nil {
		t.Fatalf("GenerateAssertionResponse returned error: %v", err)
	}

	if resp.Type != "public-key" {
		t.Errorf("unexpected type %q", resp.Type)
	}
	if !bytes.Equal(resp.RawID, cred.ID) {
		t.Errorf("rawId mismatch")
	}
	if resp.ID != base64.RawURLEncoding.EncodeToString(cred.ID) {
		t.Errorf("id is not the base64url encoding of rawId")
	}
	if resp.Response.UserHandle == nil || !bytes.Equal(*resp.Response.UserHandle, cred.UserHandle) {
		t.Errorf("userHandle mismatch")
	}

	// Verify collected client data
	var clientData map[string]any
	if err := json.Unmarshal(resp.Response.ClientDataJSON, &clientData); err != nil {
		t.Fatalf("failed to parse clientDataJSON: %v", err)
	}
	if clientData["type"] != "webauthn.get" {
		t.Errorf("unexpected clientData type %v", clientData["type"])
	}
	if clientData["origin"] != DefaultOrigin {
		t.Errorf("unexpected clientData origin %v", clientData["origin"])
	}
	if clientData["challenge"] != base64.RawURLEncoding.EncodeToString(pubKey.Challenge) {
		t.Errorf("unexpected clientData challenge %v", clientData["challenge"])
	}

	// Verify authenticator data
	authData := resp.Response.AuthenticatorData
	if len(authData) != 37 {
		t.Fatalf("unexpected authenticatorData length %d", len(authData))
	}
	rpIDHash := sha256.Sum256([]byte(pubKey.RelyingPartID))
	if !bytes.Equal(authData[:32], rpIDHash[:]) {
		t.Errorf("rpIdHash mismatch")
	}
	flags := authData[32]
	if flags&flagUserPresent == 0 || flags&flagUserVerified == 0 {
		t.Errorf("UP/UV flags not set: %08b", flags)
	}

	// Verify the signature over authData || SHA256(clientDataJSON)
	clientDataHash := sha256.Sum256(resp.Response.ClientDataJSON)
	signedData := append(append([]byte{}, authData...), clientDataHash[:]...)
	digest := sha256.Sum256(signedData)
	if !ecdsa.VerifyASN1(&cred.PrivateKey.PublicKey, digest[:], resp.Response.Signature) {
		t.Errorf("signature does not verify against the credential public key")
	}

	// The whole response must survive a JSON roundtrip (this is what gets sent in the IQ)
	marshaled, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("failed to marshal response: %v", err)
	}
	var roundtrip types.WebAuthnResponse
	if err := json.Unmarshal(marshaled, &roundtrip); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if !bytes.Equal(roundtrip.Response.Signature, resp.Response.Signature) {
		t.Errorf("signature did not survive JSON roundtrip")
	}
}

func TestGenerateAssertionResponse_CredentialNotAllowed(t *testing.T) {
	cred := newTestCredential(t)
	pubKey := newTestRequestOptions(cred)
	pubKey.AllowCredentials[0].ID = []byte("some-other-credential")

	if _, err := GenerateAssertionResponse(cred, pubKey, ""); err == nil {
		t.Fatal("expected error for credential not in allowCredentials")
	}
}

func TestGenerateAssertionResponse_EmptyAllowCredentials(t *testing.T) {
	cred := newTestCredential(t)
	pubKey := newTestRequestOptions(cred)
	pubKey.AllowCredentials = nil

	if _, err := GenerateAssertionResponse(cred, pubKey, ""); err != nil {
		t.Fatalf("expected discoverable credential flow to be allowed, got %v", err)
	}
}

func TestParsePKCS8Credential(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal key: %v", err)
	}

	cred, err := ParsePKCS8Credential([]byte("cred-id"), der)
	if err != nil {
		t.Fatalf("ParsePKCS8Credential returned error: %v", err)
	}
	if !cred.PrivateKey.Equal(key) {
		t.Errorf("parsed key does not match original")
	}
}
