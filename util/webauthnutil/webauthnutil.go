// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package webauthnutil contains a minimal software authenticator that can answer
// WebAuthn assertion requests (passkey challenges) when the credential's private
// key is available locally.
//
// WhatsApp's passkey pairing flow ([events.PairPasskeyRequest]) requires signing
// a WebAuthn challenge with one of the account's registered passkeys. Passkeys
// normally live inside platform authenticators, but most password managers
// (and Android/iOS since their FIDO Credential Exchange support) can export the
// underlying EC P-256 private key. Importing that key here allows headless
// clients to complete (re)pairing without a browser or a nearby phone.
package webauthnutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"

	"go.mau.fi/util/jsonbytes"

	"go.mau.fi/whatsmeow/types"
)

// DefaultOrigin is the origin WhatsApp's server expects in the collected client
// data of companion pairing assertions.
const DefaultOrigin = "https://web.whatsapp.com"

// Credential is a WebAuthn credential (passkey) whose private key is available locally.
type Credential struct {
	// ID is the raw credential ID as registered on the account.
	ID []byte
	// PrivateKey is the EC P-256 (ES256) private key of the credential.
	PrivateKey *ecdsa.PrivateKey
	// UserHandle is the user.id set when the credential was created. Optional,
	// but recommended for discoverable credentials (password manager exports
	// include it).
	UserHandle []byte
}

// ParsePKCS8Credential creates a Credential from a raw credential ID and a
// PKCS#8-encoded EC P-256 private key (PEM or DER).
func ParsePKCS8Credential(credentialID, pkcs8Key []byte) (*Credential, error) {
	der := pkcs8Key
	if block, _ := pem.Decode(pkcs8Key); block != nil {
		der = block.Bytes
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKCS#8 private key: %w", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unexpected private key type %T, expected *ecdsa.PrivateKey", parsed)
	}
	return &Credential{ID: credentialID, PrivateKey: ecKey}, nil
}

type collectedClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// Authenticator data flags (see https://www.w3.org/TR/webauthn-2/#authdata-flags)
const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackedUp       = 0x10
)

// IsCredentialAllowed reports whether the given credential is acceptable for the
// request options: either the allowCredentials list is empty (discoverable
// credential flow) or it contains the credential's ID.
func IsCredentialAllowed(cred *Credential, pubKey *types.WebAuthnPublicKey) bool {
	if len(pubKey.AllowCredentials) == 0 {
		return true
	}
	for _, allowed := range pubKey.AllowCredentials {
		if bytes.Equal(allowed.ID, cred.ID) {
			return true
		}
	}
	return false
}

// GenerateAssertionResponse performs the WebAuthn get ceremony locally and
// returns a response suitable for [whatsmeow.Client.SendPasskeyResponse].
//
// origin may be empty, in which case DefaultOrigin is used.
func GenerateAssertionResponse(cred *Credential, pubKey *types.WebAuthnPublicKey, origin string) (*types.WebAuthnResponse, error) {
	if cred == nil || cred.PrivateKey == nil || len(cred.ID) == 0 {
		return nil, fmt.Errorf("credential is missing an ID or private key")
	} else if pubKey == nil || len(pubKey.Challenge) == 0 {
		return nil, fmt.Errorf("request options are missing a challenge")
	} else if !IsCredentialAllowed(cred, pubKey) {
		return nil, fmt.Errorf("credential %x is not in the allowCredentials list", cred.ID)
	}
	if origin == "" {
		origin = DefaultOrigin
	}

	clientDataJSON, err := json.Marshal(&collectedClientData{
		Type:      "webauthn.get",
		Challenge: base64.RawURLEncoding.EncodeToString(pubKey.Challenge),
		Origin:    origin,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal client data: %w", err)
	}

	rpIDHash := sha256.Sum256([]byte(pubKey.RelyingPartID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpIDHash[:]...)
	// Passkeys are synced credentials: user present, user verified, backup eligible and backed up.
	authData = append(authData, flagUserPresent|flagUserVerified|flagBackupEligible|flagBackedUp)
	// Signature counter: always zero for synced passkeys.
	authData = append(authData, 0, 0, 0, 0)

	clientDataHash := sha256.Sum256(clientDataJSON)
	signedData := make([]byte, 0, len(authData)+len(clientDataHash))
	signedData = append(signedData, authData...)
	signedData = append(signedData, clientDataHash[:]...)
	digest := sha256.Sum256(signedData)
	signature, err := ecdsa.SignASN1(rand.Reader, cred.PrivateKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign assertion: %w", err)
	}

	resp := &types.WebAuthnResponse{
		ID:    base64.RawURLEncoding.EncodeToString(cred.ID),
		RawID: cred.ID,
		Type:  "public-key",
		Response: types.WebAuthnResponseData{
			ClientDataJSON:    clientDataJSON,
			AuthenticatorData: authData,
			Signature:         signature,
		},
	}
	if len(cred.UserHandle) > 0 {
		userHandle := jsonbytes.UnpaddedURLBytes(slices.Clone(cred.UserHandle))
		resp.Response.UserHandle = &userHandle
	}
	return resp, nil
}
