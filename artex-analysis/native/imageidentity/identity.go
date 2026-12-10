// SPDX-License-Identifier: AGPL-3.0-only
// Package imageidentity creates per-installation secrets. Callers must never
// log or serialize Identity to a report, release, image or model request.
package imageidentity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"
)

var ErrIdentity = errors.New("installation_identity_unavailable")

type Identity struct {
	Password          string
	CertificatePEM    string
	PrivateKeyPEM     string
	CertificateSHA256 string
}

func (Identity) MarshalJSON() ([]byte, error) { return nil, ErrIdentity }
func (Identity) String() string               { return "[private installation identity]" }
func (Identity) GoString() string             { return "[private installation identity]" }

func Password() (string, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", ErrIdentity
	}
	return base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

func ValidPassword(value string) bool {
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(data) != 32 || len(value) != 43 {
		return false
	}
	var combined byte
	for _, b := range data {
		combined |= b
	}
	return combined != 0
}

func Generate(password string, now time.Time) (Identity, error) {
	if !ValidPassword(password) || now.Year() < 2026 || now.Year() > 2100 {
		return Identity{}, ErrIdentity
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Identity{}, ErrIdentity
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil || serial.Sign() == 0 {
		return Identity{}, ErrIdentity
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "pfsense.home.arpa"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: []string{"pfsense.home.arpa", "localhost"}, IPAddresses: []net.IP{net.ParseIP("192.168.1.1"), net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return Identity{}, ErrIdentity
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Identity{}, ErrIdentity
	}
	digest := sha256.Sum256(der)
	return Identity{Password: password, CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), CertificateSHA256: hex.EncodeToString(digest[:])}, nil
}
