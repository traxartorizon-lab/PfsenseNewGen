// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestInstallationsHaveIndependentCredentialsAndCertificates(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	first, err := Password()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Password()
	if err != nil || first == second || !ValidPassword(first) || !ValidPassword(second) {
		t.Fatal("independent_random_passwords_required")
	}
	a, err := Generate(first, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(second, now)
	if err != nil || a.PrivateKeyPEM == b.PrivateKeyPEM || a.CertificateSHA256 == b.CertificateSHA256 {
		t.Fatal("installation_identity_reused")
	}
	if _, err = json.Marshal(a); err == nil {
		t.Fatal("private_identity_serialized")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", a, a), a.Password) {
		t.Fatal("credential_visible_in_diagnostics")
	}
	if _, err = tls.X509KeyPair([]byte(a.CertificatePEM), []byte(a.PrivateKeyPEM)); err != nil {
		t.Fatal("key_certificate_mismatch")
	}
	block, _ := pem.Decode([]byte(a.CertificatePEM))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.IsCA || cert.VerifyHostname("192.168.1.1") != nil || cert.VerifyHostname("pfsense.home.arpa") != nil || cert.VerifyHostname("attacker.example") == nil {
		t.Fatal("invalid_server_identity")
	}
	if cert.NotAfter.Sub(now) != 365*24*time.Hour || cert.NotBefore.After(now) {
		t.Fatal("certificate_validity")
	}
	if _, err = tls.X509KeyPair([]byte(a.CertificatePEM), []byte(b.PrivateKeyPEM)); err == nil {
		t.Fatal("foreign_private_key_accepted")
	}
}

func TestIdentityRejectsMalformedCredentialAndClock(t *testing.T) {
	for _, value := range []string{"", "admin", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "password\n"} {
		if ValidPassword(value) {
			t.Fatal("invalid_password_accepted")
		}
	}
	password, err := Password()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Generate(password, time.Time{}); err == nil {
		t.Fatal("uninitialized_clock_accepted")
	}
}
