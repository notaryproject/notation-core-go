// Copyright The Notary Project Authors.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestLoadPemFile(t *testing.T) {
	certs, err := ReadCertificateFile("testdata/pem.crt")
	verifyNoError(t, err)
	verifyNumCerts(t, certs, 1)
}

func TestLoadMultiPemFile(t *testing.T) {
	certs, err := ReadCertificateFile("testdata/multi-pem.crt")
	verifyNoError(t, err)
	verifyNumCerts(t, certs, 2)
}

func TestLoadDerFile(t *testing.T) {
	certs, err := ReadCertificateFile("testdata/der.der")
	verifyNoError(t, err)
	verifyNumCerts(t, certs, 1)
}

func TestLoadMultiDerFile(t *testing.T) {
	certs, err := ReadCertificateFile("testdata/multi-der.der")
	verifyNoError(t, err)
	verifyNumCerts(t, certs, 2)
}

func TestLoadInvalidFile(t *testing.T) {
	certs, err := ReadCertificateFile("testdata/invalid")
	if err == nil {
		t.Fatalf("invalid file should throw an error")
	}
	verifyNumCerts(t, certs, 0)
}

func verifyNoError(t *testing.T, err error) {
	if err != nil {
		t.Fatalf("Error : %q", err)
	}
}

func verifyNumCerts(t *testing.T, certs []*x509.Certificate, num int) {
	if len(certs) != num {
		t.Fatalf("test case should return only %d certificate/s", num)
	}
}

// newCertPEM generates a self-signed certificate and returns it together with
// its "CERTIFICATE" PEM block.
func newCertPEM(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "notation test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// newECParametersPEM returns the "EC PARAMETERS" PEM block that
// `openssl ecparam -genkey` writes before the key block.
func newECParametersPEM(t *testing.T) []byte {
	t.Helper()

	// namedCurve OID of prime256v1 (secp256r1)
	der, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	if err != nil {
		t.Fatalf("failed to marshal EC parameters: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: der})
}

func TestParseCertificatesPEMBlockTypes(t *testing.T) {
	cert, certPEM := newCertPEM(t)
	paramsPEM := newECParametersPEM(t)

	t.Run("certificate block only", func(t *testing.T) {
		certs, err := parseCertificates(certPEM)
		verifyNoError(t, err)
		verifyNumCerts(t, certs, 1)
		if !certs[0].Equal(cert) {
			t.Fatal("parseCertificates() returned a different certificate")
		}
	})

	t.Run("EC parameters block before certificate block", func(t *testing.T) {
		certs, err := parseCertificates(append(paramsPEM, certPEM...))
		verifyNoError(t, err)
		verifyNumCerts(t, certs, 1)
		if !certs[0].Equal(cert) {
			t.Fatal("parseCertificates() returned a different certificate")
		}
	})

	t.Run("EC parameters block after certificate block", func(t *testing.T) {
		certs, err := parseCertificates(append(certPEM, paramsPEM...))
		verifyNoError(t, err)
		verifyNumCerts(t, certs, 1)
	})

	t.Run("X509 CERTIFICATE block", func(t *testing.T) {
		block, _ := pem.Decode(certPEM)
		legacy := pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: block.Bytes})
		certs, err := parseCertificates(legacy)
		verifyNoError(t, err)
		verifyNumCerts(t, certs, 1)
	})

	t.Run("no certificate block", func(t *testing.T) {
		_, err := parseCertificates(paramsPEM)
		if err == nil {
			t.Fatal("parseCertificates() expected an error, got nil")
		}
		if !strings.Contains(err.Error(), "EC PARAMETERS") {
			t.Fatalf("parseCertificates() error = %v, want it to name the EC PARAMETERS block type", err)
		}
	})

	t.Run("malformed certificate block", func(t *testing.T) {
		bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x01, 0x02}})
		if _, err := parseCertificates(bad); err == nil {
			t.Fatal("parseCertificates() expected an error, got nil")
		}
	})
}
