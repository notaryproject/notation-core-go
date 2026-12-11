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
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// newECKeyPEM generates an EC private key and returns it together with its
// "EC PARAMETERS" and "EC PRIVATE KEY" PEM blocks, which is the output layout
// of `openssl ecparam -name prime256v1 -genkey`.
func newECKeyPEM(t *testing.T) (key *ecdsa.PrivateKey, paramsPEM, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal key: %v", err)
	}
	// namedCurve OID of prime256v1 (secp256r1)
	paramsDER, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	if err != nil {
		t.Fatalf("failed to marshal EC parameters: %v", err)
	}
	paramsPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: paramsDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return key, paramsPEM, keyPEM
}

func TestParsePrivateKeyPEM(t *testing.T) {
	want, paramsPEM, keyPEM := newECKeyPEM(t)

	t.Run("key block only", func(t *testing.T) {
		got, err := ParsePrivateKeyPEM(keyPEM)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM() error = %v", err)
		}
		if !want.Equal(got) {
			t.Fatal("ParsePrivateKeyPEM() returned a different key")
		}
	})

	t.Run("EC parameters block before key block", func(t *testing.T) {
		got, err := ParsePrivateKeyPEM(append(paramsPEM, keyPEM...))
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM() error = %v", err)
		}
		if !want.Equal(got) {
			t.Fatal("ParsePrivateKeyPEM() returned a different key")
		}
	})

	t.Run("PKCS #8 key block", func(t *testing.T) {
		der, err := x509.MarshalPKCS8PrivateKey(want)
		if err != nil {
			t.Fatalf("failed to marshal key: %v", err)
		}
		data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		got, err := ParsePrivateKeyPEM(append(paramsPEM, data...))
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM() error = %v", err)
		}
		if !want.Equal(got) {
			t.Fatal("ParsePrivateKeyPEM() returned a different key")
		}
	})

	t.Run("PKCS #1 RSA key block", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate key: %v", err)
		}
		data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
		got, err := ParsePrivateKeyPEM(data)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM() error = %v", err)
		}
		if !rsaKey.Equal(got) {
			t.Fatal("ParsePrivateKeyPEM() returned a different key")
		}
	})

	t.Run("no key block", func(t *testing.T) {
		_, err := ParsePrivateKeyPEM(paramsPEM)
		wantErr := "unsupported PEM block type: EC PARAMETERS"
		if err == nil || err.Error() != wantErr {
			t.Fatalf("ParsePrivateKeyPEM() error = %v, want %q", err, wantErr)
		}
	})

	t.Run("no PEM data", func(t *testing.T) {
		_, err := ParsePrivateKeyPEM([]byte("not a PEM"))
		wantErr := "no PEM data found"
		if err == nil || err.Error() != wantErr {
			t.Fatalf("ParsePrivateKeyPEM() error = %v, want %q", err, wantErr)
		}
	})
}

func TestReadPrivateKeyFile(t *testing.T) {
	want, paramsPEM, keyPEM := newECKeyPEM(t)

	t.Run("EC parameters block before key block", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ec.key")
		if err := os.WriteFile(path, append(paramsPEM, keyPEM...), 0600); err != nil {
			t.Fatalf("failed to write key file: %v", err)
		}
		got, err := ReadPrivateKeyFile(path)
		if err != nil {
			t.Fatalf("ReadPrivateKeyFile() error = %v", err)
		}
		if !want.Equal(got) {
			t.Fatal("ReadPrivateKeyFile() returned a different key")
		}
	})

	t.Run("file not found", func(t *testing.T) {
		if _, err := ReadPrivateKeyFile(filepath.Join(t.TempDir(), "missing.key")); err == nil {
			t.Fatal("ReadPrivateKeyFile() error = nil, want error")
		}
	})
}
