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

package testhelper

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/notaryproject/tspclient-go"
	"github.com/notaryproject/tspclient-go/pki"
)

var (
	oidSignedData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSHA256               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidTestTSAPolicy        = asn1.ObjectIdentifier{1, 2, 3, 4}
)

// NewTimestamper returns an HTTP timestamper backed by a local TSA and its root
// certificate pool. The TSA signs each request using freshly generated test
// certificates, so the tests do not depend on external services or expiring
// certificate fixtures.
func NewTimestamper(t *testing.T) (tspclient.Timestamper, *x509.CertPool) {
	t.Helper()
	rootTemplate := getCertTemplate(true, false, false, "Notation Test TSA Root")
	root := getRSACertTupleWithTemplate(rootTemplate, GetRSARootCertificate().PrivateKey, nil)
	leafTemplate := getCertTemplate(false, false, true, "Notation Test TSA")
	leaf := getRSACertTupleWithTemplate(leafTemplate, root.PrivateKey, &root)
	chain := []RSACertTuple{leaf, root}
	roots := x509.NewCertPool()
	roots.AddCert(chain[1].Cert)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read timestamp request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req tspclient.Request
		if err := req.UnmarshalBinary(body); err != nil {
			t.Errorf("decode timestamp request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := req.Validate(); err != nil {
			t.Errorf("validate timestamp request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		response, err := newTimestampResponse(&req, chain)
		if err != nil {
			t.Errorf("create timestamp response: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", tspclient.MediaTypeTimestampReply)
		if _, err := w.Write(response); err != nil {
			t.Errorf("write timestamp response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	timestamper, err := tspclient.NewHTTPTimestamper(server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return timestamper, roots
}

func newTimestampResponse(req *tspclient.Request, chain []RSACertTuple) ([]byte, error) {
	policy := req.ReqPolicy
	if policy == nil {
		policy = oidTestTSAPolicy
	}
	content, err := asn1.Marshal(tspclient.TSTInfo{
		Version:        1,
		Policy:         policy,
		MessageImprint: req.MessageImprint,
		SerialNumber:   big.NewInt(1),
		GenTime:        time.Now().UTC(),
		Nonce:          req.Nonce,
	})
	if err != nil {
		return nil, err
	}
	contentHash := sha256.Sum256(content)
	certHash := sha256.Sum256(chain[0].Cert.Raw)
	type certID struct {
		CertHash []byte
	}
	signingCertificate := struct {
		Certificates []certID
	}{Certificates: []certID{{CertHash: certHash[:]}}}
	var attributes []timestampAttribute
	for _, attribute := range []struct {
		oid   asn1.ObjectIdentifier
		value any
	}{
		{oidContentType, oidTSTInfo},
		{oidMessageDigest, contentHash[:]},
		{oidSigningCertificateV2, signingCertificate},
	} {
		value, err := asn1.Marshal(attribute.value)
		if err != nil {
			return nil, err
		}
		attributes = append(attributes, timestampAttribute{
			Type: attribute.oid,
			Values: asn1.RawValue{
				Tag:        asn1.TagSet,
				IsCompound: true,
				Bytes:      value,
			},
		})
	}
	// CMS signs the DER SET encoding, not the context-specific [0] wrapper.
	encodedAttributes, err := asn1.MarshalWithParams(attributes, "set")
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encodedAttributes)
	signature, err := rsa.SignPKCS1v15(rand.Reader, chain[0].PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	digestAlgorithm := pkix.AlgorithmIdentifier{
		Algorithm:  oidSHA256,
		Parameters: asn1.NullRawValue,
	}
	signer := timestampSignerInfo{
		Version:          1,
		DigestAlgorithm:  digestAlgorithm,
		SignedAttributes: attributes,
		SignatureAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidRSAEncryption,
			Parameters: asn1.NullRawValue,
		},
		Signature: signature,
	}
	signer.SignerIdentifier.Issuer = asn1.RawValue{FullBytes: chain[0].Cert.RawIssuer}
	signer.SignerIdentifier.SerialNumber = chain[0].Cert.SerialNumber
	certificates := append(append([]byte(nil), chain[0].Cert.Raw...), chain[1].Cert.Raw...)
	signedData := timestampSignedData{
		Version:          3,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{digestAlgorithm},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      certificates,
		},
		SignerInfos: []timestampSignerInfo{signer},
	}
	signedData.ContentInfo.ContentType = oidTSTInfo
	signedData.ContentInfo.Content = content
	encoded, err := asn1.Marshal(signedData)
	if err != nil {
		return nil, err
	}
	token, err := asn1.Marshal(timestampContentInfo{
		ContentType: oidSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      encoded,
		},
	})
	if err != nil {
		return nil, err
	}
	return (&tspclient.Response{
		Status:         pki.StatusInfo{Status: pki.StatusGranted},
		TimestampToken: asn1.RawValue{FullBytes: token},
	}).MarshalBinary()
}

// These wire structures follow RFC 5652 sections 3 and 5.
type timestampContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue
}

type timestampSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	ContentInfo      struct {
		ContentType asn1.ObjectIdentifier
		Content     []byte `asn1:"explicit,tag:0"`
	}
	Certificates asn1.RawValue
	SignerInfos  []timestampSignerInfo `asn1:"set"`
}

type timestampSignerInfo struct {
	Version          int
	SignerIdentifier struct {
		Issuer       asn1.RawValue
		SerialNumber *big.Int
	}
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttributes   []timestampAttribute `asn1:"tag:0,set"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

type timestampAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}
