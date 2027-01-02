package aimark

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	claimName      = "Morse"
	signerName     = "Morse AI content"
	issuerName     = "Morse AI content issuer"
	coseES256      = -7
	coseSign1Tag   = 18
	signatureBytes = 64
)

var (
	ErrUnmarkable = errors.New("aimark: a file that cannot carry the record")

	// why: C2PA 2.4 section 14.5.1 asks a claim signer for its own key usage, and for the email one so older checkers
	// read the certificate too.
	claimSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 2, 1}

	// why: a checker with no trusted timestamp reads these dates against today, so a short life would void every saved
	// file. They are fixed so a file never tells when its key was made.
	certificateFrom  = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	certificateUntil = time.Date(2049, time.December, 31, 0, 0, 0, 0, time.UTC)

	encoding = mustEncoding()
)

func mustEncoding() cbor.EncMode {
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}

// why: C2PA puts the certificate in the file, so a file checks out after this key is gone. It is never written out, and a
// restart replaces it.
type Signer struct {
	key       *ecdsa.PrivateKey
	protected []byte
}

type protectedHeader struct {
	Algorithm   int    `cbor:"1,keyasint"`
	Certificate []byte `cbor:"33,keyasint"`
}

func NewSigner() (*Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	certificate, err := certify(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	protected, err := encoding.Marshal(protectedHeader{Algorithm: coseES256, Certificate: certificate})
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, protected: protected}, nil
}

// why: C2PA refuses a self-signed claim certificate, so a second key issues it and is dropped on return.
func certify(pub *ecdsa.PublicKey) ([]byte, error) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	issuerSerial, err := serial()
	if err != nil {
		return nil, err
	}
	self := &x509.Certificate{
		SerialNumber: issuerSerial, Subject: pkix.Name{Organization: []string{claimName}, CommonName: issuerName},
		NotBefore: certificateFrom, NotAfter: certificateUntil,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, self, self, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, err
	}
	leafSerial, err := serial()
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: leafSerial, Subject: pkix.Name{Organization: []string{claimName}, CommonName: signerName},
		NotBefore: certificateFrom, NotAfter: certificateUntil,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, UnknownExtKeyUsage: []asn1.ObjectIdentifier{claimSigning},
	}, issuer, pub, issuerKey)
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
}

type sigStructure struct {
	_         struct{} `cbor:",toarray"`
	Context   string
	Protected []byte
	External  []byte
	Payload   []byte
}

type coseSign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[string]string
	Payload     []byte
	Signature   []byte
}

func (s *Signer) sign(claim []byte) ([]byte, error) {
	signed, err := encoding.Marshal(sigStructure{Context: "Signature1", Protected: s.protected, External: []byte{}, Payload: claim})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(signed)
	der, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, err
	}
	var halves struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &halves); err != nil {
		return nil, err
	}
	signature := make([]byte, signatureBytes)
	halves.R.FillBytes(signature[:signatureBytes/2])
	halves.S.FillBytes(signature[signatureBytes/2:])
	return encoding.Marshal(cbor.Tag{Number: coseSign1Tag, Content: coseSign1{Protected: s.protected, Unprotected: map[string]string{}, Signature: signature}})
}
