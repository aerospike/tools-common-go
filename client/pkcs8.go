package client

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // Reads keys that older OpenSSL versions encrypted. Refused in FIPS mode.
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // The default PRF of PBKDF2, in HMAC. Refused in FIPS mode.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
)

// convertKeyHint is what turns any key that OpenSSL reads into one that loads,
// in FIPS mode too.
const convertKeyHint = "convert it with: openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256" +
	" -in <key file> -out <new key file>"

// maxPBKDF2Iterations stops a damaged file from keeping the tool busy for hours.
// OpenSSL writes 2048 by default.
const maxPBKDF2Iterations = 100_000_000

var (
	errKeyEncryption = errors.New("the key file is encrypted in a way that is not supported")
	errKeyFormat     = errors.New("the encrypted key file is damaged")
)

// PKCS#5 version 2 (RFC 8018), the encryption of a PKCS#8 key (RFC 5958).
var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Params struct { //nolint:govet // fieldalignment: ASN.1 sets the order.
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// blockCipher is a cipher that OpenSSL encrypts keys with, in CBC mode.
type blockCipher struct {
	new      func(key []byte) (cipher.Block, error)
	oid      asn1.ObjectIdentifier
	keySize  int
	approved bool
}

func blockCiphers() []blockCipher {
	aesCBC := func(arc int) asn1.ObjectIdentifier {
		return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, arc}
	}

	return []blockCipher{
		{oid: aesCBC(2), new: aes.NewCipher, keySize: 16, approved: true},
		{oid: aesCBC(22), new: aes.NewCipher, keySize: 24, approved: true},
		{oid: aesCBC(42), new: aes.NewCipher, keySize: 32, approved: true},
		{oid: oidDESEDE3CBC, new: des.NewTripleDESCipher, keySize: 24},
	}
}

// prfHash returns the hash of an HMAC used as the PRF of PBKDF2.
func prfHash(oid asn1.ObjectIdentifier) func() hash.Hash {
	hmacWith := func(arc int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113549, 2, arc} }

	switch {
	case len(oid) == 0, oid.Equal(hmacWith(7)): // Left out, it is HMAC with SHA-1.
		return sha1.New
	case oid.Equal(hmacWith(8)):
		return sha256.New224
	case oid.Equal(hmacWith(9)):
		return sha256.New
	case oid.Equal(hmacWith(10)):
		return sha512.New384
	case oid.Equal(hmacWith(11)):
		return sha512.New
	}

	return nil
}

// decryptPKCS8 decrypts the DER of an "ENCRYPTED PRIVATE KEY" block into that of
// a "PRIVATE KEY" block. Go's standard library reads only the latter. It has the
// cryptography, though, and in FIPS mode that comes from the validated module,
// which is why this does not use a package with its own.
func decryptPKCS8(der, password []byte, fipsMode bool) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if err := unmarshal(der, &info); err != nil {
		return nil, err
	}

	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("%w (algorithm %s): %s", errKeyEncryption, info.Algorithm.Algorithm, convertKeyHint)
	}

	var params pbes2Params
	if err := unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, err
	}

	block, err := newBlock(&params, password, fipsMode)
	if err != nil {
		return nil, err
	}

	var iv []byte
	if err := unmarshal(params.Cipher.Parameters.FullBytes, &iv); err != nil {
		return nil, err
	}

	size := block.BlockSize()
	if len(iv) != size || len(info.Data) == 0 || len(info.Data)%size != 0 {
		return nil, errKeyFormat
	}

	plain := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.Data)

	return checkDecrypted(plain, size)
}

// newBlock derives the key from the password, and returns its cipher.
func newBlock(params *pbes2Params, password []byte, fipsMode bool) (cipher.Block, error) {
	if !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("%w (key derivation %s): %s", errKeyEncryption, params.KDF.Algorithm, convertKeyHint)
	}

	var kdf pbkdf2Params
	if err := unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil {
		return nil, err
	}

	newHash := prfHash(kdf.PRF.Algorithm)
	if newHash == nil {
		return nil, fmt.Errorf("%w (PRF %s): %s", errKeyEncryption, kdf.PRF.Algorithm, convertKeyHint)
	}

	// SHA-1 isn't in the validated module.
	if fipsMode && newHash().Size() == sha1.Size {
		return nil, fmt.Errorf("a PKCS#8 key whose password is hashed with SHA-1 is %w: %s", ErrFIPSMode, convertKeyHint)
	}

	for _, c := range blockCiphers() {
		if !params.Cipher.Algorithm.Equal(c.oid) {
			continue
		}

		if fipsMode && !c.approved {
			return nil, fmt.Errorf("a PKCS#8 key encrypted with triple DES is %w: %s", ErrFIPSMode, convertKeyHint)
		}

		if kdf.Iterations < 1 || kdf.Iterations > maxPBKDF2Iterations ||
			(kdf.KeyLength != 0 && kdf.KeyLength != c.keySize) {
			return nil, errKeyFormat
		}

		key, err := pbkdf2.Key(newHash, string(password), kdf.Salt, kdf.Iterations, c.keySize)
		if err != nil {
			return nil, err
		}

		return c.new(key)
	}

	return nil, fmt.Errorf("%w (cipher %s): %s", errKeyEncryption, params.Cipher.Algorithm, convertKeyHint)
}

// checkDecrypted removes the padding. Noise from a wrong password can end in
// valid padding, so the rest has to be a private key too.
func checkDecrypted(plain []byte, blockSize int) ([]byte, error) {
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > blockSize {
		return nil, x509.IncorrectPasswordError
	}

	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			return nil, x509.IncorrectPasswordError
		}
	}

	plain = plain[:len(plain)-pad]

	var key struct { //nolint:govet // fieldalignment: ASN.1 sets the order.
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		// Attributes and a public key may follow.
	}

	if _, err := asn1.Unmarshal(plain, &key); err != nil {
		return nil, x509.IncorrectPasswordError
	}

	return plain, nil
}

func unmarshal(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err != nil {
		return fmt.Errorf("%w: %w", errKeyFormat, err)
	}

	if len(rest) != 0 {
		return errKeyFormat
	}

	return nil
}
