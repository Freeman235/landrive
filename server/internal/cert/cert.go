package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Bundle holds the server's 100-year TLS certificate and SHA-256 fingerprint.
type Bundle struct {
	TLSCert           tls.Certificate
	CertPath          string
	KeyPath           string
	FingerprintHex    string // Lowercase raw 64-char hex
	FingerprintPretty string // Uppercase colon-separated AA:BB:...
	NotAfter          time.Time
}

// LoadOrGenerate loads dataDir/server.crt & server.key or generates a 100-year ECDSA P-256 certificate.
func LoadOrGenerate(dataDir string) (*Bundle, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	certPath := filepath.Join(dataDir, "server.crt")
	keyPath := filepath.Join(dataDir, "server.key")

	if !fileExists(certPath) || !fileExists(keyPath) {
		if err := generate100YearCert(certPath, keyPath); err != nil {
			return nil, err
		}
	}

	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load keypair: %w", err)
	}
	if len(tlsCert.Certificate) == 0 {
		return nil, fmt.Errorf("empty certificate chain in %s", certPath)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert: %w", err)
	}
	tlsCert.Leaf = leaf

	sum := sha256.Sum256(leaf.Raw)
	rawHex := hex.EncodeToString(sum[:])

	return &Bundle{
		TLSCert:           tlsCert,
		CertPath:          certPath,
		KeyPath:           keyPath,
		FingerprintHex:    rawHex,
		FingerprintPretty: formatColonHex(rawHex),
		NotAfter:          leaf.NotAfter,
	}, nil
}

// ServerTLSConfig builds a TLS 1.2+/1.3 server configuration (TLS 1.3 preferred by Go stdlib).
func (b *Bundle) ServerTLSConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{b.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}
}

func generate100YearCert(certPath, keyPath string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "LanDrive-Host"
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"LanDrive LAN Storage"},
			CommonName:   hostname,
		},
		// SPEC 4.1: NotBefore -24h for LAN clock skew, NotAfter +100 years.
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(100, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", hostname},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create x509 cert: %w", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal ec key: %w", err)
	}

	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return err
	}

	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}); err != nil {
		return err
	}
	return nil
}

func formatColonHex(raw string) string {
	upper := strings.ToUpper(raw)
	var parts []string
	for i := 0; i < len(upper); i += 2 {
		end := i + 2
		if end > len(upper) {
			end = len(upper)
		}
		parts = append(parts, upper[i:end])
	}
	return strings.Join(parts, ":")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
