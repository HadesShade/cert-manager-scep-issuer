package controllers

import (
	"crypto/x509"

	"github.com/smallstep/scep"
)

// IssuingCA returns the first CA certificate, else the first certificate.
func IssuingCA(certs []*x509.Certificate) *x509.Certificate {
	for _, c := range certs {
		if c.IsCA {
			return c
		}
	}
	return certs[0]
}

// RecipientCert returns the certificate to encrypt SCEP requests to.
func RecipientCert(certs []*x509.Certificate) *x509.Certificate {
	if s := scep.EnciphermentCertsSelector().SelectCerts(certs); len(s) > 0 {
		return s[0]
	}
	return certs[0]
}
