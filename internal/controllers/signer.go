/*
Copyright 2023 The cert-manager Authors.
Licensed under the Apache License, Version 2.0 (the "License");
*/

package controllers

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cert-manager/cert-manager/pkg/util/pki"
	issuerapi "github.com/cert-manager/issuer-lib/api/v1alpha1"
	"github.com/cert-manager/issuer-lib/controllers"
	"github.com/cert-manager/issuer-lib/controllers/signer"
	"github.com/go-kit/kit/log"
	"github.com/go-kit/kit/log/level"
	httptransport "github.com/go-kit/kit/transport/http"
	api "github.com/hadesshade/cert-manager-scep-issuer/api/v1alpha1"
	scepclient "github.com/micromdm/scep/v2/client"
	"github.com/micromdm/scep/v2/cryptoutil/x509util"
	scepserver "github.com/micromdm/scep/v2/server"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

const (
	pendingSecretSuffix = "-pending"

	// Secrets created by this controller carry this label. The controller only
	// renews (overwrites) a signer Secret that has it, so it never clobbers a
	// Secret it did not create.
	managedByLabelKey   = "app.kubernetes.io/managed-by"
	managedByLabelValue = "scep-issuer"

	// raRenewalInterval is how often the background loop re-checks the RA signer
	// certificate of every Delegated issuer. raRenewalAttemptTimeout bounds a
	// single attempt so a hung SCEP server cannot stall the loop. raPendingPollInterval is how often
	// the background reconciliation re-checks the pending issuer.
	raRenewalInterval       = 10 * time.Minute
	raRenewalAttemptTimeout = 2 * time.Minute
	raPendingPollInterval   = 30 * time.Second

	// raKickAnnotation is set to make issuer-lib re-run Check() right away. It
	// reconciles an Issuer whenever its annotations change; otherwise a NotReady issuer
	// is only retried on a backoff that can reach many minutes.
	raKickAnnotation = "scep.hshade.io/ra-signer-enrolled-at"

	// maxErrorMessageLen bounds error text stored in status conditions.
	maxErrorMessageLen = 512

	// maxRetryDuration bounds how long a CertificateRequest is retried, including
	// while it waits for manual CA approval (which can take up to a month).
	maxRetryDuration = 30 * 24 * time.Hour

	// The self-signed RA bootstrap certificate signs every SCEP request and poll
	// of a pending enrollment, and is kept in the pending Secret until the CA
	// approves. It is backdated so a CA whose clock runs slightly behind does not see
	// it as not yet valid, and it outlives a slow manual approval, because a CA that
	// checks the signer certificate's validity would otherwise refuse the poll.
	raBootstrapBackdate = 24 * time.Hour
	raBootstrapLifetime = 45 * 24 * time.Hour

	// Bounds the GetCACert probe so a dead URL doesn't hold a worker for 60s.
	scepProbeTimeout = 60 * time.Second
)

var (
	errConfigurationError   = errors.New("invalid issuer/clusterissuer configuration")
	errGetChallengeSecret   = errors.New("failed to get Secret containing Issuer credentials")
	errGetSignerSecret      = errors.New("failed to get Secret containing Delegating Signer TLS")
	errHealthCheckerBuilder = errors.New("failed to build the healthchecker")
	errHealthCheckerCheck   = errors.New("healthcheck failed")
	errSignerBuilder        = errors.New("failed to build the signer")
	errSignerSign           = errors.New("failed to sign")
	errStillPending         = errors.New("AWAITING APPROVAL: RA bootstrap enrollment is pending manual approval")
	errSecretNotManaged     = errors.New("signer secret exists but was not created by this controller")

	OidSCEPmessageType   = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	OidSCEPsenderNonce   = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	OidSCEPtransactionID = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
)

type HealthChecker interface {
	Check() error
}

type HealthCheckerBuilder func(*api.IssuerSpec, map[string][]byte) (HealthChecker, error)

type Signer interface {
	Sign(ctx context.Context, csr []byte) ([]byte, error)
}

type SignerBuilder func(*api.IssuerSpec, map[string][]byte) (Signer, error)

type Issuer struct {
	HealthCheckerBuilder     HealthCheckerBuilder
	SignerBuilder            SignerBuilder
	ClusterResourceNamespace string

	client client.Client
	scheme *runtime.Scheme

	// signerLocks serializes RA bootstrap/renewal per signer Secret: both Check()
	// and the background renewal loop can run it. Values are 1-slot channels so
	// waiting for the lock can honour context cancellation.
	signerLocks sync.Map
	recorder    events.EventRecorder
}

// +kubebuilder:rbac:groups=scep.hshade.io,resources=clusterissuers;issuers,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=scep.hshade.io,resources=clusterissuers/status;issuers/status,verbs=patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests,verbs=get;list;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests/status,verbs=patch
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=certificatesigningrequests,verbs=get;list;watch
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=certificatesigningrequests/status,verbs=patch
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=signers,verbs=sign,resourceNames=clusterissuers.scep.hshade.io/*;issuers.scep.hshade.io/*

// raBootstrapValidity returns the NotBefore/NotAfter of the RA bootstrap certificate.
func raBootstrapValidity(now time.Time) (notBefore, notAfter time.Time) {
	return now.Add(-raBootstrapBackdate), now.Add(raBootstrapLifetime)
}

func (s *Issuer) SetupWithManager(ctx context.Context, mgr ctrl.Manager) error {
	s.client = mgr.GetClient()
	s.scheme = mgr.GetScheme()
	s.recorder = mgr.GetEventRecorder("issuer.cert-manager.io")

	// issuer-lib only calls Check() when an issuer's spec changes or after an
	// error, never periodically, so a Ready issuer would never renew its RA
	// certificate on its own. This loop does it (leader only).
	if err := mgr.Add(manager.RunnableFunc(s.renewDelegatedSigners)); err != nil {
		return err
	}

	return (&controllers.CombinedController{
		IssuerTypes:        []issuerapi.Issuer{&api.Issuer{}},
		ClusterIssuerTypes: []issuerapi.Issuer{&api.ClusterIssuer{}},

		FieldOwner:       "issuer.cert-manager.io",
		MaxRetryDuration: maxRetryDuration,

		Sign:          s.Sign,
		Check:         s.Check,
		EventRecorder: s.recorder,
	}).SetupWithManager(ctx, mgr)
}

func (o *Issuer) recordEvent(issuerObject issuerapi.Issuer, eventType, reason, format string, args ...any) {
	if o.recorder == nil {
		return
	}
	o.recorder.Eventf(issuerObject, nil, eventType, reason, "RenewingSigner", format, args...)
}

func (o *Issuer) GetIssuerDetails(issuerObject issuerapi.Issuer) (*api.IssuerSpec, string, error) {
	switch t := issuerObject.(type) {
	case *api.Issuer:
		return &t.Spec, issuerObject.GetNamespace(), nil
	case *api.ClusterIssuer:
		return &t.Spec, o.ClusterResourceNamespace, nil
	default:
		return nil, "", signer.PermanentError{
			Err: fmt.Errorf("unexpected issuer type: %T", issuerObject),
		}
	}
}

func delegatedSignerSecretName(issuerObject issuerapi.Issuer) string {
	return fmt.Sprintf("%s-ra", issuerObject.GetName())
}

func DelegatedSignerSecretName(issuerObject issuerapi.Issuer) string {
	return delegatedSignerSecretName(issuerObject)
}

func (o *Issuer) GetDelegatingSignerSecretData(ctx context.Context, secretNameStr string, namespace string, issuerSpec *api.IssuerSpec) (map[string][]byte, error) {
	secretName := types.NamespacedName{Namespace: namespace, Name: secretNameStr}

	var secret corev1.Secret
	if err := o.client.Get(ctx, secretName, &secret); err != nil {
		return nil, fmt.Errorf("%w, secret name: %s, reason: %v", errGetSignerSecret, secretName, err)
	}
	if secret.Type != corev1.SecretTypeTLS {
		return nil, fmt.Errorf("%w, secret name: %s, reason: %v", errGetSignerSecret, secretName, "Delegating signer secret is not in TLS type")
	}

	if err := validateSignerIdentity(secret.Data, time.Now()); err != nil {
		return nil, fmt.Errorf("%w, secret name: %s, reason: %v", errGetSignerSecret, secretName, err)
	}

	checker, err := o.HealthCheckerBuilder(issuerSpec, secret.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHealthCheckerBuilder, err)
	}
	if err := checker.Check(); err != nil {
		return nil, fmt.Errorf("%w: %v", errHealthCheckerCheck, err)
	}
	return secret.Data, nil
}

func (o *Issuer) GetChallengePassword(ctx context.Context, issuerSpec *api.IssuerSpec, namespace string) (*string, error) {
	secretName := types.NamespacedName{Namespace: namespace, Name: issuerSpec.ChallengeSecretRef.Name}

	var secret corev1.Secret
	if err := o.client.Get(ctx, secretName, &secret); err != nil {
		return nil, fmt.Errorf("%w, secret name: %s, reason: %v", errGetChallengeSecret, secretName, err)
	}

	challengePassword, ok := secret.Data[issuerSpec.ChallengeSecretRef.Key]
	if !ok {
		return nil, fmt.Errorf("%w, secret name: %s, reason: missing key %q", errGetChallengeSecret, secretName, issuerSpec.ChallengeSecretRef.Key)
	}
	if len(challengePassword) == 0 {
		return nil, fmt.Errorf("%w: secret %s: key %q is empty", errGetChallengeSecret, secretName, issuerSpec.ChallengeSecretRef.Key)
	}

	s := string(challengePassword)
	return &s, nil
}

// Offline check: parseable RSA cert/key pair, currently within validity.
func validateSignerIdentity(data map[string][]byte, now time.Time) error {
	cert, _, err := ParseTLSPair(data[corev1.TLSCertKey], data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return fmt.Errorf("invalid delegating signer identity: %v", err)
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("delegating signer certificate is not valid until %s", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(cert.NotAfter) {
		return fmt.Errorf("delegating signer certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func (o *Issuer) Check(ctx context.Context, issuerObject issuerapi.Issuer) error {
	if err := o.checkConfiguration(ctx, issuerObject); err != nil {
		return err
	}

	issuerSpec, _, err := o.GetIssuerDetails(issuerObject)
	if err != nil {
		return err
	}

	probeCtx, cancel := context.WithTimeout(ctx, scepProbeTimeout)
	defer cancel()
	if _, _, _, err := GetSCEPClient(probeCtx, issuerSpec); err != nil {
		return fmt.Errorf("SCEP server %q is not usable: %w", issuerSpec.URL, err)
	}
	return nil
}

func (o *Issuer) checkConfiguration(ctx context.Context, issuerObject issuerapi.Issuer) error {
	issuerSpec, namespace, err := o.GetIssuerDetails(issuerObject)
	if err != nil {
		return err
	}

	if issuerSpec.EnrollmentMode == api.Direct && issuerSpec.ChallengeSecretRef != nil {
		return signer.PermanentError{Err: fmt.Errorf("%w: challengeSecretRef has no effect in Direct enrollment mode - SCEP challenge passwords must be embedded in the CSR itself, which requires the CSR's private key; cert-manager never gives the issuer that key. Use Delegated mode if the SCEP server requires per-request authentication", errConfigurationError)}
	}

	if issuerSpec.ChallengeSecretRef != nil {
		if _, err := o.GetChallengePassword(ctx, issuerSpec, namespace); err != nil {
			return err
		}
	}

	switch issuerSpec.EnrollmentMode {
	case api.Direct:
		return nil
	case api.Delegated:
		switch {
		case issuerSpec.DelegatedSignerSecretName != nil && issuerSpec.DelegatedSignerConfiguration != nil:
			return signer.PermanentError{Err: fmt.Errorf("%w: only one of delegatedSignerSecretName or delegatedSignerConfiguration may be set", errConfigurationError)}

		case issuerSpec.DelegatedSignerSecretName != nil:
			_, err := o.GetDelegatingSignerSecretData(ctx, *issuerSpec.DelegatedSignerSecretName, namespace, issuerSpec)
			return err

		case issuerSpec.DelegatedSignerConfiguration != nil:
			secretName := delegatedSignerSecretName(issuerObject)
			if err := o.EnsureDelegatingSignerSecret(ctx, issuerObject, issuerSpec, issuerSpec.DelegatedSignerConfiguration, namespace, secretName); err != nil {
				return err
			}
			_, err := o.GetDelegatingSignerSecretData(ctx, secretName, namespace, issuerSpec)
			return err

		default:
			return signer.PermanentError{Err: fmt.Errorf("%w: enrollmentMode Delegated requires delegatedSignerSecretName or delegatedSignerConfiguration", errConfigurationError)}
		}
	default:
		return signer.PermanentError{Err: fmt.Errorf("%w: unknown enrollmentMode %q", errConfigurationError, issuerSpec.EnrollmentMode)}
	}
}

func (o *Issuer) Sign(ctx context.Context, cr signer.CertificateRequestObject, issuerObject issuerapi.Issuer) (signer.PEMBundle, error) {
	issuerSpec, namespace, err := o.GetIssuerDetails(issuerObject)
	if err != nil {
		return signer.PEMBundle{}, signer.IssuerError{Err: err}
	}

	secretData, err := o.ResolveSignerSecretData(ctx, issuerSpec, issuerObject, namespace)
	if err != nil {
		return signer.PEMBundle{}, signer.IssuerError{Err: err}
	}

	certDetails, err := cr.GetCertificateDetails()
	if err != nil {
		return signer.PEMBundle{}, err
	}

	signerObj, err := o.SignerBuilder(issuerSpec, secretData)
	if err != nil {
		return signer.PEMBundle{}, fmt.Errorf("%w: %v", errSignerBuilder, err)
	}

	signed, err := signerObj.Sign(ctx, certDetails.CSR)
	if err != nil {
		return signer.PEMBundle{}, wrapSignError(err, cr.GetCreationTimestamp().Time)
	}

	bundle, err := pki.ParseSingleCertificateChainPEM(signed)
	if err != nil {
		return signer.PEMBundle{}, err
	}

	return signer.PEMBundle(bundle), nil
}

func (o *Issuer) ResolveSignerSecretData(ctx context.Context, issuerSpec *api.IssuerSpec, issuerObject issuerapi.Issuer, namespace string) (map[string][]byte, error) {
	switch issuerSpec.EnrollmentMode {
	case api.Direct:
		return map[string][]byte{}, nil

	case api.Delegated:
		var secretName string
		switch {
		case issuerSpec.DelegatedSignerSecretName != nil:
			secretName = *issuerSpec.DelegatedSignerSecretName
		case issuerSpec.DelegatedSignerConfiguration != nil:
			secretName = delegatedSignerSecretName(issuerObject)
		default:
			return nil, fmt.Errorf("%w: enrollmentMode Delegated requires delegatedSignerSecretName or delegatedSignerConfiguration", errConfigurationError)
		}
		return o.GetDelegatingSignerSecretData(ctx, secretName, namespace, issuerSpec)

	default:
		return nil, fmt.Errorf("%w: unknown enrollmentMode %q", errConfigurationError, issuerSpec.EnrollmentMode)
	}
}

func (o *Issuer) EnsureDelegatingSignerSecret(ctx context.Context, issuerObject issuerapi.Issuer, issuerSpec *api.IssuerSpec, cfg *api.DelegatedSignerConfiguration, namespace, secretName string) error {
	nn := types.NamespacedName{Namespace: namespace, Name: secretName}

	unlock, lockErr := o.lockSigner(ctx, nn)
	if lockErr != nil {
		return fmt.Errorf("failed to lock signer secret %s: %w", nn, lockErr)
	}
	defer unlock()

	var existing corev1.Secret
	exists := true
	if err := o.client.Get(ctx, nn, &existing); err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to check for existing signer secret: %w", err)
		}
		exists = false
	}

	wantHash := raConfigHash(cfg)
	// hasValidCert: the Secret holds an RA certificate that has not expired yet.
	// While it does, a failed or pending renewal is only logged (see
	// tolerateRenewalError) so the issuer keeps signing with the current one.
	hasValidCert := false
	if exists {
		if cert, _, parseErr := ParseTLSPair(existing.Data[corev1.TLSCertKey], existing.Data[corev1.TLSPrivateKeyKey]); parseErr == nil {
			renewalThreshold := raRenewalThreshold(cert, cfg.RenewalWindow)

			remaining := time.Until(cert.NotAfter)
			hasValidCert = remaining > 0
			if remaining > renewalThreshold {
				switch raConfigStateOf(&existing, wantHash) {
				case raConfigInSync:
					return nil
				case raConfigUnknown:
					o.stampRAConfigHash(ctx, nn, wantHash)
					return nil
				}
				// The RA configuration was edited after this certificate was
				// requested. Re-enroll now instead of waiting for the renewal
				// window. The current certificate keeps signing until the new
				// one is in place (see tolerateRenewalError).
				ctrl.LoggerFrom(ctx).Info("RA configuration changed since the signer certificate was requested; re-enrolling", "secret", nn.String())
				o.recordEvent(issuerObject, corev1.EventTypeNormal, "RASignerReenrolling",
					"The RA configuration changed after the signer certificate was requested. A new RA certificate is being requested; the current one keeps signing until it is issued.")
			}
		}
		// Never overwrite a Secret this controller did not create.
		if !isManagedSecret(&existing) {
			return o.tolerateRenewalError(ctx, issuerObject, nn, hasValidCert, fmt.Errorf(
				"%w: %s (add the label %s=%s to allow renewal, or delete the Secret)",
				errSecretNotManaged, nn, managedByLabelKey, managedByLabelValue))
		}
	}

	var challengePassword string
	if issuerSpec.ChallengeSecretRef != nil {
		passwordPtr, err := o.GetChallengePassword(ctx, issuerSpec, namespace)
		if err != nil {
			return o.tolerateRenewalError(ctx, issuerObject, nn, hasValidCert, fmt.Errorf("failed to read bootstrap challenge password: %w", err))
		}
		challengePassword = *passwordPtr
	}

	// Updated call passing the entire cfg object
	cert, key, err := o.BootstrapDelegatingSignerIdentity(ctx, issuerObject, issuerSpec, namespace, secretName, cfg, challengePassword)
	if err != nil {
		return o.tolerateRenewalError(ctx, issuerObject, nn, hasValidCert, err)
	}

	certPEM, keyPEM := EncodeCertPEM(cert), EncodeKeyPKCS8(key)

	// Build tracking annotations dynamically
	resourceName := secretName
	resourceName = strings.TrimSuffix(resourceName, "-ra")

	isClusterIssuer := false
	if namespace == o.ClusterResourceNamespace || namespace == "" {
		var checkIssuer api.Issuer
		checkErr := o.client.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: namespace}, &checkIssuer)
		if checkErr != nil && apierrors.IsNotFound(checkErr) {
			isClusterIssuer = true
		}
	}

	annotations := map[string]string{}
	if isClusterIssuer {
		annotations["scep.hshade.io/clusterissuer-name"] = resourceName
	} else {
		annotations["scep.hshade.io/issuer-name"] = resourceName
		annotations["scep.hshade.io/issuer-namespace"] = namespace
	}

	annotations[raConfigHashAnnotation] = wantHash
	if exists {
		// The initial o.client.Get above can be stale by the time we get here: the SCEP
		// round trip in between can take seconds, during which another writer could
		// have updated this Secret's ResourceVersion. A plain Update would then fail
		// with a conflict and strand the RA certificate we just obtained from the CA
		// (it exists only in memory at that point). RetryOnConflict re-fetches and
		// retries so a freshly issued certificate is not lost to a stale write.
		err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
			latest := &corev1.Secret{}
			if getErr := o.client.Get(ctx, nn, latest); getErr != nil {
				return getErr
			}

			// Re-check ownership against the latest object: it may have been replaced
			// by something else while we were bootstrapping.
			if !isManagedSecret(latest) {
				return fmt.Errorf("%w: %s (add the label %s=%s to allow renewal, or delete the Secret)",
					errSecretNotManaged, nn, managedByLabelKey, managedByLabelValue)
			}

			// Update a copy of the latest Secret so its labels, annotations, owner
			// references, finalizers and any extra keys are preserved.
			updated := latest.DeepCopy()
			if updated.Labels == nil {
				updated.Labels = map[string]string{}
			}
			updated.Labels[managedByLabelKey] = managedByLabelValue

			// Backfills the owner reference on a Secret created before this was added
			// (e.g. by an earlier version of the controller); idempotent otherwise.
			if err := controllerutil.SetControllerReference(issuerObject, updated, o.scheme); err != nil {
				return fmt.Errorf("failed to set owner reference on signer secret: %w", err)
			}

			if updated.Annotations == nil {
				updated.Annotations = map[string]string{}
			}
			for k, v := range annotations {
				updated.Annotations[k] = v
			}

			if updated.Data == nil {
				updated.Data = map[string][]byte{}
			}
			updated.Data[corev1.TLSCertKey] = certPEM
			updated.Data[corev1.TLSPrivateKeyKey] = keyPEM

			return o.client.Update(ctx, updated)
		})
		if err != nil {
			return o.tolerateRenewalError(ctx, issuerObject, nn, hasValidCert, fmt.Errorf("failed to update expiring signer secret: %w", err))
		}
		o.recordEvent(issuerObject, corev1.EventTypeNormal, "RASignerRenewed",
			"A new RA signer certificate was issued and is now in use.")
		return nil
	}

	newSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        secretName,
			Namespace:   namespace,
			Labels:      map[string]string{managedByLabelKey: managedByLabelValue},
			Annotations: annotations,
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       certPEM,
			corev1.TLSPrivateKeyKey: keyPEM,
		},
	}
	// Owning the Secret means it is garbage-collected automatically when the
	// Issuer/ClusterIssuer is deleted, instead of being left behind holding a
	// private key. issuerapi.Issuer already embeds runtime.Object and
	// metav1.Object, so it can be used directly as the owner. For a
	// ClusterIssuer (cluster-scoped), SetControllerReference skips its
	// namespace check, so a namespaced Secret can be owned by it.
	if err := controllerutil.SetControllerReference(issuerObject, newSecret, o.scheme); err != nil {
		return fmt.Errorf("failed to set owner reference on signer secret: %w", err)
	}
	if err := o.client.Create(ctx, newSecret); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Another reconcile (or replica) created it first; discard this enrollment
			// and keep whichever landed first rather than fighting over it.
			ctrl.LoggerFrom(ctx).Info("signer secret was created concurrently; discarding this RA enrollment", "secret", nn.String())
			return nil
		}
		return fmt.Errorf("failed to create signer secret: %w", err)
	}

	return nil
}

// sanitizeError renders err as a short, printable string that is safe to store in a
// status condition. When a SCEP server rejects a request it can answer with a binary
// DER PKIMessage as the HTTP error body, and the SCEP client appends that body to the
// error text. Control characters make the Kubernetes API reject the status patch
// ("yaml: control characters are not allowed"), which hides the real error and makes
// the reconcile fail and retry in a tight loop.
func sanitizeError(err error) string {
	if err == nil {
		return "no data returned"
	}
	msg := err.Error()

	// The client formats HTTP failures as "<status>, msg: <body>". Drop a body that
	// is not text; the status line already carries the reason.
	const bodyMarker = ", msg: "
	if i := strings.Index(msg, bodyMarker); i >= 0 && !isPrintableText(msg[i+len(bodyMarker):]) {
		msg = msg[:i+len(bodyMarker)] + "(binary response body omitted)"
	}

	msg = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r == utf8.RuneError || !unicode.IsPrint(r):
			return -1
		default:
			return r
		}
	}, msg)

	if runes := []rune(msg); len(runes) > maxErrorMessageLen {
		msg = string(runes[:maxErrorMessageLen]) + "…"
	}
	return msg
}

func wrapSignError(err error, createdAt time.Time) error {
	wrapped := fmt.Errorf("%w: %s", errSignerSign, sanitizeError(err))
	if errors.As(err, &signer.PermanentError{}) {
		return signer.PermanentError{Err: wrapped}
	}
	var pending signer.PendingError
	if errors.As(err, &pending) {
		// PendingError bypasses the library's MaxRetryDuration, so enforce it here.
		if !createdAt.IsZero() && time.Since(createdAt) > maxRetryDuration {
			return signer.PermanentError{Err: fmt.Errorf("%w: still pending CA approval after %s, giving up", errSignerSign, maxRetryDuration)}
		}
		return signer.PendingError{Err: wrapped, RequeueAfter: pending.RequeueAfter}
	}
	return wrapped
}

func isPrintableText(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || (!unicode.IsPrint(r) && r != '\n' && r != '\t') {
			return false
		}
	}
	return true
}

func isManagedSecret(secret *corev1.Secret) bool {
	return secret.Labels[managedByLabelKey] == managedByLabelValue
}

// tolerateRenewalError turns a failed or pending RA renewal into a log line when a
// still-valid RA certificate exists, so the issuer stays Ready and keeps signing
// with it. Without a valid certificate (initial enrollment, or already expired) the
// error is returned so the issuer reports NotReady as before.
func (o *Issuer) tolerateRenewalError(ctx context.Context, issuerObject issuerapi.Issuer, nn types.NamespacedName, hasValidCert bool, err error) error {
	if !hasValidCert {
		return err
	}

	log := ctrl.LoggerFrom(ctx).WithValues("secret", nn.String())
	switch {
	case errors.Is(err, errStillPending):
		log.Info("RA signer renewal is awaiting approval; continuing with the current RA certificate")
		o.recordEvent(issuerObject, corev1.EventTypeNormal, "RASignerAwaitingApproval",
			"A new RA signer certificate was requested and is waiting for approval on the CA. The current RA certificate keeps signing until then.")
	case errors.As(err, &raRejectedErr{}):
		// Already logged once, when the CA rejected the request.
		log.V(1).Info("RA signer renewal was rejected by the CA and is not retried; continuing with the current RA certificate", "reason", sanitizeError(err))
		o.recordEvent(issuerObject, corev1.EventTypeWarning, "RASignerRenewalRejected",
			"The CA rejected the new RA signer certificate request. It is not retried until the RA configuration or the challenge password changes, or the pending Secret is deleted. The current RA certificate keeps signing. Error: %s", sanitizeError(err))
	default:
		log.Error(err, "RA signer renewal failed; continuing with the current RA certificate, will retry")
		o.recordEvent(issuerObject, corev1.EventTypeWarning, "RASignerRenewalFailed",
			"Renewing the RA signer certificate failed and will be retried. The current RA certificate keeps signing. Error: %s", sanitizeError(err))
	}
	return nil
}

// lockSigner takes the per-Secret bootstrap/renewal lock, or fails if ctx ends first.
func (o *Issuer) lockSigner(ctx context.Context, nn types.NamespacedName) (func(), error) {
	v, _ := o.signerLocks.LoadOrStore(nn.String(), make(chan struct{}, 1))
	sem := v.(chan struct{})

	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// renewDelegatedSigners periodically retries RA signer renewal (including polling a
// pending renewal) for every Delegated issuer that manages its own signer Secret.
func (o *Issuer) renewDelegatedSigners(ctx context.Context) error {
	ticker := time.NewTicker(raPendingPollInterval)
	defer ticker.Stop()

	var lastFullRenewal time.Time

	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			switch {
			case now.Sub(lastFullRenewal) >= raRenewalInterval:
				// Full pass: renews expiring certificates and retries failures.
				o.renewAllDelegatedSigners(ctx, false)
				lastFullRenewal = time.Now()
			case o.hasPendingEnrollment(ctx):
				// Fast pass: only polls enrollments already waiting for approval.
				// It never starts a new request, so it cannot hammer the CA.
				o.renewAllDelegatedSigners(ctx, true)
			}
		}
	}
}

// hasPendingEnrollment reports whether any managed pending-enrollment Secret
// exists. It reads from the informer cache, so it costs no API call.
func (o *Issuer) hasPendingEnrollment(ctx context.Context) bool {
	var secrets corev1.SecretList
	if err := o.client.List(ctx, &secrets, client.MatchingLabels{managedByLabelKey: managedByLabelValue}); err != nil {
		return false
	}
	for i := range secrets.Items {
		if strings.HasSuffix(secrets.Items[i].Name, pendingSecretSuffix) {
			return true
		}
	}
	return false
}

func (o *Issuer) renewAllDelegatedSigners(ctx context.Context, pendingOnly bool) {
	log := ctrl.LoggerFrom(ctx).WithName("ra-renewal")

	var issuers api.IssuerList
	if err := o.client.List(ctx, &issuers); err != nil {
		log.Error(err, "failed to list Issuers")
	} else {
		for i := range issuers.Items {
			o.renewDelegatedSigner(ctx, &issuers.Items[i], pendingOnly)
		}
	}

	var clusterIssuers api.ClusterIssuerList
	if err := o.client.List(ctx, &clusterIssuers); err != nil {
		log.Error(err, "failed to list ClusterIssuers")
	} else {
		for i := range clusterIssuers.Items {
			o.renewDelegatedSigner(ctx, &clusterIssuers.Items[i], pendingOnly)
		}
	}
}

func (o *Issuer) renewDelegatedSigner(ctx context.Context, issuerObject issuerapi.Issuer, pendingOnly bool) {
	spec, namespace, err := o.GetIssuerDetails(issuerObject)
	if err != nil ||
		spec.EnrollmentMode != api.Delegated ||
		spec.DelegatedSignerConfiguration == nil ||
		spec.DelegatedSignerSecretName != nil {
		return
	}

	log := ctrl.LoggerFrom(ctx).WithName("ra-renewal").WithValues("issuer", issuerObject.GetName(), "namespace", namespace)
	secretName := delegatedSignerSecretName(issuerObject)

	// A pending enrollment is one that is already waiting for approval on the CA.
	var pending corev1.Secret
	hasPending := o.client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: secretName + pendingSecretSuffix}, &pending) == nil

	var existing corev1.Secret
	getErr := o.client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: secretName}, &existing)
	firstEnrollment := apierrors.IsNotFound(getErr)
	if getErr != nil && !firstEnrollment {
		log.Error(getErr, "failed to look up RA signer secret")
		return
	}

	// Check() starts a first enrollment and owns its failures and retries. This loop
	// only completes one that is already waiting for approval, and the fast pass
	// never starts a new request.
	if (firstEnrollment || pendingOnly) && !hasPending {
		return
	}

	attemptCtx, cancel := context.WithTimeout(ctx, raRenewalAttemptTimeout)
	defer cancel()

	if err := o.EnsureDelegatingSignerSecret(attemptCtx, issuerObject, spec, spec.DelegatedSignerConfiguration, namespace, secretName); err != nil {
		switch {
		case errors.Is(err, errStillPending):
			log.V(1).Info("RA signer enrollment is still awaiting approval")
			if firstEnrollment {
				o.kickIssuer(ctx, issuerObject)
			}
		case errors.As(err, &signer.PermanentError{}):
			log.V(1).Info("RA signer enrollment is not retried", "reason", sanitizeError(err))
		default:
			log.Error(err, "RA signer renewal failed")
		}
		return
	}

	if firstEnrollment {
		o.kickIssuer(ctx, issuerObject)
	}

	if firstEnrollment {
		// The Secret exists now, but issuer-lib would only re-run Check() on its own
		// retry backoff, so make it do that right away.
		o.kickIssuer(ctx, issuerObject)
	}
}

// Signature accept *api.DelegatedSignerConfiguration
func (o *Issuer) BootstrapDelegatingSignerIdentity(ctx context.Context, issuerObject issuerapi.Issuer, issuerSpec *api.IssuerSpec, namespace, secretName string, cfg *api.DelegatedSignerConfiguration, challengePassword string) (*x509.Certificate, *rsa.PrivateKey, error) {
	pendingName := types.NamespacedName{Namespace: namespace, Name: secretName + pendingSecretSuffix}

	var pendingSecret corev1.Secret
	pendingErr := o.client.Get(ctx, pendingName, &pendingSecret)
	if pendingErr != nil && !apierrors.IsNotFound(pendingErr) {
		return nil, nil, fmt.Errorf("failed to check for pending enrollment secret: %w", pendingErr)
	}
	hasPending := pendingErr == nil

	// A request the CA rejected is not sent again while nothing has changed. This is
	// checked before talking to the CA at all, so a rejected issuer costs it nothing.
	rejection := raNotRejected
	if hasPending {
		rejection = raRejectionStateOf(&pendingSecret, cfg, challengePassword)
		if rejection == raRejectedUnchanged {
			return nil, nil, raRejectedError(&pendingSecret, pendingSecret.Annotations[raRejectedReasonAnnotation])
		}
	}

	scepClient, caCerts, caCert, err := GetSCEPClient(ctx, issuerSpec)
	if err != nil {
		return nil, nil, err
	}

	if !hasPending {
		return o.StartNewRABootstrap(ctx, issuerObject, scepClient, caCerts, caCert, cfg, challengePassword, pendingName)
	}

	// A pending enrollment requested with an older configuration would, once
	// approved, produce a certificate that no longer matches the Issuer, and one the
	// CA rejected is worth repeating once the configuration or the challenge password
	// changed. A pending Secret without the config annotation predates it and is kept.
	if have, ok := pendingSecret.Annotations[raConfigHashAnnotation]; rejection == raRejectedChanged || (ok && have != raConfigHash(cfg)) {
		ctrl.LoggerFrom(ctx).Info("RA configuration or challenge password changed since the pending enrollment was requested; discarding it and starting a new one", "secret", pendingName.String())
		o.DeletePendingSecret(ctx, pendingName)
		return o.StartNewRABootstrap(ctx, issuerObject, scepClient, caCerts, caCert, cfg, challengePassword, pendingName)
	}

	bootstrapCert, raKey, txID, perr := ParsePendingSecret(pendingSecret)
	if perr != nil {
		return nil, nil, perr
	}
	cert, key, err := o.PollPendingRAEnrollment(ctx, scepClient, caCerts, caCert, bootstrapCert, raKey, txID, pendingName)
	var rejected raRejection
	if errors.As(err, &rejected) {
		return nil, nil, o.rejectEnrollment(ctx, &pendingSecret, cfg, challengePassword, rejected.reason)
	}
	return cert, key, err
}

// GetSCEPClient builds a SCEP client with its own *http.Client, rather than the
// package-level scepclient.New (which always uses http.DefaultClient). Mutating
// http.DefaultClient.Transport per-issuer, as this used to do, is a data race with
// concurrent reconciles, and one issuer with insecureSkipVerify would silently turn
// off TLS verification for every HTTP call in the whole process.
func GetSCEPClient(ctx context.Context, issuerSpec *api.IssuerSpec) (scepclient.Client, []*x509.Certificate, *x509.Certificate, error) {
	httpClient := &http.Client{Timeout: 60 * time.Second}
	if issuerSpec.InsecureSkipVerify {
		customTransport := http.DefaultTransport.(*http.Transport).Clone()
		customTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		httpClient.Transport = customTransport
	}

	instance := issuerSpec.URL
	if !strings.HasPrefix(instance, "http") {
		instance = "http://" + instance
	}
	tgt, err := url.Parse(instance)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse SCEP URL: %w", err)
	}

	logger := level.Info(log.NewNopLogger())
	c := &scepserver.Endpoints{
		GetEndpoint: scepserver.EndpointLoggingMiddleware(logger)(
			httptransport.NewClient("GET", tgt, scepserver.EncodeSCEPRequest, scepserver.DecodeSCEPResponse,
				httptransport.SetClient(httpClient)).Endpoint()),
		PostEndpoint: scepserver.EndpointLoggingMiddleware(logger)(
			httptransport.NewClient("POST", tgt, scepserver.EncodeSCEPRequest, scepserver.DecodeSCEPResponse,
				httptransport.SetClient(httpClient)).Endpoint()),
	}

	caCertBytes, _, err := c.GetCACert(ctx, "")
	if err != nil || len(caCertBytes) == 0 {
		return nil, nil, nil, fmt.Errorf("failed to get CA certs: %s", sanitizeError(err))
	}

	caCerts, err := scep.CACerts(caCertBytes)
	if err != nil {
		singleCert, perr := x509.ParseCertificate(caCertBytes)
		if perr != nil {
			return nil, nil, nil, fmt.Errorf("failed to parse CA certs: %v (fallback: %v)", err, perr)
		}
		caCerts = []*x509.Certificate{singleCert}
	}

	if len(caCerts) == 0 {
		return nil, nil, nil, errors.New("SCEP server returned no CA certificates")
	}
	return c, caCerts, IssuingCA(caCerts), nil
}

// Signature updated to accept *api.DelegatedSignerConfiguration and map Subject/DNS fields
func (o *Issuer) StartNewRABootstrap(ctx context.Context, issuerObject issuerapi.Issuer, scepClient scepclient.Client, caCerts []*x509.Certificate, caCert *x509.Certificate, cfg *api.DelegatedSignerConfiguration, challengePassword string, pendingName types.NamespacedName) (*x509.Certificate, *rsa.PrivateKey, error) {
	raKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	subject := pkix.Name{CommonName: cfg.CommonName}
	if cfg.Subject != nil {
		subject.Organization = cfg.Subject.Organizations
		subject.Country = cfg.Subject.Countries
		subject.OrganizationalUnit = cfg.Subject.OrganizationalUnits
	}

	// Unlike leaf CSRs (which cert-manager generates and signs itself), the RA
	// bootstrap CSR is created here, so we hold its private key and can embed the
	// PKCS#9 challengePassword attribute (RFC 2985, OID 1.2.840.113549.1.9.7)
	// before signing. The standard library's x509.CreateCertificateRequest cannot
	// emit this attribute, so x509util (which re-signs the CSR after adding it) is
	// used instead. An empty challengePassword yields a plain stdlib CSR.
	csrTemplate := &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{
			Subject:  subject,
			DNSNames: cfg.DNSNames,
		},
		ChallengePassword: challengePassword,
	}

	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, csrTemplate, raKey)
	if err != nil {
		return nil, nil, err
	}
	raCSR, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, err
	}

	notBefore, notAfter := raBootstrapValidity(time.Now())
	bootstrapTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	bootstrapCertDER, err := x509.CreateCertificate(rand.Reader, bootstrapTemplate, bootstrapTemplate, &raKey.PublicKey, raKey)
	if err != nil {
		return nil, nil, err
	}
	bootstrapCert, err := x509.ParseCertificate(bootstrapCertDER)
	if err != nil {
		return nil, nil, err
	}

	rawPKIMessage, transactionID, err := BuildSignedPKIMessage(raCSR.Raw, RecipientCert(caCerts), bootstrapCert, raKey)
	if err != nil {
		return nil, nil, err
	}

	// Persist the RA bootstrap identity (key, self-signed cert, transaction ID) before
	// contacting the SCEP server, not only on a PENDING response as before. If the
	// PKIOperation call succeeds but the controller crashes or is killed before the
	// caller can write the signer Secret, the enrollment would otherwise be lost with
	// no way to recover it: the CA has already issued a certificate for a raKey that
	// no longer exists anywhere. With the pending Secret saved first, the next
	// reconcile finds it and calls PollPendingRAEnrollment, which can retrieve the
	// already-issued certificate from the CA using the same transaction ID, instead of
	// silently starting a brand new enrollment.
	pendingSecret, err := o.SavePendingSecret(ctx, issuerObject, pendingName, bootstrapCert, raKey, transactionID, raConfigHash(cfg))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to save pending enrollment state: %w", err)
	}

	scepResponseBytes, err := scepClient.PKIOperation(ctx, rawPKIMessage)
	if err != nil {
		if reason, ok := httpRejection(err); ok {
			return nil, nil, o.rejectEnrollment(ctx, pendingSecret, cfg, challengePassword, reason)
		}
		return nil, nil, fmt.Errorf("PKIOperation failed: %s", sanitizeError(err))
	}

	scepResponseMessage, err := scep.ParsePKIMessage(scepResponseBytes, scep.WithCACerts(caCerts))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse SCEP response: %w", err)
	}

	switch scepResponseMessage.PKIStatus {
	case scep.FAILURE:
		return nil, nil, o.rejectEnrollment(ctx, pendingSecret, cfg, challengePassword, fmt.Sprint(scepResponseMessage.FailInfo))
	case scep.PENDING:
		// Already persisted above; nothing more to save.
		return nil, nil, errStillPending
	}

	if err := scepResponseMessage.DecryptPKIEnvelope(bootstrapCert, raKey); err != nil {
		return nil, nil, err
	}
	o.DeletePendingSecret(ctx, pendingName)
	return scepResponseMessage.Certificate, raKey, nil
}

func BuildSignedPKIMessage(csrRaw []byte, caCert, signerCert *x509.Certificate, signerKey *rsa.PrivateKey) ([]byte, scep.TransactionID, error) {
	csr, err := x509.ParseCertificateRequest(csrRaw)
	if err != nil {
		return nil, "", fmt.Errorf("failed to parse CSR: %w", err)
	}
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, "", err
	}
	txSum := md5.Sum(pubKeyBytes)
	transactionID := scep.TransactionID(hex.EncodeToString(txSum[:]))

	senderNonce := make([]byte, 16)
	if _, err := rand.Read(senderNonce); err != nil {
		return nil, "", err
	}

	envelopedData, err := pkcs7.Encrypt(csrRaw, []*x509.Certificate{caCert})
	if err != nil {
		return nil, "", fmt.Errorf("pkcs7 encrypt failed: %w", err)
	}
	signedData, err := pkcs7.NewSignedData(envelopedData)
	if err != nil {
		return nil, "", fmt.Errorf("pkcs7 new signed data failed: %w", err)
	}
	signerConfig := pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{
			{Type: OidSCEPtransactionID, Value: transactionID},
			{Type: OidSCEPmessageType, Value: scep.PKCSReq},
			{Type: OidSCEPsenderNonce, Value: senderNonce},
		},
	}
	if err := signedData.AddSigner(signerCert, signerKey, signerConfig); err != nil {
		return nil, "", fmt.Errorf("pkcs7 add signer failed: %w", err)
	}

	msg, err := signedData.Finish()
	return msg, transactionID, err
}

func (o *Issuer) PollPendingRAEnrollment(ctx context.Context, scepClient scepclient.Client, caCerts []*x509.Certificate, caCert, bootstrapCert *x509.Certificate, raKey *rsa.PrivateKey, txID scep.TransactionID, pendingName types.NamespacedName) (*x509.Certificate, *rsa.PrivateKey, error) {
	rawPoll, err := BuildCertPollMessage(caCert, RecipientCert(caCerts), bootstrapCert, raKey, txID)
	if err != nil {
		return nil, nil, err
	}
	respBytes, err := scepClient.PKIOperation(ctx, rawPoll)
	if err != nil {
		if reason, ok := httpRejection(err); ok {
			return nil, nil, raRejection{reason: reason}
		}
		return nil, nil, fmt.Errorf("PKIOperation (poll) failed: %s", sanitizeError(err))
	}
	respMsg, err := scep.ParsePKIMessage(respBytes, scep.WithCACerts(caCerts))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse SCEP poll response: %w", err)
	}

	switch respMsg.PKIStatus {
	case scep.FAILURE:
		return nil, nil, raRejection{reason: fmt.Sprint(respMsg.FailInfo)}
	case scep.PENDING:
		return nil, nil, errStillPending
	}

	if err := respMsg.DecryptPKIEnvelope(bootstrapCert, raKey); err != nil {
		return nil, nil, err
	}
	o.DeletePendingSecret(ctx, pendingName)
	return respMsg.Certificate, raKey, nil
}

func BuildCertPollMessage(caCert, recipient, signerCert *x509.Certificate, signerKey *rsa.PrivateKey, txID scep.TransactionID) ([]byte, error) {
	type issuerAndSubject struct {
		Issuer  asn1.RawValue
		Subject asn1.RawValue
	}
	ias := issuerAndSubject{
		Issuer:  asn1.RawValue{FullBytes: caCert.RawSubject},
		Subject: asn1.RawValue{FullBytes: signerCert.RawSubject},
	}
	iasDER, err := asn1.Marshal(ias)
	if err != nil {
		return nil, err
	}
	envelopedData, err := pkcs7.Encrypt(iasDER, []*x509.Certificate{recipient})
	if err != nil {
		return nil, err
	}
	signedData, err := pkcs7.NewSignedData(envelopedData)
	if err != nil {
		return nil, err
	}
	senderNonce := make([]byte, 16)
	if _, err := rand.Read(senderNonce); err != nil {
		return nil, err
	}
	signerConfig := pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{
			{Type: OidSCEPtransactionID, Value: txID},
			{Type: OidSCEPmessageType, Value: scep.CertPoll},
			{Type: OidSCEPsenderNonce, Value: senderNonce},
		},
	}
	if err := signedData.AddSigner(signerCert, signerKey, signerConfig); err != nil {
		return nil, err
	}
	return signedData.Finish()
}

func (o *Issuer) SavePendingSecret(ctx context.Context, issuerObject issuerapi.Issuer, name types.NamespacedName, bootstrapCert *x509.Certificate, raKey *rsa.PrivateKey, txID scep.TransactionID, configHash string) (*corev1.Secret, error) {
	resourceName := name.Name
	resourceName = strings.TrimSuffix(resourceName, "-pending")
	resourceName = strings.TrimSuffix(resourceName, "-ra")

	isClusterIssuer := false
	if name.Namespace == o.ClusterResourceNamespace || name.Namespace == "" {
		var checkIssuer api.Issuer
		checkErr := o.client.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: name.Namespace}, &checkIssuer)
		if checkErr != nil && apierrors.IsNotFound(checkErr) {
			isClusterIssuer = true
		}
	}

	annotations := map[string]string{}
	if isClusterIssuer {
		annotations["scep.hshade.io/clusterissuer-name"] = resourceName
	} else {
		annotations["scep.hshade.io/issuer-name"] = resourceName
		annotations["scep.hshade.io/issuer-namespace"] = name.Namespace
	}

	annotations[raConfigHashAnnotation] = configHash
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name.Name,
			Namespace:   name.Namespace,
			Labels:      map[string]string{managedByLabelKey: managedByLabelValue},
			Annotations: annotations,
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"tls.crt":        EncodeCertPEM(bootstrapCert),
			"tls.key":        EncodeKeyPKCS8(raKey),
			"transaction-id": []byte(txID),
		},
	}
	if err := controllerutil.SetControllerReference(issuerObject, secret, o.scheme); err != nil {
		return nil, fmt.Errorf("failed to set owner reference on pending secret: %w", err)
	}
	if err := o.client.Create(ctx, secret); err != nil && !apierrors.IsAlreadyExists(err) {
		return nil, err
	}
	return secret, nil
}

func ParsePendingSecret(secret corev1.Secret) (*x509.Certificate, *rsa.PrivateKey, scep.TransactionID, error) {
	cert, key, err := ParseTLSPair(secret.Data["tls.crt"], secret.Data["tls.key"])
	if err != nil {
		return nil, nil, "", fmt.Errorf("invalid pending enrollment secret %s: %w", secret.Name, err)
	}
	return cert, key, scep.TransactionID(secret.Data["transaction-id"]), nil
}

func (o *Issuer) DeletePendingSecret(ctx context.Context, name types.NamespacedName) {
	_ = o.client.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name.Name, Namespace: name.Namespace}})
}

func EncodeKeyPKCS8(key *rsa.PrivateKey) []byte {
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func EncodeCertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func ParseTLSPair(certPEM, keyPEM []byte) (*x509.Certificate, *rsa.PrivateKey, error) {
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil {
		return nil, nil, fmt.Errorf("malformed TLS secret PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	keyParsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := keyParsed.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("signer key is not RSA")
	}
	return cert, key, nil
}

func (o *Issuer) kickIssuer(ctx context.Context, issuerObject issuerapi.Issuer) {
	log := ctrl.LoggerFrom(ctx).WithName("ra-renewal").WithValues("issuer", issuerObject.GetName())

	obj, ok := issuerObject.DeepCopyObject().(client.Object)
	if !ok {
		return
	}
	base, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		return
	}

	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[raKickAnnotation] = time.Now().UTC().Format(time.RFC3339)
	obj.SetAnnotations(annotations)

	if err := o.client.Patch(ctx, obj, client.MergeFrom(base)); err != nil {
		log.Error(err, "failed to trigger an issuer re-check after RA enrollment; it will become Ready on its next retry")
	}
}
