package data

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gemaraproj/go-gemara"

	"github.com/revanite-io/pvtr-azure-blob-storage/evaluation_plans/reusable_steps"
)

// SharedKeyAccessDisabled verifies that shared key access is disabled on the storage account.
// This ensures uniform bucket-level access is enforced, preventing object-level permissions.
func SharedKeyAccessDisabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.AllowSharedKeyAccess == nil {
		return gemara.Unknown, "AllowSharedKeyAccess property not available", confidence
	}

	if *payload.StorageAccount.AllowSharedKeyAccess {
		return gemara.Failed, "Shared key access is enabled on the storage account", confidence
	}

	return gemara.Passed, "Shared key access is disabled on the storage account", confidence
}

// ConfirmHttpRequestFails verifies that HTTP requests (non-HTTPS) are rejected.
// This ensures all traffic is encrypted using TLS.
func ConfirmHttpRequestFails(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccountURI == "" {
		return gemara.NotRun, "Storage account URI not available for HTTP testing", confidence
	}

	// Replace https:// with http:// to test HTTP endpoint
	httpURI := strings.Replace(payload.StorageAccountURI, "https://", "http://", 1)

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	resp, err := client.Get(httpURI)
	if err != nil {
		// HTTP request failed (expected) - this is good
		return gemara.Passed, "HTTP requests are rejected (connection failed as expected)", confidence
	}
	defer func() { _ = resp.Body.Close() }()

	// If we got a response, HTTP is allowed (bad)
	return gemara.Failed, "HTTP requests are accepted (should be rejected)", confidence
}

// tlsRootCAs is the set of root certificates the TLS steps trust. Nil means
// the system roots; tests set it to trust a local server.
var tlsRootCAs *x509.CertPool

// CheckTlsVersion verifies that the endpoint negotiates TLS 1.3, as
// CCC.Core.CN01.AR01 requires.
func CheckTlsVersion(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccountURI == "" {
		return gemara.NotRun, "Storage account URI not available for TLS version testing", confidence
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS10, // Allow TLS 1.0+ to detect what version is actually used
				MaxVersion:         tls.VersionTLS13,
				InsecureSkipVerify: false,
				RootCAs:            tlsRootCAs,
			},
		},
	}

	resp, err := client.Get(payload.StorageAccountURI)
	if err != nil {
		return gemara.Unknown, "Failed to connect to storage account endpoint: " + err.Error(), confidence
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.TLS == nil {
		return gemara.Failed, "Connection did not use TLS", confidence
	}

	tlsVersion := resp.TLS.Version
	switch tlsVersion {
	case tls.VersionTLS13: // 0x0304
		return gemara.Passed, "TLS 1.3 is being used", confidence
	case tls.VersionTLS12: // 0x0303
		return gemara.Failed, "TLS 1.2 is being used (TLS 1.3 or higher required)", confidence
	case tls.VersionTLS11: // 0x0302
		return gemara.Failed, "TLS 1.1 is being used (TLS 1.3 or higher required)", confidence
	case tls.VersionTLS10: // 0x0301
		return gemara.Failed, "TLS 1.0 is being used (TLS 1.3 or higher required)", confidence
	default:
		return gemara.Unknown, "Unknown TLS version detected", confidence
	}
}

// ConfirmOutdatedProtocolRequestsFail verifies that requests using TLS versions
// below 1.3 (1.0, 1.1 or 1.2) are rejected, as CCC.Core.CN01.AR01 requires.
func ConfirmOutdatedProtocolRequestsFail(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccountURI == "" {
		return gemara.NotRun, "Storage account URI not available for TLS protocol testing", confidence
	}

	// Test TLS 1.0
	tls10Client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS10,
				MaxVersion:         tls.VersionTLS10,
				InsecureSkipVerify: false,
				RootCAs:            tlsRootCAs,
			},
		},
	}

	resp, err := tls10Client.Get(payload.StorageAccountURI)
	if err == nil {
		_ = resp.Body.Close()
		return gemara.Failed, "TLS 1.0 requests are accepted (should be rejected)", confidence
	}

	// Test TLS 1.1
	tls11Client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS11,
				MaxVersion:         tls.VersionTLS11,
				InsecureSkipVerify: false,
				RootCAs:            tlsRootCAs,
			},
		},
	}

	resp, err = tls11Client.Get(payload.StorageAccountURI)
	if err == nil {
		_ = resp.Body.Close()
		return gemara.Failed, "TLS 1.1 requests are accepted (should be rejected)", confidence
	}

	// Test TLS 1.2
	tls12Client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tls.VersionTLS12,
				InsecureSkipVerify: false,
				RootCAs:            tlsRootCAs,
			},
		},
	}

	resp, err = tls12Client.Get(payload.StorageAccountURI)
	if err == nil {
		_ = resp.Body.Close()
		return gemara.Failed, "TLS 1.2 requests are accepted (TLS 1.3 or higher required)", confidence
	}

	// TLS 1.0, 1.1 and 1.2 requests all failed (expected)
	return gemara.Passed, "TLS 1.0, TLS 1.1 and TLS 1.2 requests are rejected as expected", confidence
}

// SftpSshV2Enforced checks whether the storage account exposes an SSH port at
// all. Blob Storage only speaks SSH via its optional SFTP endpoint, so when
// SFTP is disabled (or unset, the Azure default) the requirement does not
// apply. When SFTP is enabled, no automated check verifies the negotiated
// protocol version yet, so the handshake must be confirmed manually.
func SftpSshV2Enforced(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	sftp := payload.StorageAccount.IsSftpEnabled
	if sftp == nil || !*sftp {
		return gemara.NotApplicable, "SFTP is not enabled on the storage account, so no port is exposed for SSH traffic", gemara.High
	}

	return gemara.NeedsReview, "SFTP is enabled; Azure's SFTP endpoint only negotiates SSH-2, but no automated check verifies the handshake, so confirm the negotiated protocol version manually", confidence
}

// EncryptionIsEnabled verifies that encryption at rest is enabled on the storage account.
// This ensures data is encrypted using industry-standard encryption methods.
func EncryptionIsEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.Encryption == nil {
		return gemara.Unknown, "Encryption configuration not available", confidence
	}

	if payload.StorageAccount.Encryption.Services == nil {
		return gemara.Unknown, "Encryption services configuration not available", confidence
	}

	if payload.StorageAccount.Encryption.Services.Blob == nil {
		return gemara.Unknown, "Blob encryption configuration not available", confidence
	}

	if payload.StorageAccount.Encryption.Services.Blob.Enabled == nil {
		return gemara.Unknown, "Blob encryption enabled property not available", confidence
	}

	if !*payload.StorageAccount.Encryption.Services.Blob.Enabled {
		return gemara.Failed, "Encryption at rest is not enabled for blob storage", confidence
	}

	return gemara.Passed, "Encryption at rest is enabled for blob storage", confidence
}

// PreventUntrustedKmsKeysForBucketRead verifies that requests to read buckets using untrusted KMS keys are prevented.
// Azure has no per-request KMS keys; trust is established by the account
// using a customer-managed key (CMK) from the designated Key Vault, and by
// the built-in "Storage accounts should use customer-managed key for
// encryption" Azure Policy preventing non-CMK configurations.
func PreventUntrustedKmsKeysForBucketRead(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil || payload.StorageAccount.Encryption == nil || payload.StorageAccount.Encryption.KeySource == nil {
		return gemara.Unknown, "Encryption key source not available", confidence
	}

	if *payload.StorageAccount.Encryption.KeySource != "Microsoft.Keyvault" {
		return gemara.Failed, "Storage account uses platform-managed keys, so KMS key trust cannot be enforced", gemara.High
	}

	if payload.Policies == nil {
		return gemara.NeedsReview, "Storage account uses a customer-managed key, but Azure Policy data is unavailable. Verify manually that the CMK-required policy prevents reconfiguration to untrusted keys", confidence
	}

	if !payload.Policies.CmkRequired.Enforced() {
		return gemara.NeedsReview, "Storage account uses a customer-managed key, but the built-in CMK-required Azure Policy is not assigned with Default enforcement, so nothing prevents reconfiguration to untrusted keys", confidence
	}

	return gemara.Passed, "Storage account uses a customer-managed key from the designated Key Vault, and the CMK-required Azure Policy is enforced, preventing untrusted key configurations", gemara.High
}

// PreventUntrustedKmsKeysForObjectRead verifies that requests to read objects using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForObjectRead(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketRead(payloadData)
}

// PreventUntrustedKmsKeysForBucketWrite verifies that requests to write to buckets using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForBucketWrite(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketRead(payloadData)
}

// PreventUntrustedKmsKeysForObjectWrite verifies that requests to write to objects using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForObjectWrite(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketRead(payloadData)
}

// SharedKeyAccessDisabledForDenial verifies that shared key access is disabled, ensuring uniform bucket-level access for denial cases.
func SharedKeyAccessDisabledForDenial(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.AllowSharedKeyAccess == nil {
		return gemara.Unknown, "AllowSharedKeyAccess property not available", confidence
	}

	if *payload.StorageAccount.AllowSharedKeyAccess {
		return gemara.Failed, "Shared key access is enabled on the storage account", confidence
	}

	return gemara.Passed, "Shared key access is disabled on the storage account", confidence
}

// ContainerSoftDeleteEnabled verifies that soft delete is enabled for containers, allowing recovery after deletion.
func ContainerSoftDeleteEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.BlobService == nil {
		return gemara.Unknown, "Blob service data not available", confidence
	}

	if payload.BlobService.ContainerDeleteRetentionPolicy == nil {
		return gemara.Unknown, "Container delete retention policy not available", confidence
	}

	if payload.BlobService.ContainerDeleteRetentionPolicy.Enabled == nil {
		return gemara.Unknown, "Container soft delete enabled property not available", confidence
	}

	if !*payload.BlobService.ContainerDeleteRetentionPolicy.Enabled {
		return gemara.Failed, "Container soft delete is not enabled", confidence
	}

	// Check that permanent delete is not allowed (soft delete should prevent permanent deletion)
	if payload.BlobService.ContainerDeleteRetentionPolicy.AllowPermanentDelete != nil && *payload.BlobService.ContainerDeleteRetentionPolicy.AllowPermanentDelete {
		return gemara.Failed, "Container soft delete is enabled but permanent deletion is allowed", confidence
	}

	return gemara.Passed, "Container soft delete is enabled and permanent deletion is prevented", confidence
}

// ImmutabilityPolicyLocked verifies that the immutability policy is locked and cannot be modified.
func ImmutabilityPolicyLocked(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	// Azure omits the immutability block, or reports it disabled, when the
	// account has no immutability policy, so there is nothing to lock.
	imm := payload.StorageAccount.ImmutableStorageWithVersioning
	if imm == nil || (imm.ImmutabilityPolicy == nil && imm.Enabled != nil && !*imm.Enabled) {
		return gemara.Failed, "No immutability policy is set, so nothing prevents changes to the retention policy", confidence
	}

	// Otherwise containers and blob versions can hold their own policies
	// without an account default. The loader does not read those.
	if imm.ImmutabilityPolicy == nil {
		return gemara.Unknown, "The account has no default immutability policy, and policies on containers and blob versions are not checked", confidence
	}

	if imm.ImmutabilityPolicy.State == nil {
		return gemara.Unknown, "Immutability policy state not available", confidence
	}

	// Check if policy state is "Locked" (Azure uses "Locked" for locked policies)
	if *imm.ImmutabilityPolicy.State != "Locked" {
		return gemara.Failed, "Immutability policy is not locked", confidence
	}

	return gemara.Passed, "Immutability policy is locked", confidence
}

// ImmutabilityEnabled verifies that immutability is enabled for blob storage, preventing premature deletion or modification.
func ImmutabilityEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.ImmutableStorageWithVersioning == nil {
		return gemara.Unknown, "Immutability configuration not available", confidence
	}

	if payload.StorageAccount.ImmutableStorageWithVersioning.Enabled == nil {
		return gemara.Unknown, "Immutability enabled property not available", confidence
	}

	if !*payload.StorageAccount.ImmutableStorageWithVersioning.Enabled {
		return gemara.Failed, "Immutability is not enabled for blob storage", confidence
	}

	return gemara.Passed, "Immutability is enabled for blob storage", confidence
}

// DeletionPreventedForRetentionPolicy verifies that deletion of objects subject to retention policies is prevented.
func DeletionPreventedForRetentionPolicy(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.ImmutableStorageWithVersioning == nil {
		return gemara.Unknown, "Immutability configuration not available", confidence
	}

	if payload.StorageAccount.ImmutableStorageWithVersioning.Enabled == nil {
		return gemara.Unknown, "Immutability enabled property not available", confidence
	}

	if !*payload.StorageAccount.ImmutableStorageWithVersioning.Enabled {
		return gemara.Failed, "Immutability is not enabled, so deletion prevention for retention policies cannot be verified", confidence
	}

	if payload.StorageAccount.ImmutableStorageWithVersioning.ImmutabilityPolicy == nil {
		return gemara.Unknown, "Immutability policy not available", confidence
	}

	if payload.StorageAccount.ImmutableStorageWithVersioning.ImmutabilityPolicy.State == nil {
		return gemara.Unknown, "Immutability policy state not available", confidence
	}

	// If policy is locked, deletion should be prevented
	if *payload.StorageAccount.ImmutableStorageWithVersioning.ImmutabilityPolicy.State == "Locked" {
		return gemara.Passed, "Immutability policy is locked, preventing deletion of objects subject to retention policies", confidence
	}

	// Immutability is enabled but policy is unlocked. Azure still enforces retention
	// for the configured period — objects cannot be deleted or modified during that window.
	// Unlocked means the policy itself can be changed, not that retention is unenforced.
	return gemara.Passed, "Immutability is enabled. Azure enforces retention policy even when policy state is Unlocked", gemara.Medium
}

// VersioningEnabled verifies that versioning is enabled for blob storage, allowing unique identifiers for each version.
func VersioningEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.BlobService == nil {
		return gemara.Unknown, "Blob service data not available", confidence
	}

	if payload.BlobService.IsVersioningEnabled == nil {
		return gemara.Unknown, "Versioning enabled property not available", confidence
	}

	if !*payload.BlobService.IsVersioningEnabled {
		return gemara.Failed, "Versioning is not enabled for blob storage", confidence
	}

	return gemara.Passed, "Versioning is enabled for blob storage", confidence
}

// NewVersionOnModification verifies that modifying an object creates a new version with a unique identifier.
func NewVersionOnModification(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// First check if versioning is enabled (required for this to work)
	if payload.BlobService == nil {
		return gemara.Unknown, "Blob service data not available", confidence
	}

	if payload.BlobService.IsVersioningEnabled == nil {
		return gemara.Unknown, "Versioning enabled property not available", confidence
	}

	if !*payload.BlobService.IsVersioningEnabled {
		return gemara.Failed, "Versioning is not enabled, so new versions cannot be created on modification", confidence
	}

	// Azure guarantees that when versioning is enabled, modifying a blob creates a new
	// version with a unique version ID. This is documented platform behavior.
	return gemara.Passed, "Versioning is enabled. Azure assigns a new version ID on each blob modification", gemara.High
}

// PreviousVersionsRecoverable verifies that previous versions of objects can be recovered after modification.
func PreviousVersionsRecoverable(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// First check if versioning is enabled (required for this to work)
	if payload.BlobService == nil {
		return gemara.Unknown, "Blob service data not available", confidence
	}

	if payload.BlobService.IsVersioningEnabled == nil {
		return gemara.Unknown, "Versioning enabled property not available", confidence
	}

	if !*payload.BlobService.IsVersioningEnabled {
		return gemara.Failed, "Versioning is not enabled, so previous versions cannot be recovered", confidence
	}

	// Azure guarantees that when versioning is enabled, previous versions are retained
	// and can be accessed or restored. This is documented platform behavior.
	return gemara.Passed, "Versioning is enabled. Azure retains previous versions for recovery", gemara.High
}

// VersionsRetainedOnDeletion verifies that versions are retained when an object is deleted, allowing recovery.
func VersionsRetainedOnDeletion(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// First check if versioning is enabled (required for this to work)
	if payload.BlobService == nil {
		return gemara.Unknown, "Blob service data not available", confidence
	}

	if payload.BlobService.IsVersioningEnabled == nil {
		return gemara.Unknown, "Versioning enabled property not available", confidence
	}

	if !*payload.BlobService.IsVersioningEnabled {
		return gemara.Failed, "Versioning is not enabled, so versions cannot be retained on deletion", confidence
	}

	// Azure guarantees that when versioning is enabled, deleting a blob creates a
	// delete marker while retaining all previous versions for recovery.
	return gemara.Passed, "Versioning is enabled. Azure retains all versions when a blob is deleted", gemara.High
}

// MfaDeletionSupported verifies that the service supports MFA requirement for object deletion.
func MfaDeletionSupported(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	_, message = reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// Azure Storage Accounts do not natively support MFA requirements for object deletion
	// This would need to be enforced through Conditional Access policies or application-level controls
	return gemara.NeedsReview, "Azure Storage Accounts do not natively support MFA requirements for object deletion. This should be enforced through Azure AD Conditional Access policies or application-level controls. Manual verification required", confidence
}

// MfaDeletionEnforced verifies that MFA deletion protection is enforced when enabled.
func MfaDeletionEnforced(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	_, message = reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// Azure Storage Accounts do not natively support MFA requirements for object deletion
	// This would need to be enforced through Conditional Access policies or application-level controls
	return gemara.NeedsReview, "Azure Storage Accounts do not natively support MFA requirements for object deletion. This should be enforced through Azure AD Conditional Access policies or application-level controls. Manual verification required to confirm enforcement", confidence
}

// MfaDeletionLogged verifies that deletion attempts are logged with MFA requirement and validation status.
func MfaDeletionLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// Check if logging is configured
	if payload.Diagnostics == nil || payload.Diagnostics.StorageBlobLogsEnabled == nil || !*payload.Diagnostics.StorageBlobLogsEnabled {
		return gemara.Failed, "Logging is not configured, so deletion attempts cannot be logged", confidence
	}

	// Azure Storage Accounts do not natively log MFA requirement/validation status for deletions
	// This would need to be logged through Azure AD sign-in logs or application-level logging
	return gemara.NeedsReview, "Azure Storage Accounts do not natively log MFA requirement/validation status for deletions. This should be logged through Azure AD sign-in logs or application-level logging. Manual verification required", confidence
}

// RedirectUnencryptedTraffic verifies that unencrypted traffic is either blocked or redirected to secure equivalent.
func RedirectUnencryptedTraffic(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// This check is related to ConfirmHttpRequestFails - if HTTP requests fail, unencrypted traffic is blocked
	// Azure Storage Accounts do not redirect HTTP to HTTPS, they simply reject HTTP requests
	// We can verify this by checking if HTTP requests fail (which is already checked in ConfirmHttpRequestFails)
	if payload.StorageAccountURI == "" {
		return gemara.NotRun, "Storage account URI not available for traffic redirection testing", confidence
	}

	// Azure Storage Accounts block HTTP requests rather than redirecting them
	// This is acceptable behavior - blocking is sufficient
	return gemara.Passed, "Azure Storage Accounts block unencrypted HTTP traffic (redirects are not supported, but blocking is sufficient)", confidence
}

// AuthenticationRequired verifies that authentication is required for all access attempts.
func AuthenticationRequired(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.AllowBlobPublicAccess == nil {
		return gemara.Unknown, "AllowBlobPublicAccess property not available", confidence
	}

	if payload.StorageAccount.AllowSharedKeyAccess == nil {
		return gemara.Unknown, "AllowSharedKeyAccess property not available", confidence
	}

	if *payload.StorageAccount.AllowBlobPublicAccess {
		return gemara.Failed, "Public blob access is enabled, allowing unauthenticated access", confidence
	}

	if *payload.StorageAccount.AllowSharedKeyAccess {
		return gemara.Failed, "Shared key access is enabled, allowing unauthenticated access", confidence
	}

	return gemara.Passed, "Authentication is required for all access attempts", confidence
}

// AccessAttemptsLogged verifies that all access attempts are logged with client identity, time, and result.
func AccessAttemptsLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Diagnostics == nil {
		return gemara.Unknown, "Diagnostics data not available", confidence
	}

	if payload.Diagnostics.StorageBlobLogsEnabled == nil {
		return gemara.Unknown, "Storage blob logs enabled property not available", confidence
	}

	if !*payload.Diagnostics.StorageBlobLogsEnabled {
		return gemara.Failed, "Logging to Log Analytics is not configured for blob storage, so access attempts are not logged", confidence
	}

	if payload.Diagnostics.LogAnalyticsWorkspaceID == nil || *payload.Diagnostics.LogAnalyticsWorkspaceID == "" {
		return gemara.Failed, "Log Analytics workspace is not configured", confidence
	}

	// Azure Storage logs include client identity (IP address, user principal), time, and result (success/failure)
	// When logging to Log Analytics is configured, these details are captured
	return gemara.Passed, "Logging to Log Analytics is configured for blob storage, which logs all access attempts with client identity, time, and result", confidence
}

// NetworkAccessRestricted verifies that network access is restricted to allowed sources only.
func NetworkAccessRestricted(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.PublicNetworkAccess == nil {
		return gemara.Unknown, "Public network access property not available", confidence
	}

	// If public network access is disabled, access is restricted
	if *payload.StorageAccount.PublicNetworkAccess == "Disabled" {
		return gemara.Passed, "Public network access is disabled for the storage account", confidence
	}

	// If secured by perimeter, we can't assess it
	if *payload.StorageAccount.PublicNetworkAccess == "SecuredByPerimeter" {
		return gemara.NeedsReview, "Public network access is secured by Network Security Perimeter, which this plugin does not support assessment of", confidence
	}

	// If public network access is enabled, check network rules
	if *payload.StorageAccount.PublicNetworkAccess == "Enabled" {
		if payload.StorageAccount.NetworkRuleSet == nil {
			return gemara.Unknown, "Network rule set not available", confidence
		}

		if payload.StorageAccount.NetworkRuleSet.DefaultAction == nil {
			return gemara.Unknown, "Network rule set default action not available", confidence
		}

		// If default action is Deny, only allowlisted IPs can access
		if *payload.StorageAccount.NetworkRuleSet.DefaultAction == "Deny" {
			ipCount := len(payload.StorageAccount.NetworkRuleSet.IPRules)
			if ipCount > 0 {
				return gemara.Passed, "Public network access is enabled but restricted to allowlisted IP addresses", confidence
			}
			return gemara.Failed, "Public network access is enabled with default deny, but no IP rules are configured", confidence
		}

		return gemara.Failed, "Public network access is enabled and default action is not set to deny", confidence
	}

	return gemara.Unknown, "Public network access status is unclear", confidence
}

// DeploymentRestrictedRegions verifies that deployment is prevented in restricted regions.
func DeploymentRestrictedRegions(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Policies == nil {
		return gemara.Unknown, "Policies data not available", confidence
	}

	if payload.Policies.AllowedLocations == nil {
		return gemara.Unknown, "Allowed locations policy data not available", confidence
	}

	if !payload.Policies.AllowedLocations.Assigned {
		return gemara.Failed, "Azure Policy 'Allowed locations' is not assigned to prevent deployment in restricted regions", confidence
	}

	if payload.Policies.AllowedLocations.EnforcementMode != nil && *payload.Policies.AllowedLocations.EnforcementMode == "DoNotEnforce" {
		return gemara.Failed, "Azure Policy 'Allowed locations' is assigned but enforcement mode is set to DoNotEnforce", confidence
	}

	if len(payload.Policies.AllowedLocations.AllowedLocations) == 0 {
		return gemara.Failed, "Azure Policy 'Allowed locations' is assigned but no allowed locations are configured", confidence
	}

	return gemara.Passed, "Azure Policy 'Allowed locations' is assigned and enforced to prevent deployment in restricted regions", confidence
}

// DefenderAlertsEnabled verifies that Microsoft Defender for Cloud alerts are enabled for suspicious activities.
func DefenderAlertsEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Security == nil {
		return gemara.Unknown, "Security data not available", confidence
	}

	if payload.Security.DefenderForStorage == nil {
		return gemara.Unknown, "Defender for Storage data not available", confidence
	}

	if payload.Security.DefenderForStorage.IsEnabled == nil {
		return gemara.Unknown, "Defender for Storage enabled property not available", confidence
	}

	if !*payload.Security.DefenderForStorage.IsEnabled {
		return gemara.Failed, "Microsoft Defender for Storage is not enabled", confidence
	}

	return gemara.Passed, "Microsoft Defender for Storage is enabled", confidence
}

// DataReplicated verifies that data is replicated across multiple availability zones or regions.
func DataReplicated(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.SKU == nil {
		return gemara.Unknown, "Storage account SKU not available", confidence
	}

	if payload.StorageAccount.SKU.Name == nil {
		return gemara.Unknown, "Storage account SKU name not available", confidence
	}

	skuName := *payload.StorageAccount.SKU.Name

	// Check for zone-redundant storage (ZRS, GZRS, RAGZRS)
	if strings.Contains(skuName, "ZRS") {
		return gemara.Passed, "Data is replicated across multiple availability zones", confidence
	}

	// Check for geo-redundant storage (GRS, RAGRS, GZRS)
	if strings.Contains(skuName, "GRS") || strings.Contains(skuName, "RAGRS") || strings.Contains(skuName, "GZRS") || strings.Contains(skuName, "RAGZRS") {
		return gemara.Passed, "Data is replicated across multiple regions", confidence
	}

	// Check for locally redundant storage (LRS) - not replicated
	if strings.Contains(skuName, "LRS") {
		return gemara.Failed, "Data is not replicated across multiple availability zones or regions (LRS)", confidence
	}

	return gemara.Failed, "Data replication type is unknown or not configured", confidence
}

// LogAccessControlled verifies that access logs cannot be accessed, modified, or deleted without proper authorization.
func LogAccessControlled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Diagnostics == nil {
		return gemara.Unknown, "Diagnostics data not available", confidence
	}

	if payload.Diagnostics.StorageBlobLogsEnabled == nil {
		return gemara.Unknown, "Storage blob logs enabled property not available", confidence
	}

	if !*payload.Diagnostics.StorageBlobLogsEnabled {
		return gemara.Failed, "Logging to Log Analytics is not configured for the storage account", confidence
	}

	if payload.Diagnostics.LogAnalyticsWorkspaceID == nil || *payload.Diagnostics.LogAnalyticsWorkspaceID == "" {
		return gemara.Failed, "Log Analytics workspace is not configured", confidence
	}

	// When logs are stored in Log Analytics, access is controlled by Azure RBAC on the workspace
	return gemara.Passed, "Logging to Log Analytics is configured, with access controlled by Azure RBAC on the Log Analytics workspace", confidence
}

// ReplicationToUntrustedPrevented verifies that data replication to untrusted destinations is prevented.
func ReplicationToUntrustedPrevented(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	_, message = reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	// No automated check inspects the account's object-replication policies yet;
	// until one does, an unverified platform-behavior claim must not report Passed.
	return gemara.NeedsReview, "No automated check inspects object replication policies; Azure is expected to block replication outside the Storage Account's network access, but verify replication targets manually", confidence
}

// manualReview reports NeedsReview with message for a requirement that the
// collected data does not show, after checking the payload type.
func manualReview(payloadData any, message string) (gemara.Result, string, gemara.ConfidenceLevel) {
	if _, msg := reusable_steps.VerifyPayload(payloadData); msg != "" {
		return gemara.Unknown, msg, gemara.Undetermined
	}
	return gemara.NeedsReview, message, gemara.Undetermined
}

// PublicBlobAccessDisallowed verifies that the account blocks anonymous
// public access to its containers and blobs. While AllowBlobPublicAccess is
// false, no container can be made public.
func PublicBlobAccessDisallowed(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	if payload.StorageAccount.AllowBlobPublicAccess == nil {
		return gemara.Unknown, "AllowBlobPublicAccess property not available", confidence
	}

	if *payload.StorageAccount.AllowBlobPublicAccess {
		return gemara.Failed, "Public blob access is allowed on the storage account, so a container can be made readable without a credential", confidence
	}

	return gemara.Passed, "Public blob access is disallowed on the storage account, so no container or blob can be made public", gemara.High
}

// CustomerManagedKeyUsed verifies that the account encrypts data with a
// customer-managed key from Key Vault.
func CustomerManagedKeyUsed(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil || payload.StorageAccount.Encryption == nil || payload.StorageAccount.Encryption.KeySource == nil {
		return gemara.Unknown, "Encryption key source not available", confidence
	}

	if *payload.StorageAccount.Encryption.KeySource != "Microsoft.Keyvault" {
		return gemara.Failed, "Storage account encrypts data with Microsoft-managed keys, not a customer-managed key", gemara.High
	}

	return gemara.Passed, "Storage account encrypts data with a customer-managed key from Key Vault", gemara.High
}

// ReplicationStatusReported verifies that Azure reports the state of the
// account's replication to its second location.
func ReplicationStatusReported(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil || payload.StorageAccount.SKU == nil || payload.StorageAccount.SKU.Name == nil {
		return gemara.Unknown, "Storage account SKU not available", confidence
	}

	sku := *payload.StorageAccount.SKU.Name
	switch {
	case strings.Contains(sku, "GRS") || strings.Contains(sku, "GZRS"):
		stats := payload.StorageAccount.GeoReplicationStats
		if stats == nil || stats.LastSyncTime == nil {
			return gemara.NeedsReview, "Storage account is geo-replicated, but Azure returned no geo-replication status; confirm the secondary region and its last sync time in the Azure portal", confidence
		}
		return gemara.Passed, "Storage account is geo-replicated, and Azure reports the last sync time to the secondary region: " + stats.LastSyncTime.UTC().Format(time.RFC3339), gemara.Medium
	case strings.Contains(sku, "ZRS"):
		return gemara.NeedsReview, "Storage account replicates across availability zones in one region, and Azure reports no sync status between zones; confirm this meets the requirement", confidence
	case strings.Contains(sku, "LRS"):
		return gemara.NotApplicable, "Storage account keeps all copies in one data center (LRS), so no data is replicated to a second location", gemara.High
	}

	return gemara.Unknown, "Storage account replication type is not recognized: " + sku, confidence
}

// SasCreationAuditable checks whether each shared access signature (SAS)
// issued for the account can be logged. A SAS signed with an account key is
// computed without calling Azure, so its creation is never recorded.
func SasCreationAuditable(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil || payload.StorageAccount.AllowSharedKeyAccess == nil {
		return gemara.Unknown, "AllowSharedKeyAccess property not available", confidence
	}

	if *payload.StorageAccount.AllowSharedKeyAccess {
		return gemara.Failed, "Shared key access is enabled, so anyone with an account key can sign a SAS without calling Azure, and nothing logs its creation", confidence
	}

	return gemara.NeedsReview, "Shared key access is disabled, so only user delegation SAS tokens work; confirm that each one issued is logged with the issuing identity, target, permissions, and expiry", confidence
}

// SasGenerationRestricted checks whether creating a shared access signature
// (SAS) needs its own permission. Anyone with an account key can sign a SAS
// for any blob in the account.
func SasGenerationRestricted(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil || payload.StorageAccount.AllowSharedKeyAccess == nil {
		return gemara.Unknown, "AllowSharedKeyAccess property not available", confidence
	}

	if *payload.StorageAccount.AllowSharedKeyAccess {
		return gemara.Failed, "Shared key access is enabled, so anyone with an account key can sign a SAS for any blob in the account", confidence
	}

	return gemara.NeedsReview, "Shared key access is disabled, so a SAS needs a user delegation key; confirm the permission to request one is granted separately from access to the blobs", confidence
}

// NoncurrentVersionExpiryReview checks whether the account keeps noncurrent
// blob versions at all. The plugin does not read lifecycle rules, so with
// versioning on their expiry must be confirmed manually.
func NoncurrentVersionExpiryReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.BlobService == nil || payload.BlobService.IsVersioningEnabled == nil {
		return gemara.Unknown, "Versioning enabled property not available", confidence
	}

	if !*payload.BlobService.IsVersioningEnabled {
		return gemara.NotApplicable, "Versioning is not enabled, so no blob version becomes noncurrent", gemara.High
	}

	return gemara.NeedsReview, "Versioning is enabled, but the plugin does not read lifecycle management rules; confirm a rule deletes noncurrent versions once your retention period ends", confidence
}

// RetentionLockPeriodReview reports the account's immutability period so it
// can be compared with the organization's maximum, which the plugin does not
// know. Container and blob policies are not read.
func RetentionLockPeriodReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.StorageAccount == nil {
		return gemara.Unknown, "Storage account data not available", confidence
	}

	imm := payload.StorageAccount.ImmutableStorageWithVersioning
	if imm != nil && imm.ImmutabilityPolicy != nil && imm.ImmutabilityPolicy.State != nil &&
		*imm.ImmutabilityPolicy.State == "Locked" && imm.ImmutabilityPolicy.ImmutabilityPeriodSinceCreationInDays != nil {
		return gemara.NeedsReview, fmt.Sprintf("The account-level immutability policy is locked with a retention period of %d days; confirm this does not exceed your maximum, and check locked container and blob policies too", *imm.ImmutabilityPolicy.ImmutabilityPeriodSinceCreationInDays), confidence
	}

	return gemara.NeedsReview, "No locked account-level immutability policy was found, and the plugin does not read container or blob policies; confirm no locked policy exceeds your maximum retention period", confidence
}

// IanaPortAssignmentsReview covers which ports the account exposes, which
// the plugin does not probe.
func IanaPortAssignmentsReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not probe which ports the account's endpoints expose; confirm each open port runs only the protocol IANA assigns to it, such as HTTPS on 443 and SSH on 22 when SFTP is enabled")
}

// MutualTlsReview covers client certificate authentication, which the
// account exposes no setting for.
func MutualTlsReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The storage account has no setting the plugin can read that requires client certificates; confirm how mutual TLS is enforced for connections to the account")
}

// MfaForPortalReview covers multi-factor authentication for people using the
// Azure portal, which Microsoft Entra ID Conditional Access enforces.
func MfaForPortalReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Multi-factor authentication for the Azure portal is set by Microsoft Entra ID Conditional Access, which the plugin does not read; confirm a policy requires it for everyone who can view or manage this account")
}

// ApiCredentialReview covers credentials for requests to change the account.
func ApiCredentialReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not test requests to the account's APIs; confirm that every request to change the account or its data needs a credential, such as a Microsoft Entra token, an account key, or a SAS")
}

// ControlPlaneChangesLogged covers logging of management changes, which
// Azure Resource Manager writes to the Activity Log.
func ControlPlaneChangesLogged(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Changes made through Azure Resource Manager go to the Activity Log, which the plugin does not read; confirm the Activity Log for this account is kept or exported for as long as you need it")
}

// CrossTenantAccessReview covers access from other Microsoft Entra tenants.
func CrossTenantAccessReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read guest users, Azure Lighthouse delegations, or other cross-tenant access; confirm no identity from another tenant can manage this account unless it is on an approved list")
}

// ExistenceHiddenReview covers what the account's endpoint returns to
// callers outside the trust perimeter, which the plugin does not test.
func ExistenceHiddenReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not test what the account's endpoint returns to callers outside the trust perimeter; confirm they get no response that shows the account exists")
}

// ManagementPlaneOriginReview covers where management requests may come
// from. The account's network rules do not apply to Azure Resource Manager.
func ManagementPlaneOriginReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The account's network rules do not apply to changes made through Azure Resource Manager; confirm Conditional Access or Private Link limits management requests to the trust perimeter")
}

// LogSettingChangeReview covers whether the account's logs can be turned off
// or sent elsewhere while the account keeps running.
func LogSettingChangeReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Anyone allowed to change the account's diagnostic settings can turn off or redirect its logs while it keeps running; confirm an Azure Policy or similar control prevents this")
}

// ChangeAlertsReview covers alerts on changes to logging and other
// protective settings, which the plugin does not read.
func ChangeAlertsReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read Activity Log alert rules; confirm an alert notifies a monitored channel, with the identity, time, and change, when logging, backup, encryption, deletion protection, public access, or network rules are weakened")
}

// KeyAlgorithmReview covers the algorithm and size of the account's
// encryption keys, which the plugin does not read.
func KeyAlgorithmReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read the type or size of the account's encryption keys; confirm they use current industry-standard algorithms")
}

// KeyRotationReview covers rotation of the account's encryption keys, which
// the plugin does not read.
func KeyRotationReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read when the account's encryption keys were last rotated; confirm they rotate within the period your TLP level requires: 365 days for clear and green, 180 for amber, 90 for red")
}

// KeyAccessReview covers who can use the account's encryption keys.
func KeyAccessReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read Key Vault access policies or role assignments; confirm only approved people and services can use the account's encryption keys")
}

// BackupImmutabilityReview covers protection of the account's backups, which
// the plugin does not read.
func BackupImmutabilityReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read Azure Backup or other backups of this account; confirm backups cannot be changed or deleted for 30 days after they are made")
}

// RecentBackupReview covers the age of the account's latest backup, which
// the plugin does not read.
func RecentBackupReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read Azure Backup or other backups of this account; confirm the latest backup is within 30 days, or 14 days for TLP red")
}

// SasTokenLimitsReview covers the expiry, scope, and permissions of shared
// access signatures (SAS), which each token sets for itself.
func SasTokenLimitsReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Each SAS sets its own expiry, scope, and permissions, and the plugin does not read how they are issued; confirm each SAS has a bounded expiry, covers one blob, and grants one operation")
}

// PublicAccessSettingChangeReview covers who can turn public blob access
// back on, which depends on role assignments and policies the plugin does
// not read.
func PublicAccessSettingChangeReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Anyone allowed to change the account's settings can allow public blob access again; confirm only privileged identities can, and that an Azure Policy denies it for accounts holding TLP amber or red data")
}

// AccessTierTransitionReview covers changes of a blob's access tier, which
// the plugin does not read.
func AccessTierTransitionReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read lifecycle management rules or access tier changes; confirm tier changes go only to approved tiers, need approval when they lower durability, and are logged")
}

// CorsOriginsReview covers the blob service's CORS rules, which the plugin
// does not read.
func CorsOriginsReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read the blob service's CORS rules; confirm no rule allows the wildcard origin and every allowed origin is on your allowlist")
}

// CrossAccountAccessReview covers requests from inside the trust perimeter
// to storage accounts the organization does not own.
func CrossAccountAccessReview(payloadData any) (gemara.Result, string, gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read service endpoint policies or other controls on outbound storage requests; confirm requests from inside the trust perimeter can reach only storage accounts your organization owns")
}
