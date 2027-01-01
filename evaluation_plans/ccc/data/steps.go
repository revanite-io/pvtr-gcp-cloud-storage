package data

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gemaraproj/go-gemara"

	rootdata "github.com/revanite-io/pvtr-gcp-cloud-storage/data"
	"github.com/revanite-io/pvtr-gcp-cloud-storage/evaluation_plans/reusable_steps"
)

// --- CN01: KMS Key Trust ---

// PreventUntrustedKmsKeysForBucketRead verifies that CMEK is configured for the bucket,
// ensuring reads use a customer-managed Cloud KMS key.
func PreventUntrustedKmsKeysForBucketRead(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Encryption == nil {
		return gemara.Failed, "Bucket is not using customer-managed encryption (CMEK). Google-managed encryption does not allow KMS key trust enforcement", confidence
	}

	// In GCS, CMEK sets the default encryption key for the bucket. Which
	// keys are trusted is governed by the Organization Policy constraint
	// constraints/gcp.restrictCmekCryptoKeyProjects.
	return evaluateCmekKeyTrust(payload, "CMEK is configured with key: "+payload.Encryption.DefaultKMSKeyName)
}

// evaluateCmekKeyTrust judges the effective restrictCmekCryptoKeyProjects
// constraint for the bucket's project. The context prefix describes the
// bucket's CMEK state and is prepended to every message.
func evaluateCmekKeyTrust(payload rootdata.Payload, context string) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if payload.OrgPolicy == nil {
		return gemara.NeedsReview, context + ". Organization Policy data is unavailable, so verify manually that constraints/gcp.restrictCmekCryptoKeyProjects limits KMS keys to trusted projects", confidence
	}

	constraint := payload.OrgPolicy.RestrictCmekCryptoKeyProjects
	if !constraint.Restricted() {
		return gemara.Failed, context + ", but constraints/gcp.restrictCmekCryptoKeyProjects does not restrict which projects may supply KMS keys, so untrusted keys are not prevented", gemara.High
	}

	return gemara.Passed, context + " and constraints/gcp.restrictCmekCryptoKeyProjects restricts KMS keys to trusted projects", gemara.High
}

// PreventUntrustedKmsKeysForObjectRead verifies that object read requests use a trusted KMS key.
func PreventUntrustedKmsKeysForObjectRead(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketRead(payloadData)
}

// PreventUntrustedKmsKeysForBucketWrite verifies that write requests use a trusted KMS key.
func PreventUntrustedKmsKeysForBucketWrite(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Encryption == nil {
		return gemara.Failed, "Bucket is not using customer-managed encryption (CMEK). Writes will use Google-managed encryption, so KMS key trust cannot be enforced", confidence
	}

	// GCS CMEK sets the default key, but per-object overrides are possible
	// unless restricted by Organization Policy.
	return evaluateCmekKeyTrust(payload, "CMEK is configured with key: "+payload.Encryption.DefaultKMSKeyName)
}

// PreventUntrustedKmsKeysForObjectWrite verifies that object write requests use a trusted KMS key.
func PreventUntrustedKmsKeysForObjectWrite(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketWrite(payloadData)
}

// --- CN02: Uniform Bucket-Level Access ---

// UniformBucketLevelAccessEnabled verifies that uniform bucket-level access is enabled,
// ensuring consistent IAM permissions across all objects.
func UniformBucketLevelAccessEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.UniformAccess == nil {
		return gemara.Unknown, "Uniform bucket-level access configuration not available", confidence
	}

	if !payload.UniformAccess.Enabled {
		return gemara.Failed, "Uniform bucket-level access is not enabled. Object-level ACLs may allow inconsistent permissions", confidence
	}

	return gemara.Passed, "Uniform bucket-level access is enabled, enforcing consistent IAM permissions across all objects", confidence
}

// UniformBucketLevelAccessEnabledForDenial verifies uniform access for the denial case.
func UniformBucketLevelAccessEnabledForDenial(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return UniformBucketLevelAccessEnabled(payloadData)
}

// --- CN03: Bucket Deletion Recovery ---

// BucketDeletionRecoverable verifies that the bucket has mechanisms for recovery after deletion.
func BucketDeletionRecoverable(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	hasRetention := payload.Retention != nil && payload.Retention.RetentionPeriodSeconds > 0
	hasSoftDelete := payload.SoftDelete != nil && payload.SoftDelete.RetentionDurationSeconds > 0
	hasVersioning := payload.Versioning != nil && payload.Versioning.Enabled

	if !hasVersioning {
		return gemara.Failed, "Versioning is not enabled, so objects cannot be recovered after deletion", confidence
	}

	if !hasRetention && !hasSoftDelete {
		return gemara.Failed, "Neither retention policy nor soft delete policy is configured. Objects may not be recoverable after deletion", confidence
	}

	if hasRetention && hasSoftDelete {
		return gemara.Passed, "Versioning, retention policy, and soft delete are all configured, providing robust deletion recovery", confidence
	}

	if hasRetention {
		return gemara.Passed, "Versioning and retention policy are configured, allowing object recovery after deletion", confidence
	}

	return gemara.Passed, "Versioning and soft delete are configured, allowing object recovery after deletion", confidence
}

// RetentionPolicyLocked verifies that the bucket has a retention policy, and that it is locked and cannot be modified.
func RetentionPolicyLocked(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Retention == nil {
		if payload.ObjectRetentionEnabled {
			return gemara.NeedsReview, "The bucket has no retention policy, and objects can have their own locked retention, which the plugin does not read", confidence
		}
		return gemara.Failed, "No retention policy is configured, so there is no locked policy", confidence
	}

	if payload.Retention.RetentionPeriodSeconds <= 0 {
		return gemara.Failed, "Retention policy has no retention period configured", confidence
	}

	if !payload.Retention.IsLocked {
		return gemara.Failed, "Retention policy is not locked. It can be reduced or removed by bucket administrators", confidence
	}

	return gemara.Passed, "Retention policy is locked and cannot be reduced or removed", confidence
}

// --- CN04: Default Retention Policy ---

// DefaultRetentionConfigured verifies that a default retention policy is configured.
func DefaultRetentionConfigured(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Retention == nil {
		return gemara.Failed, "No retention policy is configured. Uploaded objects do not receive automatic retention protection", confidence
	}

	if payload.Retention.RetentionPeriodSeconds <= 0 {
		return gemara.Failed, "Retention policy has no retention period configured", confidence
	}

	return gemara.Passed, "Bucket retention policy is configured, ensuring all uploaded objects receive automatic retention protection", confidence
}

// DeletionPreventedByRetention verifies that objects under active retention cannot be deleted.
func DeletionPreventedByRetention(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Retention == nil {
		return gemara.Failed, "No retention policy is configured, so retention-based deletion prevention is not active", confidence
	}

	if payload.Retention.RetentionPeriodSeconds <= 0 {
		return gemara.Failed, "Retention policy has no retention period configured", confidence
	}

	if !payload.Retention.IsLocked {
		return gemara.NeedsReview, "Retention policy is configured but not locked. Bucket administrators can reduce or remove the retention period. Manual verification required", confidence
	}

	return gemara.Passed, "Locked retention policy prevents deletion of objects under active retention, including by bucket administrators", confidence
}

// --- CN05: Versioning ---

// VersioningEnabled verifies that versioning is enabled on the bucket.
func VersioningEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if !payload.Versioning.Enabled {
		return gemara.Failed, "Versioning is not enabled on the bucket", confidence
	}

	return gemara.Passed, "Versioning is enabled on the bucket", confidence
}

// NewVersionOnModification verifies that modifying an object creates a new version.
func NewVersionOnModification(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if !payload.Versioning.Enabled {
		return gemara.Failed, "Versioning is not enabled, so new versions cannot be created on modification", confidence
	}

	sample := payload.ObjectVersions
	if sample == nil {
		return gemara.NeedsReview, "Versioning is enabled but no object generation sample is available. Manual verification required to confirm that modifying an object creates a new version", confidence
	}
	if sample.ModifiedWithHistory > 0 {
		return gemara.Passed, fmt.Sprintf("Versioning is enabled and %d sampled object(s) have both a live generation and noncurrent history, demonstrating modification creates a new version", sample.ModifiedWithHistory), gemara.High
	}
	return gemara.NeedsReview, "Versioning is enabled but no modified object with noncurrent history was observed in the sample. Modify an object and re-run, or verify manually", confidence
}

// PreviousVersionsRecoverable verifies that previous versions of objects can be recovered.
func PreviousVersionsRecoverable(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if !payload.Versioning.Enabled {
		return gemara.Failed, "Versioning is not enabled, so previous versions cannot be recovered", confidence
	}

	sample := payload.ObjectVersions
	if sample == nil {
		return gemara.NeedsReview, "Versioning is enabled but no object generation sample is available. Manual verification required to confirm previous versions are recoverable", confidence
	}
	if sample.NoncurrentCount > 0 {
		return gemara.Passed, fmt.Sprintf("Versioning is enabled and %d noncurrent generation(s) are present and listable, so previous versions are recoverable", sample.NoncurrentCount), gemara.High
	}
	return gemara.NeedsReview, "Versioning is enabled but no noncurrent generations were observed in the sample to demonstrate recoverability. Modify an object and re-run, or verify manually", confidence
}

// VersionsRetainedOnDeletion verifies that versions are retained when an object is deleted.
func VersionsRetainedOnDeletion(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if !payload.Versioning.Enabled {
		return gemara.Failed, "Versioning is not enabled, so versions cannot be retained on deletion", confidence
	}

	sample := payload.ObjectVersions
	if sample == nil {
		return gemara.NeedsReview, "Versioning is enabled but no object generation sample is available. Manual verification required to confirm versions are retained on deletion", confidence
	}
	if sample.DeletedRetained > 0 {
		return gemara.Passed, fmt.Sprintf("Versioning is enabled and %d deleted object(s) in the sample retain noncurrent generations, demonstrating versions survive deletion", sample.DeletedRetained), gemara.High
	}
	return gemara.NeedsReview, "Versioning is enabled but no deleted object with retained noncurrent generations was observed in the sample. Delete a test object and re-run, or verify manually", confidence
}

// --- CN07: MFA Delete ---

// MfaDeleteSubstitutesEnabled checks the substitute the catalog names for
// services without MFA delete, such as GCS: soft delete and object versioning.
func MfaDeleteSubstitutesEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	var missing []string
	if payload.SoftDelete == nil || payload.SoftDelete.RetentionDurationSeconds <= 0 {
		missing = append(missing, "soft delete")
	}
	if payload.Versioning == nil || !payload.Versioning.Enabled {
		missing = append(missing, "object versioning")
	}
	if len(missing) > 0 {
		return gemara.Failed, "GCS has no MFA delete, and the substitute the catalog recommends is incomplete. Not enabled: " + strings.Join(missing, ", "), gemara.High
	}
	return gemara.NeedsReview, "GCS has no MFA delete. The substitute the catalog recommends, soft delete and object versioning, is enabled. Confirm that the organization accepts it", confidence
}

// MfaDeleteEnforced verifies that MFA Delete is enabled and enforced.
func MfaDeleteEnforced(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	_, message = reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	return gemara.NeedsReview, "GCS does not natively support MFA Delete enforcement. Consider using locked retention policies to prevent object deletion, or IAM Conditions requiring specific authentication levels. Manual verification required", confidence
}

// MfaDeletionLogged reports what the audit logs hold about object deletions.
func MfaDeletionLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Cloud Audit Logs record object deletions only when Data Access logs (DATA_WRITE) are enabled for Cloud Storage, and they are off by default. GCS has no MFA delete, so the logs do not say whether MFA was required or met. Confirm that DATA_WRITE logs are enabled")
}

// --- CN08: Signed URLs ---

// SignedUrlExpiryReview covers the lifetime of signed URLs.
func SignedUrlExpiryReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Whoever signs a URL chooses its lifetime, up to 7 days for V4 signatures, and the bucket's settings do not show it. Confirm that the code that signs URLs stays within the organization's maximum")
}

// SignedUrlScopeReview covers which resource a signed URL names.
func SignedUrlScopeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "A signed URL works only for the resource it was signed for, which can be an object or the bucket itself. Confirm that the code that signs URLs signs only object URLs")
}

// SignedUrlGenerationLogged covers the log entries for signing.
func SignedUrlGenerationLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Cloud Storage takes no part in signing, so it logs the use of a signed URL but not its creation. A URL signed with a downloaded key leaves no log entry at all. Confirm that URLs are signed through the IAM signBlob method with its Data Access logs enabled, or that the signing application logs each URL")
}

// SignedUrlGenerationRestricted covers who may sign URLs.
func SignedUrlGenerationRestricted(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Signing needs a service account key, an HMAC key or the iam.serviceAccounts.signBlob permission, none of which object access includes. The plugin does not read who holds them. Confirm that only identities approved to sign URLs do")
}

// SignedUrlSingleMethod reports that the signature covers one HTTP method.
func SignedUrlSingleMethod(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.Passed, "A signed URL is signed for one HTTP method, and Cloud Storage rejects requests that use another one", gemara.High
}

// --- CN09: Public Access Prevention ---

// PublicAccessPrevented verifies that public access prevention applies to the
// bucket, whether set on the bucket or by Organization Policy. While it
// applies, requests to grant public access fail.
func PublicAccessPrevented(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	switch state, source := publicAccessPrevention(payload); state {
	case constraintEnforced:
		return gemara.Passed, "Public access prevention is enforced " + source, gemara.High
	case constraintNotEnforced:
		return gemara.Failed, "Public access prevention is not enforced on the bucket or by constraints/storage.publicAccessPrevention", gemara.High
	}
	return gemara.NeedsReview, "Public access prevention is not enforced on the bucket, and the plugin could not tell whether constraints/storage.publicAccessPrevention enforces it. Confirm that it does", confidence
}

// PublicAccessPreventionCannotBeDisabled verifies that an Organization Policy
// keeps public access prevention on, whatever the bucket's own setting.
func PublicAccessPreventionCannotBeDisabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	switch enforcementOf(payload, func(p *rootdata.OrgPolicyData) *rootdata.ConstraintPolicy { return p.PublicAccessPrevention }) {
	case constraintEnforced:
		return gemara.Passed, "constraints/storage.publicAccessPrevention keeps public access prevention on, whatever the bucket's own setting", gemara.High
	case constraintNotEnforced:
		return gemara.Failed, "constraints/storage.publicAccessPrevention is not enforced, so anyone who can update the bucket can turn public access prevention off", gemara.High
	}
	return gemara.NeedsReview, "The plugin could not tell whether constraints/storage.publicAccessPrevention is enforced. Confirm that it is, so that the bucket's own setting cannot turn public access prevention off", confidence
}

// PublicAccessPreventionChangeApproved covers the approval needed to turn
// public access prevention off.
func PublicAccessPreventionChangeApproved(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	result, message, confidence = PublicAccessPreventionCannotBeDisabled(payloadData)
	if result != gemara.Failed {
		return result, message, confidence
	}
	// An approval process outside Google Cloud can still meet the requirement.
	return gemara.NeedsReview, message + ". Confirm that such a change needs approval", gemara.Undetermined
}

// --- CN10: Storage Class Transitions ---

// TransitionClassesReview lists the classes that lifecycle rules and Autoclass
// move objects to, for comparison with the organization's approved list.
func TransitionClassesReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Lifecycle == nil {
		return gemara.Unknown, "Lifecycle configuration not available", confidence
	}
	if len(payload.Lifecycle.TransitionClasses) == 0 {
		return gemara.NotApplicable, "No lifecycle rule changes the storage class of objects, and Autoclass is off", gemara.High
	}
	return gemara.NeedsReview, "Objects move to these storage classes: " + strings.Join(payload.Lifecycle.TransitionClasses, ", ") + ". Confirm that the organization approves them", confidence
}

// ManualClassChangeReview covers approval for changing an object's class.
func ManualClassChangeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Cloud Storage has no separate permission for changing an object's storage class: whoever can overwrite an object can also change its class. Confirm that a move to a lower class needs approval")
}

// ClassTransitionsLogged covers the log entries for class changes.
func ClassTransitionsLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	message = "Manual storage class changes are logged only when Data Access logs (DATA_WRITE) are enabled for Cloud Storage. Confirm that they are"
	if payload.Lifecycle != nil && len(payload.Lifecycle.TransitionClasses) > 0 {
		message += ". Cloud Audit Logs leave out the changes that lifecycle rules and Autoclass make, and this bucket uses them, so confirm that those are recorded some other way. " + usageLogState(payload)
	}
	return gemara.NeedsReview, message, confidence
}

// --- CN11: Noncurrent Version Expiry ---

// NoncurrentVersionsExpire verifies that a lifecycle rule deletes noncurrent
// versions after a set time.
func NoncurrentVersionsExpire(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Lifecycle == nil || payload.Versioning == nil {
		return gemara.Unknown, "Lifecycle or versioning configuration not available", confidence
	}
	if days := payload.Lifecycle.NoncurrentExpiryDays; days > 0 {
		return gemara.Passed, fmt.Sprintf("A lifecycle rule deletes every noncurrent version %d day(s) after it became noncurrent", days), gemara.High
	}
	if rules := payload.Lifecycle.OtherNoncurrentDeleteRules; rules > 0 {
		return gemara.NeedsReview, fmt.Sprintf("%d lifecycle rule(s) delete noncurrent versions, but none by the time since they became noncurrent alone. Confirm that every noncurrent version is deleted once the organization's retention period has passed", rules), confidence
	}
	if !payload.Versioning.Enabled {
		return gemara.NotApplicable, "Versioning is off, so objects do not get noncurrent versions. Versions from before it was turned off would remain, as no lifecycle rule deletes them", gemara.Medium
	}
	return gemara.Failed, "Versioning is enabled, but no lifecycle rule deletes noncurrent versions, so they are kept forever", gemara.High
}

// --- CN12: CORS Origins ---

// CorsWildcardOriginAbsent verifies that no CORS rule allows every origin.
func CorsWildcardOriginAbsent(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if len(payload.CORSOrigins) == 0 {
		return gemara.NotApplicable, "The bucket has no CORS rules that allow an origin", gemara.High
	}
	if slices.Contains(payload.CORSOrigins, "*") {
		return gemara.Failed, "A CORS rule on the bucket allows every origin (*)", gemara.High
	}
	return gemara.Passed, "No CORS rule on the bucket allows every origin. Allowed: " + strings.Join(payload.CORSOrigins, ", "), gemara.High
}

// CorsOriginsReview lists the allowed origins, for comparison with the
// organization's allowlist.
func CorsOriginsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	result, message, confidence = CorsWildcardOriginAbsent(payloadData)
	if result != gemara.Passed {
		return result, message, confidence
	}
	return gemara.NeedsReview, message + ". Confirm that they are on the organization's allowlist", gemara.Undetermined
}

// --- CN13: Retention Lock Period ---

// RetentionLockPeriodReview reports the locked retention period, for
// comparison with the organization's maximum.
func RetentionLockPeriodReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	var locks []string
	if payload.Retention != nil && payload.Retention.IsLocked {
		locks = append(locks, "The bucket's retention policy is locked at "+retentionPeriod(payload.Retention))
	}
	if payload.ObjectRetentionEnabled {
		locks = append(locks, "Objects in the bucket can have their own locked retention, which the plugin does not read")
	}
	if len(locks) == 0 {
		return gemara.NotApplicable, "The bucket's retention policy is not locked, and objects cannot have their own retention", gemara.High
	}
	return gemara.NeedsReview, strings.Join(locks, ". ") + ". Confirm that no period exceeds the organization's maximum", confidence
}

// --- CN14: Organization-Owned Buckets ---

// BucketOwnerReview covers requests from inside the trust perimeter to buckets
// of other organizations.
func BucketOwnerReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "This is about requests from the organization's networks and identities to other buckets, which this bucket's settings do not show. Confirm that VPC Service Controls egress rules or principal access boundary policies keep them to approved projects")
}
