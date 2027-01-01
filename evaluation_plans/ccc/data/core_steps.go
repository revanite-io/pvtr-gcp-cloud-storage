package data

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gemaraproj/go-gemara"

	rootdata "github.com/revanite-io/pvtr-gcp-cloud-storage/data"
	"github.com/revanite-io/pvtr-gcp-cloud-storage/evaluation_plans/reusable_steps"
)

// Steps for the CCC Core controls that the ObjStor catalog imports.

// manualReview reports NeedsReview for a requirement the collected data cannot
// show. The message says what to confirm.
func manualReview(payloadData any, message string) (gemara.Result, string, gemara.ConfidenceLevel) {
	if _, malformed := reusable_steps.VerifyPayload(payloadData); malformed != "" {
		return gemara.Unknown, malformed, gemara.Undetermined
	}
	return gemara.NeedsReview, message, gemara.Undetermined
}

type constraintState int

const (
	constraintUnknown constraintState = iota // not readable, or only for certain tags
	constraintEnforced
	constraintNotEnforced
)

// enforcementOf reports whether a boolean constraint is enforced.
func enforcementOf(payload rootdata.Payload, pick func(*rootdata.OrgPolicyData) *rootdata.ConstraintPolicy) constraintState {
	policy := constraintOf(payload, pick)
	switch {
	case policy == nil:
		return constraintUnknown
	case policy.Enforced:
		return constraintEnforced
	}
	return constraintNotEnforced
}

// constraintOf returns an effective constraint, or nil when it is unavailable
// or has rules that depend on tags, which the plugin does not read.
func constraintOf(payload rootdata.Payload, pick func(*rootdata.OrgPolicyData) *rootdata.ConstraintPolicy) *rootdata.ConstraintPolicy {
	if payload.OrgPolicy == nil {
		return nil
	}
	policy := pick(payload.OrgPolicy)
	if policy == nil || policy.Conditional {
		return nil
	}
	return policy
}

// publicAccessPrevention reports whether public access prevention applies to
// the bucket and where it is set.
func publicAccessPrevention(payload rootdata.Payload) (state constraintState, source string) {
	if payload.PublicAccess != nil && payload.PublicAccess.PreventionEnforced {
		return constraintEnforced, "on the bucket"
	}
	state = enforcementOf(payload, func(p *rootdata.OrgPolicyData) *rootdata.ConstraintPolicy { return p.PublicAccessPrevention })
	return state, "by constraints/storage.publicAccessPrevention"
}

// usageLogState describes the bucket's usage logs. They record requests that
// audit logs miss, but name the caller only by IP address.
func usageLogState(payload rootdata.Payload) string {
	if payload.Logging == nil || !payload.Logging.Enabled {
		return "Usage logs are off for this bucket"
	}
	return "Usage logs go to " + payload.Logging.LogBucket + ", but they do not name the caller's identity"
}

func retentionPeriod(retention *rootdata.RetentionData) string {
	return fmt.Sprintf("%.1f day(s)", float64(retention.RetentionPeriodSeconds)/86400)
}

// trimPrefix removes the value prefixes that Organization Policy accepts.
func trimPrefix(value string) string {
	return strings.TrimPrefix(strings.TrimPrefix(value, "is:"), "in:")
}

// --- Core CN01: Encryption in Transit ---

// UnencryptedHttpBlocked verifies that Cloud Storage refuses plain HTTP. Its XML
// API accepts it unless an Organization Policy forbids it.
func UnencryptedHttpBlocked(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	switch enforcementOf(payload, func(p *rootdata.OrgPolicyData) *rootdata.ConstraintPolicy { return p.SecureHTTPTransport }) {
	case constraintEnforced:
		return gemara.Passed, "constraints/storage.secureHttpTransport denies unencrypted HTTP requests", gemara.High
	case constraintNotEnforced:
		return gemara.Failed, "constraints/storage.secureHttpTransport is not enforced, so the XML API accepts unencrypted HTTP requests", gemara.High
	}
	return gemara.NeedsReview, "The plugin could not tell whether constraints/storage.secureHttpTransport is enforced. Confirm that it is, because the XML API accepts unencrypted HTTP requests otherwise", confidence
}

// tls13Ciphers are the only cipher suites that TLS 1.3 connections to Google
// Cloud use. Every other suite belongs to TLS 1.2 or earlier.
var tls13Ciphers = []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}

// OnlyTls13Allowed verifies that clients cannot connect with TLS 1.2 or earlier.
// gcp.restrictTLSVersion can only deny TLS 1.0 and 1.1, so denying TLS 1.2
// takes a gcp.restrictTLSCipherSuites policy that allows only TLS 1.3 suites.
func OnlyTls13Allowed(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	ciphers := constraintOf(payload, func(p *rootdata.OrgPolicyData) *rootdata.ConstraintPolicy { return p.RestrictTLSCipherSuites })
	if ciphers == nil {
		return gemara.NeedsReview, "The plugin could not tell which cipher suites constraints/gcp.restrictTLSCipherSuites allows. Confirm that it allows only TLS 1.3 suites", confidence
	}
	if !ciphers.Restricted() {
		return gemara.Failed, "constraints/gcp.restrictTLSCipherSuites allows every cipher suite, so clients can connect with TLS 1.2" + outdatedTlsNote(payload), gemara.High
	}
	if len(ciphers.AllowedValues) == 0 {
		return gemara.NeedsReview, "constraints/gcp.restrictTLSCipherSuites denies these cipher suites and allows all others: " + strings.Join(ciphers.DeniedValues, ", ") + ". Confirm that every TLS 1.2 suite is denied", confidence
	}

	var older []string
	for _, value := range ciphers.AllowedValues {
		if !slices.Contains(tls13Ciphers, trimPrefix(value)) {
			older = append(older, value)
		}
	}
	if len(older) > 0 {
		return gemara.Failed, "constraints/gcp.restrictTLSCipherSuites allows cipher suites for TLS 1.2 or earlier: " + strings.Join(older, ", "), gemara.High
	}
	return gemara.Passed, "constraints/gcp.restrictTLSCipherSuites allows only TLS 1.3 cipher suites", gemara.High
}

// outdatedTlsNote adds whether TLS 1.0 and 1.1 are allowed as well.
func outdatedTlsNote(payload rootdata.Payload) string {
	versions := constraintOf(payload, func(p *rootdata.OrgPolicyData) *rootdata.ConstraintPolicy { return p.RestrictTLSVersion })
	if versions == nil {
		return ""
	}
	denied := map[string]bool{}
	for _, value := range versions.DeniedValues {
		denied[trimPrefix(value)] = true
	}
	if denied["TLS_VERSION_1"] && denied["TLS_VERSION_1_1"] {
		return ". constraints/gcp.restrictTLSVersion denies TLS 1.0 and 1.1"
	}
	return ". constraints/gcp.restrictTLSVersion does not deny both TLS 1.0 and 1.1 either"
}

// SshNotOffered reports that the SSH requirement does not apply.
func SshNotOffered(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.NotApplicable, "Cloud Storage has no SSH or SFTP endpoint, so no port is exposed for SSH", gemara.High
}

// IanaPortAssignmentsReview covers the ports of the Cloud Storage endpoints.
func IanaPortAssignmentsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Google runs the Cloud Storage endpoints, and a bucket has no port settings. Confirm that any load balancer or proxy in front of the bucket uses the ports assigned to its protocols")
}

// MutualTlsReview covers client certificates.
func MutualTlsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "A bucket has no setting that requires client certificates. Confirm whether certificate-based access or a proxy in front of the bucket requires them")
}

// --- Core CN02 and CN11: Encryption at Rest and Keys ---

// EncryptedAtRest reports that stored data is encrypted, which cannot be turned
// off.
func EncryptedAtRest(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.Passed, "Cloud Storage always encrypts stored data with AES-256. New objects use " + defaultKey(payload) + " by default", gemara.High
}

func defaultKey(payload rootdata.Payload) string {
	if payload.Encryption == nil {
		return "Google-managed keys"
	}
	return "the customer-managed key " + payload.Encryption.DefaultKMSKeyName
}

// KeyAlgorithmCurrent reports the algorithm of the keys.
func KeyAlgorithmCurrent(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Encryption == nil {
		return gemara.Passed, "Google-managed keys use AES-256", gemara.High
	}
	// The key's name does not say whether an external key manager holds it.
	return gemara.Passed, "Cloud Storage accepts only symmetric customer-managed keys, which are AES-256 keys in Cloud KMS", gemara.Medium
}

// CustomerManagedKeyUsed verifies that the bucket has a default CMEK.
func CustomerManagedKeyUsed(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Encryption == nil {
		return gemara.Failed, "The bucket has no default customer-managed key, so new objects are encrypted with Google-managed keys", gemara.High
	}
	// Writers can choose another key, and older objects keep the key they had.
	return gemara.Passed, "New objects are encrypted with " + defaultKey(payload) + " by default. The plugin checked only the default key, not the keys of existing objects or whether a request can use another key", gemara.Medium
}

// KeyRotationReview covers the age of the active key version.
func KeyRotationReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	if payload.Encryption == nil {
		return manualReview(payloadData, "The bucket uses Google-managed keys. Google rotates them, and the bucket does not show when. Confirm that the organization accepts this, or set a customer-managed key with a rotation period")
	}
	return manualReview(payloadData, "The plugin does not read Cloud KMS. Confirm that the primary version of "+payload.Encryption.DefaultKMSKeyName+" is rotated within the required period")
}

// KeyAccessReview covers who can use the key.
func KeyAccessReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	if payload.Encryption == nil {
		return manualReview(payloadData, "The bucket uses Google-managed keys, so the organization does not control who can use them. Confirm that the organization accepts this")
	}
	return manualReview(payloadData, "The plugin does not read Cloud KMS. Confirm that only the Cloud Storage service agent and approved identities have roles on "+payload.Encryption.DefaultKMSKeyName)
}

// --- Core CN03 and CN05: Authentication and Authorization ---

// MfaForConsoleReview covers MFA for people who use the Google Cloud console.
func MfaForConsoleReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "MFA for the Google Cloud console is set in Cloud Identity, Google Workspace or an external identity provider, which the plugin does not read. Confirm that it is required for everyone with access to this project")
}

// AnonymousReadRefused verifies that requests without a credential cannot read
// the bucket or its objects.
func AnonymousReadRefused(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return publicGrantsRefused(payloadData, func(rootdata.PublicACLGrant) bool { return true })
}

// AnonymousModificationRefused is AnonymousReadRefused for changes.
func AnonymousModificationRefused(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return publicGrantsRefused(payloadData, func(grant rootdata.PublicACLGrant) bool { return grant.Role != "READER" })
}

// AnonymousListingRefused is AnonymousReadRefused for listing objects, which
// only the bucket's own ACL can allow.
func AnonymousListingRefused(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return publicGrantsRefused(payloadData, func(grant rootdata.PublicACLGrant) bool { return !grant.DefaultObject })
}

// publicGrantsRefused passes when public access prevention applies, and fails
// when it does not and an ACL entry the caller cares about is public.
func publicGrantsRefused(payloadData any, relevant func(rootdata.PublicACLGrant) bool) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	state, source := publicAccessPrevention(payload)
	if state == constraintEnforced {
		return gemara.Passed, "Public access prevention is enforced " + source + ", so Cloud Storage refuses requests from anyone without a role or a signed URL", gemara.High
	}

	var public []string
	if payload.PublicAccess != nil {
		for _, grant := range payload.PublicAccess.PublicACLGrants {
			if !relevant(grant) {
				continue
			}
			target := "the bucket"
			if grant.DefaultObject {
				target = "new objects"
			}
			public = append(public, fmt.Sprintf("%s as %s on %s", grant.Entity, grant.Role, target))
		}
	}
	prevention := "Public access prevention is not enforced"
	if state == constraintUnknown {
		prevention = "The plugin could not tell whether public access prevention is enforced"
	}
	switch {
	case len(public) == 0:
		return gemara.NeedsReview, prevention + ". The plugin does not read the bucket's IAM policy. Confirm that the policy gives no role to allUsers or allAuthenticatedUsers", confidence
	case state == constraintUnknown:
		return gemara.NeedsReview, prevention + ", and ACLs grant public access: " + strings.Join(public, ", ") + ". Confirm that constraints/storage.publicAccessPrevention overrides them, or remove them", confidence
	}
	return gemara.Failed, prevention + ", and ACLs grant public access: " + strings.Join(public, ", "), gemara.High
}

// CrossTenantAccessReview covers identities from other organizations.
func CrossTenantAccessReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read the bucket's IAM policy. Confirm that identities from other organizations have a role only if they are approved, for example with constraints/iam.allowedPolicyMemberDomains")
}

// ExistenceHiddenReview covers what a refused request reveals.
func ExistenceHiddenReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Bucket names are global, and the Cloud Storage endpoint answers requests from the internet, so a refused request can show that the bucket exists. Confirm that the organization accepts this")
}

// RequestOriginReview covers limits on where requests may come from.
func RequestOriginReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read network limits. Confirm that a VPC Service Controls perimeter or the bucket's IP filter refuses requests from outside the trust perimeter")
}

// --- Core CN04, CN07, CN09 and CN16: Logging and Alerts ---

// AdminActivityLogged reports that configuration changes are logged.
func AdminActivityLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.Passed, "Admin Activity audit logs record each configuration change with its caller, time and result. They cannot be turned off", gemara.High
}

// DataChangesLogged covers log entries for changes to objects.
func DataChangesLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return dataAccessLogReview(payloadData, "object changes", "DATA_WRITE")
}

// DataReadsLogged covers log entries for reads of objects.
func DataReadsLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return dataAccessLogReview(payloadData, "object reads", "DATA_READ")
}

// EnumerationLogged covers log entries for listing and probing, which are reads.
func EnumerationLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return dataAccessLogReview(payloadData, "listing and failed reads", "DATA_READ")
}

func dataAccessLogReview(payloadData any, operations, logType string) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	return manualReview(payloadData, fmt.Sprintf("Cloud Audit Logs record %s only when Data Access logs (%s) are enabled for Cloud Storage. They are off by default, and the plugin does not read that setting. Confirm that they are enabled. %s", operations, logType, usageLogState(payload)))
}

// EnumerationAlertsReview covers detection of enumeration.
func EnumerationAlertsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read Security Command Center or Cloud Monitoring. Confirm that one of them sends an alert when someone enumerates the bucket")
}

// LogsKeptElsewhere fails when the bucket stores its own usage logs. It never
// passes, because a log sink could still export audit logs to the bucket.
func LogsKeptElsewhere(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Logging == nil || !payload.Logging.Enabled {
		return gemara.NeedsReview, "Usage logs are off for this bucket, and audit logs go to Cloud Logging. Confirm that no log sink writes this bucket's audit logs to the bucket itself", confidence
	}
	if payload.Logging.LogBucket == payload.BucketName {
		return gemara.Failed, "The bucket stores its own usage logs, so whoever can read or delete its objects can do the same to the logs", gemara.High
	}
	return gemara.NeedsReview, "Usage logs go to another bucket, " + payload.Logging.LogBucket + ", and audit logs go to Cloud Logging. Confirm that no log sink writes this bucket's audit logs to the bucket itself", confidence
}

// LogSettingChangeReview covers turning logs off or sending them elsewhere.
func LogSettingChangeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Admin Activity audit logs cannot be turned off, but Data Access logs, usage logs and log sinks can be changed while the bucket stays in use. Confirm that only approved identities can change them")
}

// ChangeAlertsReview covers alerts on changes to protective settings.
func ChangeAlertsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Admin Activity audit logs record these changes, but the plugin does not read alerting policies or log sinks. Confirm that one of them sends these changes to a monitored channel")
}

// --- Core CN06 and CN10: Locations ---

// regionGroup matches a value group that holds one region and its zones.
var regionGroup = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+-locations$`)

// continentGroups lists the value groups that hold exactly the regions whose
// names start with one of the prefixes. asia-locations is missing because it
// leaves out asia-southeast3, and eu-locations because it leaves out London and
// Zurich.
var continentGroups = map[string][]string{
	"us-locations":           {"us-"},
	"northamerica-locations": {"northamerica-", "us-"},
	"southamerica-locations": {"southamerica-"},
	"europe-locations":       {"europe-"},
	"australia-locations":    {"australia-"},
}

// matchLocation reports whether a gcp.resourceLocations value covers a
// location. It is not known when that depends on a group the plugin does not
// resolve.
func matchLocation(value, location string) (match, known bool) {
	value, location = trimPrefix(strings.ToLower(value)), strings.ToLower(location)
	if value == location || value == location+"-locations" {
		return true, true
	}
	if !strings.HasSuffix(value, "-locations") || regionGroup.MatchString(value) {
		return false, true
	}
	prefixes, listed := continentGroups[value]
	if !listed || !strings.Contains(location, "-") {
		return false, false
	}
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(location, prefix) }), true
}

// covers reports whether any of the values covers the location.
func covers(values []string, location string) (match, known bool) {
	known = true
	for _, value := range values {
		valueMatch, valueKnown := matchLocation(value, location)
		if valueMatch {
			return true, true
		}
		known = known && valueKnown
	}
	return false, known
}

// LocationApproved compares the bucket's location with gcp.resourceLocations.
// The constraint applies only to new resources, so an older bucket can be
// outside it. Objects are stored in the bucket's location.
func LocationApproved(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Location == "" {
		return gemara.Unknown, "Bucket location not available", confidence
	}

	// A configurable dual-region names its two regions separately.
	locations := payload.DataLocations
	if len(locations) == 0 {
		locations = []string{payload.Location}
	}
	where := "The bucket is in " + strings.Join(locations, " and ")

	policy := constraintOf(payload, func(p *rootdata.OrgPolicyData) *rootdata.ConstraintPolicy { return p.ResourceLocations })
	if policy == nil {
		return gemara.NeedsReview, where + ". The plugin could not tell which locations constraints/gcp.resourceLocations allows. Confirm that this one is approved", confidence
	}
	if !policy.Restricted() {
		return gemara.Failed, where + ", and constraints/gcp.resourceLocations does not limit locations", gemara.High
	}

	approved := true
	for _, location := range locations {
		denied, deniedKnown := covers(policy.DeniedValues, location)
		allowed, allowedKnown := covers(policy.AllowedValues, location)
		if denied || policy.DenyAll || (len(policy.AllowedValues) > 0 && !allowed && allowedKnown) {
			return gemara.Failed, where + ", and constraints/gcp.resourceLocations does not allow " + location, gemara.High
		}
		approved = approved && allowed && deniedKnown
	}
	if !approved && len(policy.AllowedValues) == 0 {
		return gemara.NeedsReview, where + ". constraints/gcp.resourceLocations allows every location except " + strings.Join(policy.DeniedValues, ", ") + ". Confirm that the bucket's location is approved", confidence
	}
	if !approved {
		return gemara.NeedsReview, where + ". constraints/gcp.resourceLocations allows [" + strings.Join(policy.AllowedValues, ", ") + "] and denies [" + strings.Join(policy.DeniedValues, ", ") + "]. Confirm that this covers the bucket's location", confidence
	}
	return gemara.Passed, where + ", which constraints/gcp.resourceLocations allows", gemara.High
}

// ReplicationDestinationsReview covers where copies of the data go. A dual-region
// or multi-region bucket replicates within its own location, so that has to be
// approved. Cross-bucket replication can copy objects out of any bucket.
func ReplicationDestinationsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	message = "The bucket does not replicate to another region by itself"
	if payload.LocationType == "dual-region" || payload.LocationType == "multi-region" {
		result, message, confidence = LocationApproved(payloadData)
		if result != gemara.Passed {
			return result, message, confidence
		}
	}
	return manualReview(payloadData, message+". The plugin does not read Storage Transfer Service jobs. Confirm that cross-bucket replication copies objects only to approved buckets")
}

// --- Core CN08 and CN14: Replication and Backups ---

// DataStoredInSeveralZones verifies that the bucket's location type keeps data
// in more than one data center.
func DataStoredInSeveralZones(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	switch payload.LocationType {
	case "region":
		return gemara.Passed, "The bucket is regional, so its data is stored in at least two zones of " + payload.Location, gemara.High
	case "dual-region", "multi-region":
		return gemara.Passed, "The bucket is " + payload.LocationType + ", so its data is stored in at least two places that are 100 miles or more apart. New objects are copied asynchronously", gemara.High
	case "zone":
		return gemara.Failed, "The bucket is zonal, so its data is stored in one zone only", gemara.High
	}
	return gemara.NeedsReview, fmt.Sprintf("The plugin does not know the location type %q. Confirm that data is stored in more than one zone", payload.LocationType), confidence
}

// ReplicationStatusReview covers reports on the state of the copies.
func ReplicationStatusReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	switch payload.LocationType {
	case "dual-region", "multi-region":
		return manualReview(payloadData, "The bucket is "+payload.LocationType+", and its settings show where data is stored but not whether new objects have been copied. Confirm that Cloud Monitoring tracks the replication of this bucket")
	}
	return manualReview(payloadData, "The bucket's settings show no second region. The plugin does not read Storage Transfer Service jobs. Confirm that the status of any cross-bucket replication is tracked")
}

// BackupImmutabilityReview covers protection of backups for 30 days.
func BackupImmutabilityReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	message = "The plugin does not know where backups of this bucket are kept. Confirm that they cannot be changed or deleted for 30 days"
	switch {
	case payload.Retention == nil:
		message += ". If this bucket itself holds backups, it has no retention policy"
	case payload.Retention.IsLocked:
		message += ". If this bucket itself holds backups, its retention policy is locked at " + retentionPeriod(payload.Retention)
	default:
		message += ". If this bucket itself holds backups, its retention policy of " + retentionPeriod(payload.Retention) + " is not locked"
	}
	return manualReview(payloadData, message)
}

// RecentBackupReview covers the age of the latest backup.
func RecentBackupReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Versioning and soft delete keep old data in the same bucket and are not a backup, and the plugin does not know of any other copies. Confirm that the latest backup is recent enough")
}
