package data

import (
	"strings"
	"testing"

	"github.com/gemaraproj/go-gemara"

	d "github.com/revanite-io/pvtr-gcp-cloud-storage/data"
)

type stepCase struct {
	name        string
	payload     d.Payload
	wantResult  gemara.Result
	wantMessage string // part of the message
}

// runStepCases runs the cases, and checks that the step reports Unknown for a
// malformed payload.
func runStepCases(t *testing.T, step gemara.AssessmentStep, cases []stepCase) {
	t.Helper()
	if result, _, _ := step("not a payload"); result != gemara.Unknown {
		t.Errorf("malformed payload: got %v, want Unknown", result)
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			result, message, _ := step(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v (%s)", result, tt.wantResult, message)
			}
			if !strings.Contains(message, tt.wantMessage) {
				t.Errorf("message %q does not contain %q", message, tt.wantMessage)
			}
		})
	}
}

func publicPayload(constraint *d.ConstraintPolicy, grants ...d.PublicACLGrant) d.Payload {
	return d.Payload{
		PublicAccess: &d.PublicAccessData{PublicACLGrants: grants},
		OrgPolicy:    &d.OrgPolicyData{PublicAccessPrevention: constraint},
	}
}

func TestUnencryptedHttpBlocked(t *testing.T) {
	with := func(policy *d.ConstraintPolicy) d.Payload {
		return d.Payload{OrgPolicy: &d.OrgPolicyData{SecureHTTPTransport: policy}}
	}
	runStepCases(t, UnencryptedHttpBlocked, []stepCase{
		{"enforced", with(&d.ConstraintPolicy{Enforced: true}), gemara.Passed, ""},
		{"default", with(&d.ConstraintPolicy{AllowAll: true}), gemara.Failed, "accepts unencrypted HTTP"},
		{"depends on tags", with(&d.ConstraintPolicy{Enforced: true, Conditional: true}), gemara.NeedsReview, ""},
		{"this constraint unavailable", with(nil), gemara.NeedsReview, ""},
		{"org policy unavailable", d.Payload{}, gemara.NeedsReview, ""},
	})
}

func TestOnlyTls13Allowed(t *testing.T) {
	with := func(ciphers, versions *d.ConstraintPolicy) d.Payload {
		return d.Payload{OrgPolicy: &d.OrgPolicyData{RestrictTLSCipherSuites: ciphers, RestrictTLSVersion: versions}}
	}
	allow := func(values ...string) *d.ConstraintPolicy { return &d.ConstraintPolicy{AllowedValues: values} }
	open := &d.ConstraintPolicy{AllowAll: true}
	runStepCases(t, OnlyTls13Allowed, []stepCase{
		{"only TLS 1.3 suites", with(allow("is:TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "is:TLS_CHACHA20_POLY1305_SHA256"), nil), gemara.Passed, ""},
		{"a TLS 1.2 suite", with(allow("TLS_AES_256_GCM_SHA384", "is:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), nil), gemara.Failed, "earlier: is:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
		{"a group with TLS 1.2 suites", with(allow("in:CNSA-2.0-recommended-ciphers"), nil), gemara.Failed, "in:CNSA-2.0-recommended-ciphers"},
		{"a deny list", with(&d.ConstraintPolicy{DeniedValues: []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}}, nil), gemara.NeedsReview, "TLS_RSA_WITH_AES_128_CBC_SHA"},
		{"unrestricted", with(open, nil), gemara.Failed, "connect with TLS 1.2"},
		{"unrestricted, old versions denied", with(open, &d.ConstraintPolicy{DeniedValues: []string{"TLS_VERSION_1", "is:TLS_VERSION_1_1"}}), gemara.Failed, "denies TLS 1.0 and 1.1"},
		{"unrestricted, TLS 1.1 not denied", with(open, &d.ConstraintPolicy{DeniedValues: []string{"TLS_VERSION_1"}}), gemara.Failed, "does not deny both"},
		{"org policy unavailable", d.Payload{}, gemara.NeedsReview, ""},
	})
}

func TestAnonymousRequestsRefused(t *testing.T) {
	off := &d.ConstraintPolicy{AllowAll: true}
	bucketReader := d.PublicACLGrant{Entity: "allUsers", Role: "READER"}
	bucketWriter := d.PublicACLGrant{Entity: "allAuthenticatedUsers", Role: "WRITER"}
	objectReader := d.PublicACLGrant{Entity: "allUsers", Role: "READER", DefaultObject: true}

	runStepCases(t, AnonymousReadRefused, []stepCase{
		{"prevention enforced", publicPayload(&d.ConstraintPolicy{Enforced: true}, bucketReader), gemara.Passed, ""},
		{"public object ACL", publicPayload(off, objectReader), gemara.Failed, "allUsers as READER on new objects"},
		{"public ACL, org policy unavailable", publicPayload(nil, bucketReader), gemara.NeedsReview, "allUsers as READER on the bucket"},
		{"no public ACL", publicPayload(off), gemara.NeedsReview, "does not read the bucket's IAM policy"},
		{"no data", d.Payload{}, gemara.NeedsReview, ""},
	})
	runStepCases(t, AnonymousModificationRefused, []stepCase{
		{"public reads only", publicPayload(off, bucketReader, objectReader), gemara.NeedsReview, ""},
		{"public writes", publicPayload(off, bucketReader, bucketWriter), gemara.Failed, "allAuthenticatedUsers as WRITER on the bucket"},
	})
	runStepCases(t, AnonymousListingRefused, []stepCase{
		{"public objects do not allow listing", publicPayload(off, objectReader), gemara.NeedsReview, ""},
		{"public bucket ACL", publicPayload(off, bucketReader), gemara.Failed, ""},
	})
}

func TestLocationApproved(t *testing.T) {
	with := func(location string, policy d.ConstraintPolicy) d.Payload {
		return d.Payload{Location: location, OrgPolicy: &d.OrgPolicyData{ResourceLocations: &policy}}
	}
	allow := func(values ...string) d.ConstraintPolicy { return d.ConstraintPolicy{AllowedValues: values} }
	deny := func(values ...string) d.ConstraintPolicy { return d.ConstraintPolicy{DeniedValues: values} }
	dualRegion := with("US", allow("in:us-east1-locations", "us-west1"))
	dualRegion.DataLocations = []string{"US-EAST1", "US-WEST1"}
	halfOutside := with("US", allow("in:us-east1-locations"))
	halfOutside.DataLocations = dualRegion.DataLocations

	runStepCases(t, LocationApproved, []stepCase{
		{"region by name", with("US-EAST1", allow("us-east1")), gemara.Passed, ""},
		{"region by its group", with("US-EAST1", allow("in:us-east1-locations")), gemara.Passed, ""},
		{"region by country group", with("US-EAST1", allow("in:us-locations")), gemara.Passed, ""},
		{"region by continent group", with("US-EAST1", allow("in:northamerica-locations")), gemara.Passed, ""},
		{"multi-region by its group", with("EU", allow("in:eu-locations")), gemara.Passed, ""},
		{"dual-region, both allowed", dualRegion, gemara.Passed, "US-EAST1 and US-WEST1"},
		{"dual-region, one not allowed", halfOutside, gemara.Failed, "does not allow US-WEST1"},
		{"another region", with("EUROPE-WEST1", allow("in:us-locations", "in:asia-east1-locations")), gemara.Failed, "does not allow EUROPE-WEST1"},
		{"a longer region name", with("EUROPE-WEST12", allow("in:europe-west1-locations")), gemara.Failed, ""},
		{"a group the plugin does not resolve", with("ASIA-SOUTHEAST3", allow("in:asia-locations")), gemara.NeedsReview, "in:asia-locations"},
		{"multi-region in an unresolved group", with("EU", allow("in:europe-locations")), gemara.NeedsReview, ""},
		{"denied", with("US-EAST1", deny("in:us-locations")), gemara.Failed, ""},
		{"deny list without it", with("US-EAST1", deny("in:europe-locations")), gemara.NeedsReview, "every location except in:europe-locations"},
		{"all denied", with("US-EAST1", d.ConstraintPolicy{DenyAll: true}), gemara.Failed, ""},
		{"unrestricted", with("US-EAST1", d.ConstraintPolicy{AllowAll: true}), gemara.Failed, "does not limit locations"},
		{"org policy unavailable", d.Payload{Location: "US-EAST1"}, gemara.NeedsReview, ""},
		{"no location", d.Payload{}, gemara.Unknown, ""},
	})
	multiRegion := with("US", allow("in:us-locations"))
	multiRegion.LocationType = "multi-region"
	outside := with("US", allow("us-west1"))
	outside.LocationType = "multi-region"
	region := with("US-EAST1", d.ConstraintPolicy{AllowAll: true})
	region.LocationType = "region"
	runStepCases(t, ReplicationDestinationsReview, []stepCase{
		{"multi-region, allowed", multiRegion, gemara.NeedsReview, "allows. The plugin does not read Storage Transfer Service"},
		{"multi-region, not allowed", outside, gemara.Failed, "does not allow US"},
		{"region", region, gemara.NeedsReview, "does not replicate to another region by itself"},
	})
}

func TestEncryptionSteps(t *testing.T) {
	cmek := cmekPayloadWithPolicy(nil)
	runStepCases(t, EncryptedAtRest, []stepCase{
		{"Google-managed", d.Payload{}, gemara.Passed, "Google-managed keys"},
		{"CMEK", cmek, gemara.Passed, "cryptoKeys/k"},
	})
	runStepCases(t, KeyAlgorithmCurrent, []stepCase{
		{"Google-managed", d.Payload{}, gemara.Passed, ""},
		{"CMEK", cmek, gemara.Passed, "symmetric"},
	})
	runStepCases(t, CustomerManagedKeyUsed, []stepCase{
		{"Google-managed", d.Payload{}, gemara.Failed, ""},
		{"CMEK", cmek, gemara.Passed, "cryptoKeys/k by default. The plugin checked only the default key"},
	})
	if _, _, confidence := CustomerManagedKeyUsed(cmek); confidence != gemara.Medium {
		t.Errorf("CMEK confidence: got %v, want Medium", confidence)
	}
	runStepCases(t, KeyRotationReview, []stepCase{
		{"Google-managed", d.Payload{}, gemara.NeedsReview, "Google-managed keys"},
		{"CMEK", cmek, gemara.NeedsReview, "cryptoKeys/k"},
	})
	runStepCases(t, KeyAccessReview, []stepCase{
		{"Google-managed", d.Payload{}, gemara.NeedsReview, "Google-managed keys"},
		{"CMEK", cmek, gemara.NeedsReview, "cryptoKeys/k"},
	})
}

func TestLoggingSteps(t *testing.T) {
	with := func(logBucket string) d.Payload {
		return d.Payload{BucketName: "b", Logging: &d.LoggingData{Enabled: true, LogBucket: logBucket}}
	}
	runStepCases(t, LogsKeptElsewhere, []stepCase{
		{"own bucket", with("b"), gemara.Failed, ""},
		{"another bucket", with("logs"), gemara.NeedsReview, "another bucket, logs, and audit logs go to Cloud Logging. Confirm that no log sink"},
		{"off", d.Payload{BucketName: "b"}, gemara.NeedsReview, "log sink"},
	})
	runStepCases(t, DataChangesLogged, []stepCase{
		{"usage logs off", d.Payload{}, gemara.NeedsReview, "Usage logs are off"},
		{"usage logs on", with("logs"), gemara.NeedsReview, "(DATA_WRITE)"},
	})
	runStepCases(t, DataReadsLogged, []stepCase{{"any bucket", d.Payload{}, gemara.NeedsReview, "(DATA_READ)"}})
	runStepCases(t, EnumerationLogged, []stepCase{{"any bucket", d.Payload{}, gemara.NeedsReview, "(DATA_READ)"}})
	runStepCases(t, AdminActivityLogged, []stepCase{{"any bucket", d.Payload{}, gemara.Passed, ""}})
}

func TestReplicationAndBackupSteps(t *testing.T) {
	typed := func(locationType string) d.Payload {
		return d.Payload{Location: "US-EAST1", LocationType: locationType}
	}
	runStepCases(t, DataStoredInSeveralZones, []stepCase{
		{"region", typed("region"), gemara.Passed, "two zones"},
		{"dual-region", typed("dual-region"), gemara.Passed, "100 miles"},
		{"multi-region", typed("multi-region"), gemara.Passed, "100 miles"},
		{"zone", typed("zone"), gemara.Failed, ""},
		{"unknown", typed(""), gemara.NeedsReview, ""},
	})
	runStepCases(t, ReplicationStatusReview, []stepCase{
		{"region", typed("region"), gemara.NeedsReview, "no second region"},
		{"dual-region", typed("dual-region"), gemara.NeedsReview, "Cloud Monitoring"},
	})
	runStepCases(t, BackupImmutabilityReview, []stepCase{
		{"no retention", d.Payload{}, gemara.NeedsReview, "no retention policy"},
		{"unlocked", d.Payload{Retention: &d.RetentionData{RetentionPeriodSeconds: 86400}}, gemara.NeedsReview, "1.0 day(s) is not locked"},
		{"locked", d.Payload{Retention: &d.RetentionData{RetentionPeriodSeconds: 30 * 86400, IsLocked: true}}, gemara.NeedsReview, "locked at 30.0 day(s)"},
	})
}

// TestFixedResults covers the steps whose result does not depend on the
// bucket.
func TestFixedResults(t *testing.T) {
	for name, tt := range map[string]struct {
		step gemara.AssessmentStep
		want gemara.Result
	}{
		"SshNotOffered":                 {SshNotOffered, gemara.NotApplicable},
		"SignedUrlSingleMethod":         {SignedUrlSingleMethod, gemara.Passed},
		"IanaPortAssignmentsReview":     {IanaPortAssignmentsReview, gemara.NeedsReview},
		"MutualTlsReview":               {MutualTlsReview, gemara.NeedsReview},
		"MfaForConsoleReview":           {MfaForConsoleReview, gemara.NeedsReview},
		"CrossTenantAccessReview":       {CrossTenantAccessReview, gemara.NeedsReview},
		"ExistenceHiddenReview":         {ExistenceHiddenReview, gemara.NeedsReview},
		"RequestOriginReview":           {RequestOriginReview, gemara.NeedsReview},
		"EnumerationAlertsReview":       {EnumerationAlertsReview, gemara.NeedsReview},
		"LogSettingChangeReview":        {LogSettingChangeReview, gemara.NeedsReview},
		"ChangeAlertsReview":            {ChangeAlertsReview, gemara.NeedsReview},
		"RecentBackupReview":            {RecentBackupReview, gemara.NeedsReview},
		"SignedUrlExpiryReview":         {SignedUrlExpiryReview, gemara.NeedsReview},
		"SignedUrlScopeReview":          {SignedUrlScopeReview, gemara.NeedsReview},
		"SignedUrlGenerationLogged":     {SignedUrlGenerationLogged, gemara.NeedsReview},
		"SignedUrlGenerationRestricted": {SignedUrlGenerationRestricted, gemara.NeedsReview},
		"ManualClassChangeReview":       {ManualClassChangeReview, gemara.NeedsReview},
		"BucketOwnerReview":             {BucketOwnerReview, gemara.NeedsReview},
	} {
		t.Run(name, func(t *testing.T) {
			runStepCases(t, tt.step, []stepCase{{"any bucket", d.Payload{}, tt.want, ""}})
		})
	}
}
