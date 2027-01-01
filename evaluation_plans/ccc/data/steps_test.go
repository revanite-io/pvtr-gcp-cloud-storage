package data

import (
	"testing"

	"github.com/gemaraproj/go-gemara"

	d "github.com/revanite-io/pvtr-gcp-cloud-storage/data"
)

// cmekPayloadWithPolicy builds a CMEK-enabled payload with the given
// effective restrictCmekCryptoKeyProjects constraint.
func cmekPayloadWithPolicy(constraint *d.ConstraintPolicy) d.Payload {
	return d.Payload{
		Encryption: &d.EncryptionData{
			DefaultKMSKeyName: "projects/p/locations/l/keyRings/kr/cryptoKeys/k",
		},
		OrgPolicy: &d.OrgPolicyData{
			RestrictCmekCryptoKeyProjects: constraint,
		},
	}
}

// --- PreventUntrustedKmsKeysForBucketRead ---

func TestPreventUntrustedKmsKeysForBucketRead(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "CMEK configured, org policy unavailable returns NeedsReview",
			payload: d.Payload{
				Encryption: &d.EncryptionData{
					DefaultKMSKeyName: "projects/p/locations/l/keyRings/kr/cryptoKeys/k",
				},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "CMEK with restricting org policy returns Passed",
			payload:    cmekPayloadWithPolicy(&d.ConstraintPolicy{AllowedValues: []string{"under:projects/trusted"}}),
			wantResult: gemara.Passed,
		},
		{
			name:       "CMEK with deny-all org policy returns Passed",
			payload:    cmekPayloadWithPolicy(&d.ConstraintPolicy{DenyAll: true}),
			wantResult: gemara.Passed,
		},
		{
			name:       "CMEK with unrestricted org policy returns Failed",
			payload:    cmekPayloadWithPolicy(&d.ConstraintPolicy{AllowAll: true}),
			wantResult: gemara.Failed,
		},
		{
			name:       "no CMEK returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := PreventUntrustedKmsKeysForBucketRead(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- PreventUntrustedKmsKeysForBucketWrite ---

func TestPreventUntrustedKmsKeysForBucketWrite(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "CMEK configured, org policy unavailable returns NeedsReview",
			payload: d.Payload{
				Encryption: &d.EncryptionData{
					DefaultKMSKeyName: "projects/p/locations/l/keyRings/kr/cryptoKeys/k",
				},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "CMEK with restricting org policy returns Passed",
			payload:    cmekPayloadWithPolicy(&d.ConstraintPolicy{AllowedValues: []string{"under:projects/trusted"}}),
			wantResult: gemara.Passed,
		},
		{
			name:       "CMEK with unrestricted org policy returns Failed",
			payload:    cmekPayloadWithPolicy(&d.ConstraintPolicy{AllowAll: true}),
			wantResult: gemara.Failed,
		},
		{
			name:       "no CMEK returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := PreventUntrustedKmsKeysForBucketWrite(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- UniformBucketLevelAccessEnabled ---

func TestUniformBucketLevelAccessEnabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "enabled returns Passed",
			payload: d.Payload{
				UniformAccess: &d.UniformAccessData{Enabled: true},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "disabled returns Failed",
			payload: d.Payload{
				UniformAccess: &d.UniformAccessData{Enabled: false},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "nil UniformAccess returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := UniformBucketLevelAccessEnabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- BucketDeletionRecoverable ---

func TestBucketDeletionRecoverable(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "versioning + retention returns Passed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: true},
				Retention:  &d.RetentionData{RetentionPeriodSeconds: 86400, IsLocked: true},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning + soft delete returns Passed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: true},
				SoftDelete: &d.SoftDeleteData{RetentionDurationSeconds: 604800},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning + both returns Passed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: true},
				Retention:  &d.RetentionData{RetentionPeriodSeconds: 86400},
				SoftDelete: &d.SoftDeleteData{RetentionDurationSeconds: 604800},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning only returns Failed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: true},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "no versioning returns Failed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 86400},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "empty payload returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := BucketDeletionRecoverable(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- RetentionPolicyLocked ---

func TestRetentionPolicyLocked(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "locked returns Passed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 86400, IsLocked: true},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "not locked returns Failed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 86400, IsLocked: false},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "no period returns Failed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 0},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "no policy returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
		{
			name:       "no policy with object retention enabled returns NeedsReview",
			payload:    d.Payload{ObjectRetentionEnabled: true},
			wantResult: gemara.NeedsReview,
		},
		{
			name: "not locked with object retention enabled returns Failed",
			payload: d.Payload{
				Retention:              &d.RetentionData{RetentionPeriodSeconds: 86400, IsLocked: false},
				ObjectRetentionEnabled: true,
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "malformed payload returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := RetentionPolicyLocked(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- DefaultRetentionConfigured ---

func TestDefaultRetentionConfigured(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "configured with period returns Passed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 86400},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "no period returns Failed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 0},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "nil Retention returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := DefaultRetentionConfigured(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- DeletionPreventedByRetention ---

func TestDeletionPreventedByRetention(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "locked retention returns Passed",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 86400, IsLocked: true},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "unlocked retention returns NeedsReview",
			payload: d.Payload{
				Retention: &d.RetentionData{RetentionPeriodSeconds: 86400, IsLocked: false},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "no retention returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := DeletionPreventedByRetention(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- VersioningEnabled ---

func TestVersioningEnabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "enabled returns Passed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: true},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "disabled returns Failed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: false},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "nil Versioning returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := VersioningEnabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- NewVersionOnModification ---

func TestNewVersionOnModification(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "versioning enabled returns NeedsReview",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: true},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name: "versioning disabled returns Failed",
			payload: d.Payload{
				Versioning: &d.VersioningData{Enabled: false},
			},
			wantResult: gemara.Failed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := NewVersionOnModification(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- MfaDeleteSupported ---

func TestMfaDeleteSubstitutesEnabled(t *testing.T) {
	softDelete := &d.SoftDeleteData{RetentionDurationSeconds: 604800}
	versioning := &d.VersioningData{Enabled: true}
	runStepCases(t, MfaDeleteSubstitutesEnabled, []stepCase{
		{"both enabled", d.Payload{SoftDelete: softDelete, Versioning: versioning}, gemara.NeedsReview, "is enabled"},
		{"versioning off", d.Payload{SoftDelete: softDelete, Versioning: &d.VersioningData{}}, gemara.Failed, "Not enabled: object versioning"},
		{"soft delete off", d.Payload{Versioning: versioning}, gemara.Failed, "Not enabled: soft delete"},
		{"neither", d.Payload{}, gemara.Failed, "Not enabled: soft delete, object versioning"},
	})
}

// --- MfaDeleteEnforced ---

func TestMfaDeleteEnforced(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "valid payload returns NeedsReview",
			payload:    d.Payload{},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := MfaDeleteEnforced(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- MfaDeletionLogged ---

func TestMfaDeletionLogged(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "valid payload returns NeedsReview",
			payload:    d.Payload{},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := MfaDeletionLogged(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// versionedPayload builds a versioning-enabled payload with the given
// object-version sample.
func versionedPayload(sample *d.ObjectVersionsData) d.Payload {
	return d.Payload{
		Versioning:     &d.VersioningData{Enabled: true},
		ObjectVersions: sample,
	}
}

func TestNewVersionOnModification_Evidence(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "modified object with history returns Passed",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 3, NoncurrentCount: 1, ModifiedWithHistory: 1}),
			wantResult: gemara.Passed,
		},
		{
			name:       "no noncurrent generations returns NeedsReview",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 2}),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "only deletion history returns NeedsReview",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 2, NoncurrentCount: 1, DeletedRetained: 1}),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "no sample data returns NeedsReview",
			payload:    versionedPayload(nil),
			wantResult: gemara.NeedsReview,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := NewVersionOnModification(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

func TestPreviousVersionsRecoverable_Evidence(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "noncurrent generations present returns Passed",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 2, NoncurrentCount: 2}),
			wantResult: gemara.Passed,
		},
		{
			name:       "no noncurrent generations returns NeedsReview",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 2}),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "no sample data returns NeedsReview",
			payload:    versionedPayload(nil),
			wantResult: gemara.NeedsReview,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := PreviousVersionsRecoverable(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

func TestVersionsRetainedOnDeletion_Evidence(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "deleted object retained returns Passed",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 2, NoncurrentCount: 1, DeletedRetained: 1}),
			wantResult: gemara.Passed,
		},
		{
			name:       "only modification history returns NeedsReview",
			payload:    versionedPayload(&d.ObjectVersionsData{SampledCount: 2, NoncurrentCount: 1, ModifiedWithHistory: 1}),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "no sample data returns NeedsReview",
			payload:    versionedPayload(nil),
			wantResult: gemara.NeedsReview,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := VersionsRetainedOnDeletion(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- ObjStor CN08 to CN15 ---

func TestPublicAccessPrevented(t *testing.T) {
	runStepCases(t, PublicAccessPrevented, []stepCase{
		{"enforced on the bucket", d.Payload{PublicAccess: &d.PublicAccessData{PreventionEnforced: true}}, gemara.Passed, "on the bucket"},
		{"enforced by org policy", publicPayload(&d.ConstraintPolicy{Enforced: true}), gemara.Passed, "by constraints/storage.publicAccessPrevention"},
		{"not enforced", publicPayload(&d.ConstraintPolicy{AllowAll: true}), gemara.Failed, "not enforced on the bucket or by"},
		{"org policy unavailable", d.Payload{PublicAccess: &d.PublicAccessData{}}, gemara.NeedsReview, "could not tell"},
		{"org policy depends on tags", publicPayload(&d.ConstraintPolicy{Enforced: true, Conditional: true}), gemara.NeedsReview, "could not tell"},
	})
}

func TestPublicAccessPreventionCannotBeDisabled(t *testing.T) {
	onBucket := publicPayload(&d.ConstraintPolicy{})
	onBucket.PublicAccess.PreventionEnforced = true
	runStepCases(t, PublicAccessPreventionCannotBeDisabled, []stepCase{
		{"enforced by org policy", publicPayload(&d.ConstraintPolicy{Enforced: true}), gemara.Passed, "whatever the bucket's own setting"},
		{"enforced on the bucket only", onBucket, gemara.Failed, "can turn public access prevention off"},
		{"org policy unavailable", d.Payload{}, gemara.NeedsReview, "could not tell"},
	})
	runStepCases(t, PublicAccessPreventionChangeApproved, []stepCase{
		{"enforced by org policy", publicPayload(&d.ConstraintPolicy{Enforced: true}), gemara.Passed, ""},
		{"enforced on the bucket only", onBucket, gemara.NeedsReview, "needs approval"},
	})
}

func TestStorageClassTransitions(t *testing.T) {
	moving := d.Payload{Lifecycle: &d.LifecycleData{TransitionClasses: []string{"NEARLINE", "COLDLINE"}}}
	runStepCases(t, TransitionClassesReview, []stepCase{
		{"no transitions", d.Payload{Lifecycle: &d.LifecycleData{}}, gemara.NotApplicable, ""},
		{"transitions are listed", moving, gemara.NeedsReview, "NEARLINE, COLDLINE"},
		{"no data", d.Payload{}, gemara.Unknown, ""},
	})
	runStepCases(t, ClassTransitionsLogged, []stepCase{
		{"manual changes only", d.Payload{Lifecycle: &d.LifecycleData{}}, gemara.NeedsReview, "DATA_WRITE"},
		{"lifecycle changes", moving, gemara.NeedsReview, "Usage logs are off"},
	})
}

func TestNoncurrentVersionsExpire(t *testing.T) {
	with := func(versioning bool, lifecycle d.LifecycleData) d.Payload {
		return d.Payload{Versioning: &d.VersioningData{Enabled: versioning}, Lifecycle: &lifecycle}
	}
	runStepCases(t, NoncurrentVersionsExpire, []stepCase{
		{"expiry rule", with(true, d.LifecycleData{NoncurrentExpiryDays: 30}), gemara.Passed, "30 day(s)"},
		{"expiry rule next to a narrower one", with(true, d.LifecycleData{NoncurrentExpiryDays: 30, OtherNoncurrentDeleteRules: 1}), gemara.Passed, ""},
		{"only narrower rules", with(true, d.LifecycleData{OtherNoncurrentDeleteRules: 2}), gemara.NeedsReview, "2 lifecycle rule(s)"},
		{"no rule", with(true, d.LifecycleData{}), gemara.Failed, "kept forever"},
		{"versioning off", with(false, d.LifecycleData{}), gemara.NotApplicable, ""},
		{"no data", d.Payload{}, gemara.Unknown, ""},
	})
}

func TestCorsOrigins(t *testing.T) {
	listed := d.Payload{CORSOrigins: []string{"https://a.example", "https://b.example"}}
	wildcard := d.Payload{CORSOrigins: []string{"https://a.example", "*"}}
	runStepCases(t, CorsWildcardOriginAbsent, []stepCase{
		{"no rules", d.Payload{}, gemara.NotApplicable, ""},
		{"wildcard", wildcard, gemara.Failed, "(*)"},
		{"listed origins", listed, gemara.Passed, "https://a.example, https://b.example"},
	})
	runStepCases(t, CorsOriginsReview, []stepCase{
		{"no rules", d.Payload{}, gemara.NotApplicable, ""},
		{"wildcard", wildcard, gemara.Failed, ""},
		{"listed origins", listed, gemara.NeedsReview, "allowlist"},
	})
}

func TestRetentionLockPeriodReview(t *testing.T) {
	runStepCases(t, RetentionLockPeriodReview, []stepCase{
		{"no lock", d.Payload{Retention: &d.RetentionData{RetentionPeriodSeconds: 86400}}, gemara.NotApplicable, ""},
		{"locked", d.Payload{Retention: &d.RetentionData{RetentionPeriodSeconds: 90 * 86400, IsLocked: true}}, gemara.NeedsReview, "90.0 day(s)"},
		{"object retention", d.Payload{ObjectRetentionEnabled: true}, gemara.NeedsReview, "their own locked retention"},
	})
}
