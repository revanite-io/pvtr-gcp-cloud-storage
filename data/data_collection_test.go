package data

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"cloud.google.com/go/orgpolicy/apiv2/orgpolicypb"
	"cloud.google.com/go/storage"
	"github.com/privateerproj/privateer-sdk/config"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func testConfig(bucketName string) *config.Config {
	return &config.Config{
		Vars: map[string]interface{}{
			"bucketname": bucketName,
		},
	}
}

// --- LoadWithOptions ---

func TestLoadWithOptions_MissingBucketName(t *testing.T) {
	cfg := &config.Config{Vars: map[string]interface{}{}}
	_, err := LoadWithOptions(cfg, allMockOptions()...)
	if err == nil {
		t.Fatal("expected error for missing bucketname")
	}
}

func TestLoadWithOptions_MinimalSuccess(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	payload, ok := result.(Payload)
	if !ok {
		t.Fatalf("expected Payload, got %T", result)
	}

	if payload.BucketName != "my-bucket" {
		t.Errorf("BucketName = %q, want %q", payload.BucketName, "my-bucket")
	}

	if payload.Location != "US" {
		t.Errorf("Location = %q, want %q", payload.Location, "US")
	}
}

func TestLoadWithOptions_AttrsError(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultErr: errors.New("access denied"),
		}),
	}
	_, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err == nil {
		t.Fatal("expected error when attrs fetch fails")
	}
}

func TestLoadWithOptions_FullAttrs(t *testing.T) {
	attrs := newMockAttrs()
	logBucketAttrs := &storage.BucketAttrs{
		Labels: map[string]string{"sensitivity": "high"},
	}

	opts := []Option{
		WithStorageClient(&mockStorageClient{
			attrsResp: map[string]*storage.BucketAttrs{
				"my-bucket":     attrs,
				"my-log-bucket": logBucketAttrs,
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Location != "US-CENTRAL1" {
		t.Errorf("Location = %q, want %q", payload.Location, "US-CENTRAL1")
	}
}

// --- Versioning ---

func TestLoadWithOptions_Versioning(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				VersioningEnabled: true,
				Location:          "US",
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Versioning == nil {
		t.Fatal("Versioning is nil")
	}
	if !payload.Versioning.Enabled {
		t.Error("Versioning.Enabled should be true")
	}
}

func TestLoadWithOptions_VersioningDisabled(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				VersioningEnabled: false,
				Location:          "US",
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Versioning == nil {
		t.Fatal("Versioning is nil")
	}
	if payload.Versioning.Enabled {
		t.Error("Versioning.Enabled should be false")
	}
}

// --- Encryption ---

func TestLoadWithOptions_Encryption(t *testing.T) {
	kmsKey := "projects/my-project/locations/us-central1/keyRings/my-ring/cryptoKeys/my-key"
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				Location: "US",
				Encryption: &storage.BucketEncryption{
					DefaultKMSKeyName: kmsKey,
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Encryption == nil {
		t.Fatal("Encryption is nil")
	}
	if payload.Encryption.DefaultKMSKeyName != kmsKey {
		t.Errorf("DefaultKMSKeyName = %q, want %q", payload.Encryption.DefaultKMSKeyName, kmsKey)
	}
}

func TestLoadWithOptions_EncryptionNoCMEK(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Encryption != nil {
		t.Error("expected nil Encryption when no CMEK configured")
	}
}

// --- Retention ---

func TestLoadWithOptions_Retention(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				Location: "US",
				RetentionPolicy: &storage.RetentionPolicy{
					RetentionPeriod: 86400 * time.Second,
					IsLocked:        true,
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Retention == nil {
		t.Fatal("Retention is nil")
	}
	if payload.Retention.RetentionPeriodSeconds != 86400 {
		t.Errorf("RetentionPeriodSeconds = %d, want 86400", payload.Retention.RetentionPeriodSeconds)
	}
	if !payload.Retention.IsLocked {
		t.Error("IsLocked should be true")
	}
}

func TestLoadWithOptions_RetentionNone(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Retention != nil {
		t.Error("expected nil Retention when no policy configured")
	}
}

// --- SoftDelete ---

func TestLoadWithOptions_SoftDelete(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				Location: "US",
				SoftDeletePolicy: &storage.SoftDeletePolicy{
					RetentionDuration: 7 * 24 * time.Hour,
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.SoftDelete == nil {
		t.Fatal("SoftDelete is nil")
	}
	expected := int64((7 * 24 * time.Hour).Seconds())
	if payload.SoftDelete.RetentionDurationSeconds != expected {
		t.Errorf("RetentionDurationSeconds = %d, want %d", payload.SoftDelete.RetentionDurationSeconds, expected)
	}
}

func TestLoadWithOptions_SoftDeleteNone(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.SoftDelete != nil {
		t.Error("expected nil SoftDelete when no policy configured")
	}
}

// --- UniformAccess ---

func TestLoadWithOptions_UniformAccess(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				Location: "US",
				UniformBucketLevelAccess: storage.UniformBucketLevelAccess{
					Enabled: true,
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.UniformAccess == nil {
		t.Fatal("UniformAccess is nil")
	}
	if !payload.UniformAccess.Enabled {
		t.Error("UniformAccess.Enabled should be true")
	}
}

// --- Logging ---

func TestLoadWithOptions_Logging(t *testing.T) {
	logBucket := "my-log-bucket"
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			attrsResp: map[string]*storage.BucketAttrs{
				"my-bucket": {
					Location: "US",
					Logging: &storage.BucketLogging{
						LogBucket:       logBucket,
						LogObjectPrefix: "access-logs/",
					},
				},
				logBucket: {
					Labels: map[string]string{
						"sensitivity": "high",
						"purpose":     "access-logs",
					},
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Logging == nil {
		t.Fatal("Logging is nil")
	}
	if !payload.Logging.Enabled {
		t.Error("Logging.Enabled should be true")
	}
	if payload.Logging.LogBucket != logBucket {
		t.Errorf("LogBucket = %q, want %q", payload.Logging.LogBucket, logBucket)
	}
	if payload.Logging.LogBucketLabels == nil {
		t.Fatal("LogBucketLabels is nil")
	}
	if payload.Logging.LogBucketLabels["sensitivity"] != "high" {
		t.Errorf("sensitivity label = %q, want %q", payload.Logging.LogBucketLabels["sensitivity"], "high")
	}
}

func TestLoadWithOptions_LoggingDisabled(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Logging == nil {
		t.Fatal("Logging is nil")
	}
	if payload.Logging.Enabled {
		t.Error("Logging.Enabled should be false when no logging configured")
	}
}

func TestLoadWithOptions_LoggingLogBucketError(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			attrsResp: map[string]*storage.BucketAttrs{
				"my-bucket": {
					Location: "US",
					Logging: &storage.BucketLogging{
						LogBucket: "missing-log-bucket",
					},
				},
			},
			attrsErr: map[string]error{
				"missing-log-bucket": errors.New("not found"),
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Logging == nil {
		t.Fatal("Logging is nil")
	}
	if !payload.Logging.Enabled {
		t.Error("Logging.Enabled should be true even if log bucket labels fail")
	}
	if payload.Logging.LogBucketLabels != nil {
		t.Error("LogBucketLabels should be nil when log bucket fetch fails")
	}
}

// --- Labels ---

func TestLoadWithOptions_Labels(t *testing.T) {
	opts := []Option{
		WithStorageClient(&mockStorageClient{
			defaultResp: &storage.BucketAttrs{
				Location: "US",
				Labels: map[string]string{
					"env":     "test",
					"project": "pvtr",
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Labels == nil {
		t.Fatal("Labels is nil")
	}
	if payload.Labels["env"] != "test" {
		t.Errorf("Labels[env] = %q, want %q", payload.Labels["env"], "test")
	}
}

// --- Organization Policy ---

func orgPolicyTestOptions(op OrgPolicyClient) []Option {
	attrs := newMockAttrs()
	attrs.ProjectNumber = 123456
	opts := []Option{WithStorageClient(&mockStorageClient{defaultResp: attrs})}
	if op != nil {
		opts = append(opts, WithOrgPolicyClient(op))
	}
	return opts
}

func TestLoadWithOptions_OrgPolicyRestricted(t *testing.T) {
	mock := &mockOrgPolicyClient{
		policy: &orgpolicypb.Policy{
			Spec: &orgpolicypb.PolicySpec{
				Rules: []*orgpolicypb.PolicySpec_PolicyRule{
					{
						Kind: &orgpolicypb.PolicySpec_PolicyRule_Values{
							Values: &orgpolicypb.PolicySpec_PolicyRule_StringValues{
								AllowedValues: []string{"under:projects/trusted"},
							},
						},
					},
				},
			},
		},
	}

	result, err := LoadWithOptions(testConfig("my-bucket"), orgPolicyTestOptions(mock)...)
	if err != nil {
		t.Fatal(err)
	}
	payload := result.(Payload)
	constraint := payload.OrgPolicy.RestrictCmekCryptoKeyProjects
	if !constraint.Restricted() {
		t.Error("constraint should be restricted")
	}
	if len(constraint.AllowedValues) != 1 || constraint.AllowedValues[0] != "under:projects/trusted" {
		t.Errorf("AllowedValues = %v", constraint.AllowedValues)
	}
}

func TestLoadWithOptions_OrgPolicyNotFoundMeansUnrestricted(t *testing.T) {
	mock := &mockOrgPolicyClient{err: status.Error(codes.NotFound, "no policy")}

	result, err := LoadWithOptions(testConfig("my-bucket"), orgPolicyTestOptions(mock)...)
	if err != nil {
		t.Fatal(err)
	}
	payload := result.(Payload)
	constraint := payload.OrgPolicy.RestrictCmekCryptoKeyProjects
	if constraint == nil || !constraint.AllowAll || constraint.Restricted() {
		t.Errorf("expected unrestricted allow-all summary, got %+v", constraint)
	}
}

func TestLoadWithOptions_OrgPolicyErrorLeavesNil(t *testing.T) {
	mock := &mockOrgPolicyClient{err: status.Error(codes.PermissionDenied, "denied")}

	result, err := LoadWithOptions(testConfig("my-bucket"), orgPolicyTestOptions(mock)...)
	if err != nil {
		t.Fatal(err)
	}
	if result.(Payload).OrgPolicy != nil {
		t.Error("OrgPolicy should be nil when the fetch fails")
	}
}

func TestLoadWithOptions_NoOrgPolicyClientLeavesNil(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), orgPolicyTestOptions(nil)...)
	if err != nil {
		t.Fatal(err)
	}
	if result.(Payload).OrgPolicy != nil {
		t.Error("OrgPolicy should be nil without an org policy client")
	}
}

// --- Object version sampling ---

func TestLoadWithOptions_ObjectVersionSample(t *testing.T) {
	attrs := newMockAttrs()
	attrs.VersioningEnabled = true
	deleted := time.Now()
	mock := &mockStorageClient{
		defaultResp: attrs,
		versionsResp: []*storage.ObjectAttrs{
			{Name: "modified.txt"},                   // live generation
			{Name: "modified.txt", Deleted: deleted}, // noncurrent history
			{Name: "removed.txt", Deleted: deleted},  // deleted, retained
			{Name: "untouched.txt"},                  // live only
		},
	}

	result, err := LoadWithOptions(testConfig("my-bucket"), WithStorageClient(mock))
	if err != nil {
		t.Fatal(err)
	}
	sample := result.(Payload).ObjectVersions
	if sample == nil {
		t.Fatal("ObjectVersions is nil")
	}
	if sample.SampledCount != 4 || sample.NoncurrentCount != 2 {
		t.Errorf("SampledCount=%d NoncurrentCount=%d, want 4 and 2", sample.SampledCount, sample.NoncurrentCount)
	}
	if sample.ModifiedWithHistory != 1 {
		t.Errorf("ModifiedWithHistory=%d, want 1", sample.ModifiedWithHistory)
	}
	if sample.DeletedRetained != 1 {
		t.Errorf("DeletedRetained=%d, want 1", sample.DeletedRetained)
	}
}

func TestLoadWithOptions_ObjectVersionsSkippedWhenVersioningDisabled(t *testing.T) {
	attrs := newMockAttrs()
	attrs.VersioningEnabled = false
	mock := &mockStorageClient{defaultResp: attrs}
	result, err := LoadWithOptions(testConfig("my-bucket"), WithStorageClient(mock))
	if err != nil {
		t.Fatal(err)
	}
	if result.(Payload).ObjectVersions != nil {
		t.Error("ObjectVersions should be nil when versioning is disabled")
	}
}

func TestLoadWithOptions_ObjectVersionListErrorLeavesNil(t *testing.T) {
	attrs := newMockAttrs()
	attrs.VersioningEnabled = true
	mock := &mockStorageClient{defaultResp: attrs, versionsErr: errors.New("list failed")}

	result, err := LoadWithOptions(testConfig("my-bucket"), WithStorageClient(mock))
	if err != nil {
		t.Fatal(err)
	}
	if result.(Payload).ObjectVersions != nil {
		t.Error("ObjectVersions should be nil when listing fails")
	}
}

// --- Organization Policy constraints for the Core controls ---

func orgPolicyWithRules(rules ...*orgpolicypb.PolicySpec_PolicyRule) *orgpolicypb.Policy {
	return &orgpolicypb.Policy{Spec: &orgpolicypb.PolicySpec{Rules: rules}}
}

func enforceRule(enforce bool) *orgpolicypb.PolicySpec_PolicyRule {
	return &orgpolicypb.PolicySpec_PolicyRule{Kind: &orgpolicypb.PolicySpec_PolicyRule_Enforce{Enforce: enforce}}
}

func TestLoadWithOptions_OrgPolicyPerConstraint(t *testing.T) {
	conditional := enforceRule(true)
	message := conditional.ProtoReflect()
	message.Mutable(message.Descriptor().Fields().ByName("condition")) // sets an empty condition
	mock := &mockOrgPolicyClient{
		err: status.Error(codes.NotFound, "no policy"),
		policies: map[string]*orgpolicypb.Policy{
			"storage.secureHttpTransport":    orgPolicyWithRules(enforceRule(true)),
			"storage.publicAccessPrevention": orgPolicyWithRules(conditional, enforceRule(false)),
			"gcp.resourceLocations": orgPolicyWithRules(&orgpolicypb.PolicySpec_PolicyRule{
				Kind: &orgpolicypb.PolicySpec_PolicyRule_Values{Values: &orgpolicypb.PolicySpec_PolicyRule_StringValues{
					AllowedValues: []string{"in:us-locations"},
				}},
			}),
		},
		errs: map[string]error{"gcp.restrictTLSVersion": status.Error(codes.PermissionDenied, "denied")},
	}

	result, err := LoadWithOptions(testConfig("my-bucket"), orgPolicyTestOptions(mock)...)
	if err != nil {
		t.Fatal(err)
	}
	got := result.(Payload).OrgPolicy
	want := &OrgPolicyData{
		RestrictCmekCryptoKeyProjects: &ConstraintPolicy{AllowAll: true},
		ResourceLocations:             &ConstraintPolicy{AllowedValues: []string{"in:us-locations"}},
		RestrictTLSCipherSuites:       &ConstraintPolicy{AllowAll: true},
		SecureHTTPTransport:           &ConstraintPolicy{Enforced: true},
		PublicAccessPrevention:        &ConstraintPolicy{Enforced: true, Conditional: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// --- Public access, lifecycle, CORS, object retention and location ---

func TestLoadWithOptions_BucketSettings(t *testing.T) {
	attrs := newMockAttrs()
	attrs.Location = "US"
	attrs.LocationType = "dual-region"
	attrs.CustomPlacementConfig = &storage.CustomPlacementConfig{DataLocations: []string{"US-EAST1", "US-WEST1"}}
	attrs.PublicAccessPrevention = storage.PublicAccessPreventionInherited
	attrs.ACL = []storage.ACLRule{
		{Entity: storage.AllUsers, Role: storage.RoleReader},
		{Entity: "user-someone@example.com", Role: storage.RoleOwner},
	}
	attrs.DefaultObjectACL = []storage.ACLRule{{Entity: storage.AllAuthenticatedUsers, Role: storage.RoleReader}}
	attrs.CORS = []storage.CORS{{Origins: []string{"https://a.example"}}, {Origins: []string{"*"}}}
	attrs.ObjectRetentionMode = "Enabled"

	result, err := LoadWithOptions(testConfig("my-bucket"), WithStorageClient(&mockStorageClient{defaultResp: attrs}))
	if err != nil {
		t.Fatal(err)
	}
	payload := result.(Payload)
	if want := (&PublicAccessData{PublicACLGrants: []PublicACLGrant{
		{Entity: "allUsers", Role: "READER"},
		{Entity: "allAuthenticatedUsers", Role: "READER", DefaultObject: true},
	}}); !reflect.DeepEqual(payload.PublicAccess, want) {
		t.Errorf("PublicAccess = %+v, want %+v", payload.PublicAccess, want)
	}
	if want := []string{"https://a.example", "*"}; !reflect.DeepEqual(payload.CORSOrigins, want) {
		t.Errorf("CORSOrigins = %v, want %v", payload.CORSOrigins, want)
	}
	if want := []string{"US-EAST1", "US-WEST1"}; payload.LocationType != "dual-region" || !reflect.DeepEqual(payload.DataLocations, want) {
		t.Errorf("location = %s %v", payload.LocationType, payload.DataLocations)
	}
	if !payload.ObjectRetentionEnabled {
		t.Error("ObjectRetentionEnabled = false, want true")
	}

	attrs.PublicAccessPrevention = storage.PublicAccessPreventionEnforced
	if !fetchPublicAccess(attrs).PreventionEnforced {
		t.Error("PreventionEnforced = false, want true")
	}
}

func TestFetchLifecycle(t *testing.T) {
	deleteWhen := func(condition storage.LifecycleCondition) storage.LifecycleRule {
		return storage.LifecycleRule{Action: storage.LifecycleAction{Type: storage.DeleteAction}, Condition: condition}
	}
	moveTo := func(class string) storage.LifecycleRule {
		return storage.LifecycleRule{Action: storage.LifecycleAction{Type: storage.SetStorageClassAction, StorageClass: class}}
	}
	tests := []struct {
		name      string
		rules     []storage.LifecycleRule
		autoclass *storage.Autoclass
		want      LifecycleData
	}{
		{"none", nil, nil, LifecycleData{}},
		{"transitions", []storage.LifecycleRule{moveTo("NEARLINE"), moveTo("ARCHIVE")}, nil, LifecycleData{TransitionClasses: []string{"NEARLINE", "ARCHIVE"}}},
		{"autoclass", nil, &storage.Autoclass{Enabled: true, TerminalStorageClass: "ARCHIVE"}, LifecycleData{TransitionClasses: []string{"Autoclass down to ARCHIVE"}}},
		{"autoclass off", nil, &storage.Autoclass{}, LifecycleData{}},
		{"shortest noncurrent age counts", []storage.LifecycleRule{
			deleteWhen(storage.LifecycleCondition{DaysSinceNoncurrentTime: 90}),
			deleteWhen(storage.LifecycleCondition{DaysSinceNoncurrentTime: 30, Liveness: storage.Archived}),
		}, nil, LifecycleData{NoncurrentExpiryDays: 30}},
		{"further conditions", []storage.LifecycleRule{
			deleteWhen(storage.LifecycleCondition{DaysSinceNoncurrentTime: 30, MatchesPrefix: []string{"tmp/"}}),
			deleteWhen(storage.LifecycleCondition{NumNewerVersions: 3}),
			deleteWhen(storage.LifecycleCondition{AgeInDays: 365}),
		}, nil, LifecycleData{OtherNoncurrentDeleteRules: 3}},
		{"live objects only", []storage.LifecycleRule{deleteWhen(storage.LifecycleCondition{AgeInDays: 365, Liveness: storage.Live})}, nil, LifecycleData{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := fetchLifecycle(&storage.BucketAttrs{Lifecycle: storage.Lifecycle{Rules: tt.rules}, Autoclass: tt.autoclass})
			if !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("got %+v, want %+v", *got, tt.want)
			}
		})
	}
}
