package data

import (
	"context"
	"fmt"
	"time"

	orgpolicy "cloud.google.com/go/orgpolicy/apiv2"
	"cloud.google.com/go/orgpolicy/apiv2/orgpolicypb"
	"cloud.google.com/go/storage"
	"github.com/privateerproj/privateer-sdk/config"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Payload contains all GCS bucket data required for evaluation steps.
type Payload struct {
	Config *config.Config

	// Bucket versioning configuration
	Versioning *VersioningData

	// Server-side encryption configuration (CMEK)
	Encryption *EncryptionData

	// Bucket retention policy
	Retention *RetentionData

	// Soft delete policy
	SoftDelete *SoftDeleteData

	// Uniform bucket-level access configuration
	UniformAccess *UniformAccessData

	// Access logging configuration
	Logging *LoggingData

	// Organization Policy constraints relevant to this bucket's project.
	// Nil when the effective policy could not be fetched (e.g. missing
	// permission), which is distinct from a fetched-but-unrestricted policy.
	OrgPolicy *OrgPolicyData

	// Sampled object generation evidence for the versioning checks.
	// Nil when versioning is disabled or the sample could not be listed.
	ObjectVersions *ObjectVersionsData

	// Settings and grants that decide whether the bucket can be public
	PublicAccess *PublicAccessData

	// Lifecycle rules and Autoclass
	Lifecycle *LifecycleData

	// Every origin named in the bucket's CORS rules
	CORSOrigins []string

	// True when objects can carry their own retention, besides the bucket's
	ObjectRetentionEnabled bool

	// Resource metadata
	BucketName    string
	Location      string
	LocationType  string   // "region", "dual-region", "multi-region" or "zone"
	DataLocations []string // the two regions of a configurable dual-region
	Labels        map[string]string
}

// PublicAccessData contains what the bucket itself says about public access.
// The storage.publicAccessPrevention constraint can also enforce prevention.
type PublicAccessData struct {
	PreventionEnforced bool
	PublicACLGrants    []PublicACLGrant
}

// PublicACLGrant is an ACL entry for allUsers or allAuthenticatedUsers.
type PublicACLGrant struct {
	Entity string
	Role   string

	// True for an entry of the bucket's default object ACL, which new
	// objects get, and false for one of the bucket's own ACL.
	DefaultObject bool
}

// LifecycleData summarizes the bucket's lifecycle rules and Autoclass.
type LifecycleData struct {
	// Storage classes that rules or Autoclass move objects to
	TransitionClasses []string

	// Days after which a rule deletes every noncurrent version, or 0 if no
	// rule does that by noncurrent age alone
	NoncurrentExpiryDays int64

	// Delete rules that reach noncurrent versions in some other way, such as
	// by prefix or by the number of newer versions
	OtherNoncurrentDeleteRules int
}

// ObjectVersionsData summarizes a sample of the bucket's object generations.
// Counts are derived from a bounded listing with versions included, so they
// are evidence of observed behavior, not a full inventory.
type ObjectVersionsData struct {
	SampledCount        int // total entries sampled (live + noncurrent)
	NoncurrentCount     int // entries that are noncurrent generations
	ModifiedWithHistory int // object names with a live generation plus noncurrent history
	DeletedRetained     int // object names with only noncurrent generations (deleted but retained)
}

// OrgPolicyData contains effective Organization Policy constraints. Each one
// is nil when it could not be fetched.
type OrgPolicyData struct {
	RestrictCmekCryptoKeyProjects *ConstraintPolicy // gcp.restrictCmekCryptoKeyProjects
	ResourceLocations             *ConstraintPolicy // gcp.resourceLocations
	RestrictTLSVersion            *ConstraintPolicy // gcp.restrictTLSVersion
	RestrictTLSCipherSuites       *ConstraintPolicy // gcp.restrictTLSCipherSuites
	SecureHTTPTransport           *ConstraintPolicy // storage.secureHttpTransport
	PublicAccessPrevention        *ConstraintPolicy // storage.publicAccessPrevention
}

// ConstraintPolicy summarizes an effective policy. Enforced belongs to boolean
// constraints, the allowed and denied values to list constraints.
type ConstraintPolicy struct {
	Enforced bool

	// Conditional reports that a rule applies only to resources with certain
	// tags. The plugin does not read the bucket's tags, so it cannot tell
	// whether such a rule applies.
	Conditional bool

	AllowAll      bool
	DenyAll       bool
	AllowedValues []string
	DeniedValues  []string
}

// Restricted reports whether the constraint limits which values are allowed.
// A policy that allows everything (explicitly or by default) is unrestricted.
func (c *ConstraintPolicy) Restricted() bool {
	if c == nil || c.AllowAll {
		return false
	}
	return c.DenyAll || len(c.AllowedValues) > 0 || len(c.DeniedValues) > 0
}

// VersioningData contains GCS bucket versioning configuration.
type VersioningData struct {
	Enabled bool
}

// EncryptionData contains GCS bucket encryption configuration (CMEK).
type EncryptionData struct {
	DefaultKMSKeyName string // e.g. "projects/p/locations/l/keyRings/kr/cryptoKeys/k"
}

// RetentionData contains GCS bucket retention policy configuration.
type RetentionData struct {
	RetentionPeriodSeconds int64
	IsLocked               bool
}

// SoftDeleteData contains GCS bucket soft delete policy configuration.
type SoftDeleteData struct {
	RetentionDurationSeconds int64
}

// UniformAccessData contains GCS uniform bucket-level access configuration.
type UniformAccessData struct {
	Enabled bool
}

// LoggingData contains GCS bucket access logging configuration.
type LoggingData struct {
	Enabled         bool
	LogBucket       string
	LogPrefix       string
	LogBucketLabels map[string]string
}

// Loader is the SDK-compatible entrypoint.
func Loader(cfg *config.Config) (any, error) {
	return LoadWithOptions(cfg)
}

// LoadWithOptions is the testable entrypoint with functional options.
func LoadWithOptions(cfg *config.Config, opts ...Option) (any, error) {
	options := &loaderOptions{}
	for _, opt := range opts {
		opt(options)
	}

	bucketName := cfg.GetString("bucketname")
	if bucketName == "" {
		return nil, fmt.Errorf("required config 'bucketname' is not provided")
	}

	payload := Payload{
		Config:     cfg,
		BucketName: bucketName,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Create real clients if none were injected. The Organization Policy
	// client is optional: without it OrgPolicy stays nil and the affected
	// steps report NeedsReview instead of a verdict.
	if options.storageClient == nil {
		client, err := storage.NewClient(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create GCS client: %v", err)
		}
		defer func() { _ = client.Close() }()
		options.storageClient = &gcsClient{client: client}

		if options.orgPolicyClient == nil {
			if opClient, err := orgpolicy.NewClient(ctx); err == nil {
				defer func() { _ = opClient.Close() }()
				options.orgPolicyClient = &orgPolicyClient{client: opClient}
			}
		}
	}

	// Fetch bucket attributes (critical)
	attrs, err := options.storageClient.GetBucketAttrs(ctx, bucketName)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch bucket attributes: %v", err)
	}

	payload.Location = attrs.Location
	payload.LocationType = attrs.LocationType
	if attrs.CustomPlacementConfig != nil {
		payload.DataLocations = attrs.CustomPlacementConfig.DataLocations
	}
	payload.Labels = attrs.Labels

	// Versioning
	payload.Versioning = &VersioningData{Enabled: attrs.VersioningEnabled}

	// Encryption (CMEK)
	payload.Encryption = fetchEncryption(attrs)

	// Retention policy
	payload.Retention = fetchRetention(attrs)

	// Soft delete policy
	payload.SoftDelete = fetchSoftDelete(attrs)

	// Uniform bucket-level access
	payload.UniformAccess = &UniformAccessData{
		Enabled: attrs.UniformBucketLevelAccess.Enabled,
	}

	// Public access, lifecycle, CORS and object retention
	payload.PublicAccess = fetchPublicAccess(attrs)
	payload.Lifecycle = fetchLifecycle(attrs)
	for _, rule := range attrs.CORS {
		payload.CORSOrigins = append(payload.CORSOrigins, rule.Origins...)
	}
	payload.ObjectRetentionEnabled = attrs.ObjectRetentionMode != ""

	// Access logging
	payload.Logging = fetchLogging(ctx, options.storageClient, attrs)

	// Organization Policy (non-critical: nil when unavailable)
	payload.OrgPolicy = fetchOrgPolicy(ctx, options.orgPolicyClient, attrs.ProjectNumber)

	// Object generation sample (non-critical: nil when unavailable)
	if attrs.VersioningEnabled {
		payload.ObjectVersions = fetchObjectVersions(ctx, options.storageClient, bucketName)
	}

	return payload, nil
}

// objectVersionSampleLimit bounds the generation listing so large buckets do
// not stall the loader; the sample only needs to observe versioning behavior.
const objectVersionSampleLimit = 1000

func fetchObjectVersions(ctx context.Context, client StorageClient, bucketName string) *ObjectVersionsData {
	entries, err := client.ListObjectVersions(ctx, bucketName, objectVersionSampleLimit)
	if err != nil {
		return nil
	}

	type nameHistory struct {
		live       bool
		noncurrent int
	}
	histories := map[string]*nameHistory{}

	sample := &ObjectVersionsData{SampledCount: len(entries)}
	for _, entry := range entries {
		history := histories[entry.Name]
		if history == nil {
			history = &nameHistory{}
			histories[entry.Name] = history
		}
		// A noncurrent generation has its deletion (supersession) time set.
		if entry.Deleted.IsZero() {
			history.live = true
		} else {
			history.noncurrent++
			sample.NoncurrentCount++
		}
	}

	for _, history := range histories {
		if history.noncurrent == 0 {
			continue
		}
		if history.live {
			sample.ModifiedWithHistory++
		} else {
			sample.DeletedRetained++
		}
	}
	return sample
}

func fetchOrgPolicy(ctx context.Context, client OrgPolicyClient, projectNumber uint64) *OrgPolicyData {
	if client == nil || projectNumber == 0 {
		return nil
	}

	fetch := func(constraint string) *ConstraintPolicy {
		name := fmt.Sprintf("projects/%d/policies/%s", projectNumber, constraint)
		policy, err := client.GetEffectivePolicy(ctx, name)
		// A constraint that has never been configured anywhere in the
		// hierarchy comes back NotFound; that means its default applies.
		if err != nil && status.Code(err) != codes.NotFound {
			return nil
		}
		return summarizePolicy(policy)
	}

	policies := OrgPolicyData{
		RestrictCmekCryptoKeyProjects: fetch("gcp.restrictCmekCryptoKeyProjects"),
		ResourceLocations:             fetch("gcp.resourceLocations"),
		RestrictTLSVersion:            fetch("gcp.restrictTLSVersion"),
		RestrictTLSCipherSuites:       fetch("gcp.restrictTLSCipherSuites"),
		SecureHTTPTransport:           fetch("storage.secureHttpTransport"),
		PublicAccessPrevention:        fetch("storage.publicAccessPrevention"),
	}
	if policies == (OrgPolicyData{}) {
		return nil
	}
	return &policies
}

// summarizePolicy flattens an effective policy's rules into a ConstraintPolicy.
// A policy with no rules applies the constraint's default, which for all the
// constraints read here is to allow everything and enforce nothing.
func summarizePolicy(policy *orgpolicypb.Policy) *ConstraintPolicy {
	summary := &ConstraintPolicy{}
	if policy == nil || policy.GetSpec() == nil || len(policy.GetSpec().GetRules()) == 0 {
		summary.AllowAll = true
		return summary
	}

	for _, rule := range policy.GetSpec().GetRules() {
		if rule.GetCondition() != nil {
			summary.Conditional = true
		}
		if rule.GetEnforce() {
			summary.Enforced = true
		}
		if rule.GetAllowAll() {
			summary.AllowAll = true
		}
		if rule.GetDenyAll() {
			summary.DenyAll = true
		}
		if values := rule.GetValues(); values != nil {
			summary.AllowedValues = append(summary.AllowedValues, values.GetAllowedValues()...)
			summary.DeniedValues = append(summary.DeniedValues, values.GetDeniedValues()...)
		}
	}
	return summary
}

func fetchEncryption(attrs *storage.BucketAttrs) *EncryptionData {
	if attrs.Encryption == nil || attrs.Encryption.DefaultKMSKeyName == "" {
		return nil
	}
	return &EncryptionData{
		DefaultKMSKeyName: attrs.Encryption.DefaultKMSKeyName,
	}
}

func fetchRetention(attrs *storage.BucketAttrs) *RetentionData {
	if attrs.RetentionPolicy == nil {
		return nil
	}
	return &RetentionData{
		RetentionPeriodSeconds: int64(attrs.RetentionPolicy.RetentionPeriod.Seconds()),
		IsLocked:               attrs.RetentionPolicy.IsLocked,
	}
}

func fetchSoftDelete(attrs *storage.BucketAttrs) *SoftDeleteData {
	if attrs.SoftDeletePolicy == nil || attrs.SoftDeletePolicy.RetentionDuration <= 0 {
		return nil
	}
	return &SoftDeleteData{
		RetentionDurationSeconds: int64(attrs.SoftDeletePolicy.RetentionDuration.Seconds()),
	}
}

func fetchPublicAccess(attrs *storage.BucketAttrs) *PublicAccessData {
	access := &PublicAccessData{
		PreventionEnforced: attrs.PublicAccessPrevention == storage.PublicAccessPreventionEnforced,
	}
	// Cloud Storage leaves the ACLs out when uniform bucket-level access is on
	// or the caller lacks storage.buckets.getIamPolicy.
	collect := func(rules []storage.ACLRule, defaultObject bool) {
		for _, rule := range rules {
			if rule.Entity == storage.AllUsers || rule.Entity == storage.AllAuthenticatedUsers {
				access.PublicACLGrants = append(access.PublicACLGrants, PublicACLGrant{
					Entity: string(rule.Entity), Role: string(rule.Role), DefaultObject: defaultObject,
				})
			}
		}
	}
	collect(attrs.ACL, false)
	collect(attrs.DefaultObjectACL, true)
	return access
}

func fetchLifecycle(attrs *storage.BucketAttrs) *LifecycleData {
	lifecycle := &LifecycleData{}
	for _, rule := range attrs.Lifecycle.Rules {
		condition := rule.Condition
		switch rule.Action.Type {
		case storage.SetStorageClassAction:
			lifecycle.TransitionClasses = append(lifecycle.TransitionClasses, rule.Action.StorageClass)
		case storage.DeleteAction:
			if condition.Liveness == storage.Live {
				continue
			}
			// All conditions of a rule must hold, so any other one leaves
			// some noncurrent versions in place.
			onlyAge := condition.DaysSinceNoncurrentTime > 0 && !condition.AllObjects &&
				condition.AgeInDays == 0 && condition.DaysSinceCustomTime == 0 && condition.NumNewerVersions == 0 &&
				condition.CreatedBefore.IsZero() && condition.CustomTimeBefore.IsZero() && condition.NoncurrentTimeBefore.IsZero() &&
				len(condition.MatchesPrefix) == 0 && len(condition.MatchesSuffix) == 0 && len(condition.MatchesStorageClasses) == 0
			days := lifecycle.NoncurrentExpiryDays
			switch {
			case !onlyAge:
				lifecycle.OtherNoncurrentDeleteRules++
			case days == 0 || condition.DaysSinceNoncurrentTime < days:
				lifecycle.NoncurrentExpiryDays = condition.DaysSinceNoncurrentTime
			}
		}
	}
	if attrs.Autoclass != nil && attrs.Autoclass.Enabled {
		// Autoclass moves unread objects step by step down to its last class.
		lifecycle.TransitionClasses = append(lifecycle.TransitionClasses, "Autoclass down to "+attrs.Autoclass.TerminalStorageClass)
	}
	return lifecycle
}

func fetchLogging(ctx context.Context, client StorageClient, attrs *storage.BucketAttrs) *LoggingData {
	logging := &LoggingData{}

	if attrs.Logging == nil || attrs.Logging.LogBucket == "" {
		return logging
	}

	logging.Enabled = true
	logging.LogBucket = attrs.Logging.LogBucket
	logging.LogPrefix = attrs.Logging.LogObjectPrefix

	// Fetch log bucket labels
	logAttrs, err := client.GetBucketAttrs(ctx, attrs.Logging.LogBucket)
	if err == nil && logAttrs != nil {
		logging.LogBucketLabels = logAttrs.Labels
	}

	return logging
}
