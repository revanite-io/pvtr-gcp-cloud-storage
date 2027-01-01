package evaluation_plans

import (
	"github.com/gemaraproj/go-gemara"
	"github.com/revanite-io/pvtr-gcp-cloud-storage/evaluation_plans/ccc/data"
)

var (
	// Add more entries here if other catalogs or catalog versions are adopted by the plugin
	// Then use orchestrator.AddEvaluationSuite to make these available to the user
	CCC = map[string][]gemara.AssessmentStep{
		// For best results, ensure every assessment id is represented in this map
		"CCC.ObjStor.CN01.AR01": {
			/* When a request is made to read a bucket, the service MUST prevent any
			request using KMS keys not listed as trusted by the organization.
			*/
			data.PreventUntrustedKmsKeysForBucketRead,
		},
		"CCC.ObjStor.CN01.AR02": {
			/* When a request is made to read an object, the service MUST prevent any
			request using KMS keys not listed as trusted by the organization.
			*/
			data.PreventUntrustedKmsKeysForObjectRead,
		},
		"CCC.ObjStor.CN01.AR03": {
			/* When a request is made to write to a bucket, the service MUST prevent
			any request using KMS keys not listed as trusted by the organization.
			*/
			data.PreventUntrustedKmsKeysForBucketWrite,
		},
		"CCC.ObjStor.CN01.AR04": {
			/* When a request is made to write to an object, the service MUST prevent
			any request using KMS keys not listed as trusted by the organization.
			*/
			data.PreventUntrustedKmsKeysForObjectWrite,
		},
		"CCC.ObjStor.CN02.AR01": {
			/* When a permission set is allowed for an object in a bucket, the
			service MUST allow the same permission set to access all objects in
			the same bucket.
			*/
			data.UniformBucketLevelAccessEnabled,
		},
		"CCC.ObjStor.CN02.AR02": {
			/* When a permission set is denied for an object in a bucket, the service
			MUST deny the same permission set to access all objects in the same
			bucket.
			*/
			data.UniformBucketLevelAccessEnabledForDenial,
		},
		"CCC.ObjStor.CN03.AR01": {
			/* When an object storage bucket deletion is attempted, the bucket MUST
			be fully recoverable for a set time-frame after deletion is requested.
			*/
			data.BucketDeletionRecoverable,
		},
		"CCC.ObjStor.CN03.AR02": {
			/* When an attempt is made to modify the retention policy for an object
			storage bucket, the service MUST prevent the policy from being
			modified.
			*/
			data.RetentionPolicyLocked,
		},
		"CCC.ObjStor.CN04.AR01": {
			/* When an object is uploaded to the object storage system, the object
			MUST automatically receive a default retention policy that prevents
			premature deletion or modification.
			*/
			data.DefaultRetentionConfigured,
		},
		"CCC.ObjStor.CN04.AR02": {
			/* When an attempt is made to delete or modify an object that is subject
			to an active retention policy, the service MUST prevent the action
			from being completed.
			*/
			data.DeletionPreventedByRetention,
		},
		"CCC.ObjStor.CN05.AR01": {
			/* When an object is uploaded to the object storage bucket, the object
			MUST be stored with a unique identifier.
			*/
			data.VersioningEnabled,
		},
		"CCC.ObjStor.CN05.AR02": {
			/* When an object is modified, the service MUST assign a new unique
			identifier to the modified object to differentiate it from the
			previous version.
			*/
			data.NewVersionOnModification,
		},
		"CCC.ObjStor.CN05.AR03": {
			/* When an object is modified, the service MUST allow for recovery of
			previous versions of the object.
			*/
			data.PreviousVersionsRecoverable,
		},
		"CCC.ObjStor.CN05.AR04": {
			/* When an object is deleted, the service MUST retain other versions of
			the object to allow for recovery of previous versions.
			*/
			data.VersionsRetainedOnDeletion,
		},
		"CCC.ObjStor.CN07.AR01": {
			/* When a bucket is created, MFA deletion protection MUST be enabled on
			it.
			*/
			data.MfaDeleteSubstitutesEnabled,
		},
		"CCC.ObjStor.CN07.AR02": {
			/* When MFA deletion protection is enabled on a bucket or object
			namespace, the service MUST deny any deletion request from an identity
			that has not satisfied the MFA requirement at the time of the request.
			*/
			data.MfaDeleteEnforced,
		},
		"CCC.ObjStor.CN07.AR03": {
			/* When an attempt is made to delete an object, the service's audit logs
			MUST clearly record each deletion attempt, including whether MFA was
			required and whether validation was met.
			*/
			data.MfaDeletionLogged,
		},
		"CCC.ObjStor.CN08.AR01": {
			/* When a pre-signed URL is generated, the service MUST enforce a maximum
			expiry duration that does not exceed an organization-defined
			threshold.
			*/
			data.SignedUrlExpiryReview,
		},
		"CCC.ObjStor.CN08.AR02": {
			/* When a pre-signed URL is generated, the service MUST restrict the URL
			scope to a single object, preventing broad access grants.
			*/
			data.SignedUrlScopeReview,
		},
		"CCC.ObjStor.CN08.AR03": {
			/* When a pre-signed URL is generated, the service MUST publish an
			auditable log entry that includes the generating identity, the target
			resource, the granted permissions, and the expiry time.
			*/
			data.SignedUrlGenerationLogged,
		},
		"CCC.ObjStor.CN08.AR04": {
			/* When a pre-signed URL is generated, the service MUST restrict
			generation to identities that have explicit permission to create
			pre-signed URLs, separate from their permission to access the
			underlying object.
			*/
			data.SignedUrlGenerationRestricted,
		},
		"CCC.ObjStor.CN08.AR05": {
			/* When a pre-signed URL is generated, the service MUST restrict the URL
			to a single operation (read or write).
			*/
			data.SignedUrlSingleMethod,
		},
		"CCC.ObjStor.CN09.AR01": {
			/* When a bucket is created, the service MUST enable a public access
			block that prevents any policy or ACL from granting public access to
			the bucket or its objects.
			*/
			data.PublicAccessPrevented,
		},
		"CCC.ObjStor.CN09.AR02": {
			/* When an attempt is made to modify a bucket policy or ACL to grant
			public access, the service MUST deny the modification unless the
			public access block has been explicitly disabled.
			*/
			data.PublicAccessPrevented,
		},
		"CCC.ObjStor.CN09.AR03": {
			/* When an attempt is made to disable the public access block, the
			service MUST require explicit approval from an identity with elevated
			privileges.
			*/
			data.PublicAccessPreventionChangeApproved,
		},
		"CCC.ObjStor.CN09.AR04": {
			/* When an attempt is made to disable the public access block on a bucket
			holding objects classified at TLP:AMBER or TLP:RED, the service MUST
			deny it.
			*/
			data.PublicAccessPreventionCannotBeDisabled,
		},
		"CCC.ObjStor.CN10.AR01": {
			/* When a lifecycle policy is configured to transition objects to a
			different storage class, the service MUST prevent transitions to any
			storage class not included in an organization-defined list of approved
			tiers.
			*/
			data.TransitionClassesReview,
		},
		"CCC.ObjStor.CN10.AR02": {
			/* When a manual request is made to change an object's storage class to a
			tier with lower durability or availability, the service MUST require
			explicit approval from an identity with elevated privileges.
			*/
			data.ManualClassChangeReview,
		},
		"CCC.ObjStor.CN10.AR03": {
			/* When a storage class transition occurs, the service MUST publish an
			auditable log entry including the identity that initiated the
			transition, the source and destination classes, and the affected
			objects.
			*/
			data.ClassTransitionsLogged,
		},
		"CCC.ObjStor.CN11.AR01": {
			/* When an object version becomes noncurrent, the service MUST
			permanently delete it once an organization-defined retention period
			for noncurrent versions has elapsed.
			*/
			data.NoncurrentVersionsExpire,
		},
		"CCC.ObjStor.CN12.AR01": {
			/* When a cross-origin resource sharing rule is configured on a bucket,
			the service MUST reject any rule whose allowed origin is a wildcard.
			*/
			data.CorsWildcardOriginAbsent,
		},
		"CCC.ObjStor.CN12.AR02": {
			/* When a cross-origin resource sharing rule is configured on a bucket,
			the service MUST restrict the allowed origins to an
			organization-defined allowlist.
			*/
			data.CorsOriginsReview,
		},
		"CCC.ObjStor.CN13.AR01": {
			/* When an irrevocable retention lock is applied to a bucket or an
			object, the service MUST reject a retention period that exceeds an
			organization-defined maximum.
			*/
			data.RetentionLockPeriodReview,
		},
		"CCC.ObjStor.CN14.AR01": {
			/* When a request to a bucket originates from within the trust perimeter,
			the service MUST deny the request if the bucket is not owned by an
			organization-approved account.
			*/
			data.BucketOwnerReview,
		},
		"CCC.ObjStor.CN15.AR01": {
			/* When a request lists the objects in a bucket, the service MUST deny
			the request unless the identity holds an explicit list permission on
			that bucket.
			*/
			data.AnonymousListingRefused,
		},

		// CCC.Core controls imported by the ObjStor catalog
		"CCC.Core.CN01.AR01": {
			/* When a port is exposed for non-SSH network traffic, all traffic MUST
			include a TLS handshake AND be encrypted using TLS 1.3 or higher.
			*/
			data.UnencryptedHttpBlocked,
			data.OnlyTls13Allowed,
		},
		"CCC.Core.CN01.AR02": {
			/* When a port is exposed for SSH network traffic, all traffic MUST
			include a SSH handshake AND be encrypted using SSHv2 or higher.
			*/
			data.SshNotOffered,
		},
		"CCC.Core.CN01.AR03": {
			/* When the service receives unencrypted traffic, then it MUST either
			block the request or automatically redirect it to the secure
			equivalent.
			*/
			data.UnencryptedHttpBlocked,
		},
		"CCC.Core.CN01.AR07": {
			/* When a port is exposed, the service MUST ensure that the protocol and
			service officially assigned to that port number by the IANA Service
			Name and Transport Protocol Port Number Registry, and no other, is run
			on that port.
			*/
			data.IanaPortAssignmentsReview,
		},
		"CCC.Core.CN01.AR08": {
			/* When a service transmits data using TLS, mutual TLS (mTLS) MUST be
			implemented to require both client and server certificate
			authentication for all connections.
			*/
			data.MutualTlsReview,
		},
		"CCC.Core.CN02.AR01": {
			/* When data is stored, it MUST be encrypted using the latest
			industry-standard encryption methods.
			*/
			data.EncryptedAtRest,
		},
		"CCC.Core.CN03.AR01": {
			/* When an entity attempts to modify the service through a user
			interface, the authentication process MUST require multiple
			identifying factors for authentication.
			*/
			data.MfaForConsoleReview,
		},
		"CCC.Core.CN03.AR02": {
			/* When an entity attempts to modify the service through an API endpoint,
			the authentication process MUST require a credential such as an API
			key or token.
			*/
			data.AnonymousModificationRefused,
		},
		"CCC.Core.CN03.AR03": {
			/* When an entity attempts to view information on the service through a
			user interface, the authentication process MUST require multiple
			identifying factors from the user.
			*/
			data.MfaForConsoleReview,
		},
		"CCC.Core.CN03.AR04": {
			/* When an entity attempts to view information on the service through an
			API endpoint, the authentication process MUST require a credential
			such as an API key or token.
			*/
			data.AnonymousReadRefused,
		},
		"CCC.Core.CN04.AR01": {
			/* When administrative access or configuration change is attempted on the
			service or a child resource, the service MUST log the client identity,
			time, and result of the attempt.
			*/
			data.AdminActivityLogged,
		},
		"CCC.Core.CN04.AR02": {
			/* When any attempt is made to modify data on the service or a child
			resource, the service MUST log the client identity, time, and result
			of the attempt.
			*/
			data.DataChangesLogged,
		},
		"CCC.Core.CN04.AR03": {
			/* When any attempt is made to read data on the service or a child
			resource, the service MUST log the client identity, time, and result
			of the attempt.
			*/
			data.DataReadsLogged,
		},
		"CCC.Core.CN05.AR01": {
			/* When an attempt is made to modify data on the service or a child
			resource, the service MUST block requests from unauthorized entities.
			*/
			data.AnonymousModificationRefused,
		},
		"CCC.Core.CN05.AR02": {
			/* When administrative access or configuration change is attempted on the
			service or a child resource, the service MUST refuse requests from
			unauthorized entities.
			*/
			data.AnonymousModificationRefused,
		},
		"CCC.Core.CN05.AR03": {
			/* When administrative access or configuration change is attempted on the
			service or a child resource in a multi-tenant environment, the service
			MUST refuse requests across tenant boundaries unless the origin is
			explicitly included in a pre-approved allowlist.
			*/
			data.CrossTenantAccessReview,
		},
		"CCC.Core.CN05.AR04": {
			/* When data is requested from outside the trust perimeter, the service
			MUST refuse requests from unauthorized entities.
			*/
			data.AnonymousReadRefused,
		},
		"CCC.Core.CN05.AR05": {
			/* When any request is made from outside the trust perimeter, the service
			MUST NOT provide any response that may indicate the service exists.
			*/
			data.ExistenceHiddenReview,
		},
		"CCC.Core.CN05.AR06": {
			/* When any request is made to the service or a child resource, the
			service MUST refuse requests from unauthorized entities.
			*/
			data.AnonymousReadRefused,
		},
		"CCC.Core.CN05.AR07": {
			/* When an entity attempts to modify the service through an API endpoint,
			the request MUST originate from within the trust perimeter.
			*/
			data.RequestOriginReview,
		},
		"CCC.Core.CN05.AR08": {
			/* When an entity attempts to view information on the service through an
			API endpoint, the request MUST originate from within the trust
			perimeter.
			*/
			data.RequestOriginReview,
		},
		"CCC.Core.CN06.AR01": {
			/* When the service is running, its region and availability zone MUST be
			included in a list of explicitly trusted or approved locations within
			the trust perimeter.
			*/
			data.LocationApproved,
		},
		"CCC.Core.CN06.AR02": {
			/* When a child resource is deployed, its region and availability zone
			MUST be included in a list of explicitly trusted or approved locations
			within the trust perimeter.
			*/
			data.LocationApproved,
		},
		"CCC.Core.CN07.AR01": {
			/* When enumeration activities are detected, the service MUST publish an
			event to a monitored channel which includes the client identity, time,
			and nature of the activity.
			*/
			data.EnumerationAlertsReview,
		},
		"CCC.Core.CN07.AR02": {
			/* When enumeration activities are detected, the service MUST log the
			client identity, time, and nature of the activity.
			*/
			data.EnumerationLogged,
		},
		"CCC.Core.CN08.AR01": {
			/* When data is created or modified, the data MUST have a complete and
			recoverable duplicate that is stored in a physically separate data
			center.
			*/
			data.DataStoredInSeveralZones,
		},
		"CCC.Core.CN08.AR02": {
			/* When data is replicated into a second location, the service MUST be
			able to accurately represent the replication locations, replication
			status, and data synchronization status.
			*/
			data.ReplicationStatusReview,
		},
		"CCC.Core.CN09.AR01": {
			/* When the service is operational, its logs and any child resource logs
			MUST NOT be accessible from the resource they record access to.
			*/
			data.LogsKeptElsewhere,
		},
		"CCC.Core.CN09.AR02": {
			/* When the service is operational, disabling the logs for the service or
			its child resources MUST NOT be possible without also disabling the
			corresponding resource.
			*/
			data.LogSettingChangeReview,
		},
		"CCC.Core.CN09.AR03": {
			/* When the service is operational, any attempt to redirect logs for the
			service or its child resources MUST NOT be possible without halting
			operation of the corresponding resource.
			*/
			data.LogSettingChangeReview,
		},
		"CCC.Core.CN09.AR04": {
			/* When logs for the service or its child resources are redirected, the
			service MUST publish a corresponding event to a monitored channel.
			*/
			data.ChangeAlertsReview,
		},
		"CCC.Core.CN10.AR01": {
			/* When data is replicated, the service MUST ensure that replication only
			occurs to destinations that are explicitly included within the defined
			trust perimeter.
			*/
			data.ReplicationDestinationsReview,
		},
		"CCC.Core.CN11.AR01": {
			/* When encryption keys are used, the service MUST verify that all
			encryption keys use the latest industry-standard cryptographic
			algorithms.
			*/
			data.KeyAlgorithmCurrent,
		},
		"CCC.Core.CN11.AR02": {
			/* When encryption keys are used, the service MUST rotate active keys
			within 180 days of issuance.
			*/
			data.KeyRotationReview,
		},
		"CCC.Core.CN11.AR03": {
			/* When encrypting data, the service MUST verify that customer-managed
			encryption keys (CMEKs) are used.
			*/
			data.CustomerManagedKeyUsed,
		},
		"CCC.Core.CN11.AR04": {
			/* When encryption keys are accessed, the service MUST verify that access
			to encryption keys is restricted to authorized personnel and services,
			following the principle of least privilege.
			*/
			data.KeyAccessReview,
		},
		"CCC.Core.CN11.AR05": {
			/* When encryption keys are used, the service MUST rotate active keys
			within 365 days of issuance.
			*/
			data.KeyRotationReview,
		},
		"CCC.Core.CN11.AR06": {
			/* When encryption keys are used, the service MUST rotate active keys
			within 90 days of issuance.
			*/
			data.KeyRotationReview,
		},
		"CCC.Core.CN14.AR01": {
			/* When backups are created for disaster recovery purposes, the storage
			mechanism MUST NOT allow modification or deletion within 30 days of
			creation.
			*/
			data.BackupImmutabilityReview,
		},
		"CCC.Core.CN14.AR02": {
			/* When backups are created for disaster recovery purposes, the most
			recent backup MUST have a creation date within the past 30 days.
			*/
			data.RecentBackupReview,
		},
		"CCC.Core.CN14.AR03": {
			/* When backups are created for disaster recovery purposes, the most
			recent backup MUST have a creation date within the past 14 days.
			*/
			data.RecentBackupReview,
		},
		"CCC.Core.CN16.AR01": {
			/* When a configuration change disables or weakens logging, backup,
			encryption, deletion protection, public access restriction, or network
			access rules on the service or a child resource, the service MUST
			publish an event to a monitored channel which includes the client
			identity, time, and nature of the change.
			*/
			data.ChangeAlertsReview,
		},
	}
)
