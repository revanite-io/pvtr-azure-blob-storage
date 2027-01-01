package data

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gemaraproj/go-gemara"

	d "github.com/revanite-io/pvtr-azure-blob-storage/data"
)

// ptr is a generic helper for creating pointer values in test data.
func ptr[T any](v T) *T {
	return &v
}

// --- SharedKeyAccessDisabled ---

func TestSharedKeyAccessDisabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "shared key access disabled returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowSharedKeyAccess: ptr(false),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "shared key access enabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowSharedKeyAccess: ptr(true),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil AllowSharedKeyAccess returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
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
			result, _, _ := SharedKeyAccessDisabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- SharedKeyAccessDisabledForDenial ---

func TestSharedKeyAccessDisabledForDenial(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "shared key access disabled returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowSharedKeyAccess: ptr(false),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "shared key access enabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowSharedKeyAccess: ptr(true),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil AllowSharedKeyAccess returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    42,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := SharedKeyAccessDisabledForDenial(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- AuthenticationRequired ---

func TestAuthenticationRequired(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "public access and shared key both disabled returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowBlobPublicAccess: ptr(false),
					AllowSharedKeyAccess:  ptr(false),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "public access enabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowBlobPublicAccess: ptr(true),
					AllowSharedKeyAccess:  ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "shared key access enabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowBlobPublicAccess: ptr(false),
					AllowSharedKeyAccess:  ptr(true),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil AllowBlobPublicAccess returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil AllowSharedKeyAccess returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					AllowBlobPublicAccess: ptr(false),
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    nil,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := AuthenticationRequired(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- EncryptionIsEnabled ---

func TestEncryptionIsEnabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "blob encryption enabled returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					Encryption: &d.EncryptionData{
						Services: &d.EncryptionServices{
							Blob: &d.EncryptionService{
								Enabled: ptr(true),
							},
						},
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "blob encryption disabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					Encryption: &d.EncryptionData{
						Services: &d.EncryptionServices{
							Blob: &d.EncryptionService{
								Enabled: ptr(false),
							},
						},
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil Enabled returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					Encryption: &d.EncryptionData{
						Services: &d.EncryptionServices{
							Blob: &d.EncryptionService{},
						},
					},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil Blob returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					Encryption: &d.EncryptionData{
						Services: &d.EncryptionServices{},
					},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil Services returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					Encryption: &d.EncryptionData{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil Encryption returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    struct{}{},
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := EncryptionIsEnabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- NetworkAccessRestricted ---

func TestNetworkAccessRestricted(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "public network access disabled returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("Disabled"),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "secured by perimeter returns NeedsReview",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("SecuredByPerimeter"),
				},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name: "enabled with deny and IP rules returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("Enabled"),
					NetworkRuleSet: &d.NetworkRuleSet{
						DefaultAction: ptr("Deny"),
						IPRules: []d.IPRule{
							{IPAddressOrRange: ptr("10.0.0.1")},
						},
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "enabled with deny but no IP rules returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("Enabled"),
					NetworkRuleSet: &d.NetworkRuleSet{
						DefaultAction: ptr("Deny"),
						IPRules:       []d.IPRule{},
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "enabled with allow default action returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("Enabled"),
					NetworkRuleSet: &d.NetworkRuleSet{
						DefaultAction: ptr("Allow"),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "enabled with nil default action returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("Enabled"),
					NetworkRuleSet:     &d.NetworkRuleSet{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "enabled with nil NetworkRuleSet returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("Enabled"),
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "unknown public network access value returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					PublicNetworkAccess: ptr("SomethingElse"),
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil PublicNetworkAccess returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "bad",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := NetworkAccessRestricted(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- ImmutabilityEnabled ---

func TestImmutabilityEnabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "immutability enabled returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(true),
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "immutability disabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(false),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil Enabled returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil ImmutableStorageWithVersioning returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    123,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := ImmutabilityEnabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- ImmutabilityPolicyLocked ---

func TestImmutabilityPolicyLocked(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "policy locked returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						ImmutabilityPolicy: &d.ImmutabilityPolicy{
							State: ptr("Locked"),
						},
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "policy unlocked returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						ImmutabilityPolicy: &d.ImmutabilityPolicy{
							State: ptr("Unlocked"),
						},
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil State returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						ImmutabilityPolicy: &d.ImmutabilityPolicy{},
					},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "immutability off with no policy returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(false),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "immutability on with no account policy returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(true),
					},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil ImmutabilityPolicy and Enabled returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil ImmutableStorageWithVersioning returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    false,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := ImmutabilityPolicyLocked(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- DeletionPreventedForRetentionPolicy ---

func TestDeletionPreventedForRetentionPolicy(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "immutability enabled and policy locked returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(true),
						ImmutabilityPolicy: &d.ImmutabilityPolicy{
							State: ptr("Locked"),
						},
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "immutability enabled but policy unlocked returns Passed with medium confidence",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(true),
						ImmutabilityPolicy: &d.ImmutabilityPolicy{
							State: ptr("Unlocked"),
						},
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "immutability disabled returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(false),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil ImmutabilityPolicy returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(true),
					},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil policy State returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{
						Enabled: ptr(true),
						ImmutabilityPolicy: &d.ImmutabilityPolicy{},
					},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil Enabled returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					ImmutableStorageWithVersioning: &d.ImmutabilityData{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil ImmutableStorageWithVersioning returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    []string{"bad"},
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := DeletionPreventedForRetentionPolicy(tt.payload)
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
			name: "versioning enabled returns Passed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(true),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning disabled returns Failed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil IsVersioningEnabled returns Unknown",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil BlobService returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "wrong",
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
			name: "versioning enabled returns Passed with high confidence",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(true),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning disabled returns Failed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil IsVersioningEnabled returns Unknown",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil BlobService returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    3.14,
			wantResult: gemara.Unknown,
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

// --- PreviousVersionsRecoverable ---

func TestPreviousVersionsRecoverable(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "versioning enabled returns Passed with high confidence",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(true),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning disabled returns Failed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil IsVersioningEnabled returns Unknown",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil BlobService returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    nil,
			wantResult: gemara.Unknown,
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

// --- VersionsRetainedOnDeletion ---

func TestVersionsRetainedOnDeletion(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "versioning enabled returns Passed with high confidence",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(true),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "versioning disabled returns Failed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					IsVersioningEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil IsVersioningEnabled returns Unknown",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil BlobService returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "bad",
			wantResult: gemara.Unknown,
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

// --- ContainerSoftDeleteEnabled ---

func TestContainerSoftDeleteEnabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "soft delete enabled and permanent delete not allowed returns Passed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					ContainerDeleteRetentionPolicy: &d.DeleteRetentionPolicy{
						Enabled: ptr(true),
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "soft delete enabled but permanent delete allowed returns Failed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					ContainerDeleteRetentionPolicy: &d.DeleteRetentionPolicy{
						Enabled:              ptr(true),
						AllowPermanentDelete: ptr(true),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "soft delete enabled and permanent delete explicitly disallowed returns Passed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					ContainerDeleteRetentionPolicy: &d.DeleteRetentionPolicy{
						Enabled:              ptr(true),
						AllowPermanentDelete: ptr(false),
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "soft delete disabled returns Failed",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					ContainerDeleteRetentionPolicy: &d.DeleteRetentionPolicy{
						Enabled: ptr(false),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil Enabled returns Unknown",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{
					ContainerDeleteRetentionPolicy: &d.DeleteRetentionPolicy{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil ContainerDeleteRetentionPolicy returns Unknown",
			payload: d.Payload{
				BlobService: &d.BlobServiceData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil BlobService returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    42,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := ContainerSoftDeleteEnabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- AccessAttemptsLogged ---

func TestAccessAttemptsLogged(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "logging enabled with workspace returns Passed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled:  ptr(true),
					LogAnalyticsWorkspaceID: ptr("workspace-id"),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "logging disabled returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "logging enabled but nil workspace returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled: ptr(true),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "logging enabled but empty workspace returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled:  ptr(true),
					LogAnalyticsWorkspaceID: ptr(""),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil StorageBlobLogsEnabled returns Unknown",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil Diagnostics returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    nil,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := AccessAttemptsLogged(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- LogAccessControlled ---

func TestLogAccessControlled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "logging enabled with workspace returns Passed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled:  ptr(true),
					LogAnalyticsWorkspaceID: ptr("workspace-id"),
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "logging disabled returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "logging enabled but nil workspace returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled: ptr(true),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "logging enabled but empty workspace returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled:  ptr(true),
					LogAnalyticsWorkspaceID: ptr(""),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil StorageBlobLogsEnabled returns Unknown",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil Diagnostics returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    struct{}{},
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := LogAccessControlled(tt.payload)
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
			name: "logging enabled returns NeedsReview",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled: ptr(true),
				},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name: "logging disabled returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{
					StorageBlobLogsEnabled: ptr(false),
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "nil Diagnostics returns Failed",
			payload:    d.Payload{},
			wantResult: gemara.Failed,
		},
		{
			name: "nil StorageBlobLogsEnabled returns Failed",
			payload: d.Payload{
				Diagnostics: &d.DiagnosticsData{},
			},
			wantResult: gemara.Failed,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    123,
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

// --- MfaDeletionSupported ---

func TestMfaDeletionSupported(t *testing.T) {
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
			payload:    "bad",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := MfaDeletionSupported(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- MfaDeletionEnforced ---

func TestMfaDeletionEnforced(t *testing.T) {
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
			payload:    nil,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := MfaDeletionEnforced(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- DefenderAlertsEnabled ---

func TestDefenderAlertsEnabled(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "defender enabled returns Passed",
			payload: d.Payload{
				Security: &d.SecurityData{
					DefenderForStorage: &d.DefenderForStorageData{
						IsEnabled: ptr(true),
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "defender disabled returns Failed",
			payload: d.Payload{
				Security: &d.SecurityData{
					DefenderForStorage: &d.DefenderForStorageData{
						IsEnabled: ptr(false),
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil IsEnabled returns Unknown",
			payload: d.Payload{
				Security: &d.SecurityData{
					DefenderForStorage: &d.DefenderForStorageData{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil DefenderForStorage returns Unknown",
			payload: d.Payload{
				Security: &d.SecurityData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil Security returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    42,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := DefenderAlertsEnabled(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- DataReplicated ---

func TestDataReplicated(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "ZRS returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Standard_ZRS")},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "GRS returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Standard_GRS")},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "RAGRS returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Standard_RAGRS")},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "GZRS returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Standard_GZRS")},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "RAGZRS returns Passed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Standard_RAGZRS")},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "LRS returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Standard_LRS")},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "unknown SKU returns Failed",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{Name: ptr("Premium_Unknown")},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil SKU Name returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					SKU: &d.SKUData{},
				},
			},
			wantResult: gemara.Unknown,
		},
		{
			name: "nil SKU returns Unknown",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "bad",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := DataReplicated(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- DeploymentRestrictedRegions ---

func TestDeploymentRestrictedRegions(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "policy assigned and enforced with locations returns Passed",
			payload: d.Payload{
				Policies: &d.PoliciesData{
					AllowedLocations: &d.AllowedLocationsPolicy{
						Assigned:         true,
						AllowedLocations: []string{"eastus", "westus"},
					},
				},
			},
			wantResult: gemara.Passed,
		},
		{
			name: "policy not assigned returns Failed",
			payload: d.Payload{
				Policies: &d.PoliciesData{
					AllowedLocations: &d.AllowedLocationsPolicy{
						Assigned: false,
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "policy assigned but DoNotEnforce returns Failed",
			payload: d.Payload{
				Policies: &d.PoliciesData{
					AllowedLocations: &d.AllowedLocationsPolicy{
						Assigned:         true,
						EnforcementMode:  ptr("DoNotEnforce"),
						AllowedLocations: []string{"eastus"},
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "policy assigned but no locations configured returns Failed",
			payload: d.Payload{
				Policies: &d.PoliciesData{
					AllowedLocations: &d.AllowedLocationsPolicy{
						Assigned:         true,
						AllowedLocations: []string{},
					},
				},
			},
			wantResult: gemara.Failed,
		},
		{
			name: "nil AllowedLocations policy returns Unknown",
			payload: d.Payload{
				Policies: &d.PoliciesData{},
			},
			wantResult: gemara.Unknown,
		},
		{
			name:       "nil Policies returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    false,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := DeploymentRestrictedRegions(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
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
			name:       "empty payload returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "bad",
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

// --- PreventUntrustedKmsKeysForObjectRead ---

func TestPreventUntrustedKmsKeysForObjectRead(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "empty payload returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    42,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := PreventUntrustedKmsKeysForObjectRead(tt.payload)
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
			name:       "empty payload returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    nil,
			wantResult: gemara.Unknown,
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

// --- PreventUntrustedKmsKeysForObjectWrite ---

func TestPreventUntrustedKmsKeysForObjectWrite(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "empty payload returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    false,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := PreventUntrustedKmsKeysForObjectWrite(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- ConfirmHttpRequestFails ---

func TestConfirmHttpRequestFails(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "empty URI returns NotRun",
			payload:    d.Payload{},
			wantResult: gemara.NotRun,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "not a payload",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := ConfirmHttpRequestFails(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- CheckTlsVersion ---

func TestCheckTlsVersion(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "empty URI returns NotRun",
			payload:    d.Payload{},
			wantResult: gemara.NotRun,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    123,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := CheckTlsVersion(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- ConfirmOutdatedProtocolRequestsFail ---

func TestConfirmOutdatedProtocolRequestsFail(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "empty URI returns NotRun",
			payload:    d.Payload{},
			wantResult: gemara.NotRun,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    42,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := ConfirmOutdatedProtocolRequestsFail(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- RedirectUnencryptedTraffic ---

func TestRedirectUnencryptedTraffic(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "valid URI returns Passed",
			payload: d.Payload{
				StorageAccountURI: "https://myaccount.blob.core.windows.net",
			},
			wantResult: gemara.Passed,
		},
		{
			name:       "empty URI returns NotRun",
			payload:    d.Payload{},
			wantResult: gemara.NotRun,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    nil,
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := RedirectUnencryptedTraffic(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// --- ReplicationToUntrustedPrevented ---

func TestReplicationToUntrustedPrevented(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name:       "valid payload returns NeedsReview until a real check exists",
			payload:    d.Payload{},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "wrong type returns Unknown",
			payload:    "bad",
			wantResult: gemara.Unknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := ReplicationToUntrustedPrevented(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

func TestSftpSshV2Enforced(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "SFTP disabled returns NotApplicable",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					IsSftpEnabled: ptr(false),
				},
			},
			wantResult: gemara.NotApplicable,
		},
		{
			name: "nil IsSftpEnabled returns NotApplicable",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{},
			},
			wantResult: gemara.NotApplicable,
		},
		{
			name: "SFTP enabled returns NeedsReview",
			payload: d.Payload{
				StorageAccount: &d.StorageAccountData{
					IsSftpEnabled: ptr(true),
				},
			},
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "nil StorageAccount returns Unknown",
			payload:    d.Payload{},
			wantResult: gemara.Unknown,
		},
		{
			name:       "malformed payload returns Unknown",
			payload:    "wrong",
			wantResult: gemara.Unknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, _ := SftpSshV2Enforced(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v", result, tt.wantResult)
			}
		})
	}
}

// cmkPayload builds a payload with the given encryption key source and
// CMK-required policy state.
func cmkPayload(keySource string, policies *d.PoliciesData) d.Payload {
	return d.Payload{
		StorageAccount: &d.StorageAccountData{
			Encryption: &d.EncryptionData{KeySource: ptr(keySource)},
		},
		Policies: policies,
	}
}

func TestPreventUntrustedKmsKeysForBucketRead_Evidence(t *testing.T) {
	tests := []struct {
		name       string
		payload    any
		wantResult gemara.Result
	}{
		{
			name: "CMK with enforced policy returns Passed",
			payload: cmkPayload("Microsoft.Keyvault", &d.PoliciesData{
				CmkRequired: &d.CmkRequiredPolicy{Assigned: true},
			}),
			wantResult: gemara.Passed,
		},
		{
			name: "CMK with audit-only policy returns NeedsReview",
			payload: cmkPayload("Microsoft.Keyvault", &d.PoliciesData{
				CmkRequired: &d.CmkRequiredPolicy{Assigned: true, EnforcementMode: ptr("DoNotEnforce")},
			}),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "CMK without policy assignment returns NeedsReview",
			payload:    cmkPayload("Microsoft.Keyvault", &d.PoliciesData{}),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "CMK with policy data unavailable returns NeedsReview",
			payload:    cmkPayload("Microsoft.Keyvault", nil),
			wantResult: gemara.NeedsReview,
		},
		{
			name:       "platform-managed keys returns Failed",
			payload:    cmkPayload("Microsoft.Storage", nil),
			wantResult: gemara.Failed,
		},
		{
			name:       "missing encryption data returns Unknown",
			payload:    d.Payload{StorageAccount: &d.StorageAccountData{}},
			wantResult: gemara.Unknown,
		},
		{
			name:       "malformed payload returns Unknown",
			payload:    "wrong",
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

func TestPreventUntrustedKmsKeysDelegates(t *testing.T) {
	payload := cmkPayload("Microsoft.Keyvault", &d.PoliciesData{
		CmkRequired: &d.CmkRequiredPolicy{Assigned: true},
	})
	for name, step := range map[string]func(any) (gemara.Result, string, gemara.ConfidenceLevel){
		"object read":  PreventUntrustedKmsKeysForObjectRead,
		"bucket write": PreventUntrustedKmsKeysForBucketWrite,
		"object write": PreventUntrustedKmsKeysForObjectWrite,
	} {
		t.Run(name, func(t *testing.T) {
			result, _, _ := step(payload)
			if result != gemara.Passed {
				t.Errorf("got %v, want Passed", result)
			}
		})
	}
}

// stepCase is one payload and the result a step should give for it.
type stepCase struct {
	name       string
	payload    any
	wantResult gemara.Result
}

func runStepCases(t *testing.T, step gemara.AssessmentStep, cases []stepCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			result, message, _ := step(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v (%s), want %v", result, message, tt.wantResult)
			}
		})
	}
}

func TestPublicBlobAccessDisallowed(t *testing.T) {
	runStepCases(t, PublicBlobAccessDisallowed, []stepCase{
		{"public access disallowed returns Passed", d.Payload{StorageAccount: &d.StorageAccountData{AllowBlobPublicAccess: ptr(false)}}, gemara.Passed},
		{"public access allowed returns Failed", d.Payload{StorageAccount: &d.StorageAccountData{AllowBlobPublicAccess: ptr(true)}}, gemara.Failed},
		{"nil AllowBlobPublicAccess returns Unknown", d.Payload{StorageAccount: &d.StorageAccountData{}}, gemara.Unknown},
		{"nil StorageAccount returns Unknown", d.Payload{}, gemara.Unknown},
		{"wrong type returns Unknown", "not a payload", gemara.Unknown},
	})
}

func TestCustomerManagedKeyUsed(t *testing.T) {
	withKeySource := func(source string) d.Payload {
		return d.Payload{StorageAccount: &d.StorageAccountData{Encryption: &d.EncryptionData{KeySource: ptr(source)}}}
	}
	runStepCases(t, CustomerManagedKeyUsed, []stepCase{
		{"Key Vault key returns Passed", withKeySource("Microsoft.Keyvault"), gemara.Passed},
		{"Microsoft-managed key returns Failed", withKeySource("Microsoft.Storage"), gemara.Failed},
		{"nil KeySource returns Unknown", d.Payload{StorageAccount: &d.StorageAccountData{Encryption: &d.EncryptionData{}}}, gemara.Unknown},
		{"nil Encryption returns Unknown", d.Payload{StorageAccount: &d.StorageAccountData{}}, gemara.Unknown},
		{"nil StorageAccount returns Unknown", d.Payload{}, gemara.Unknown},
		{"wrong type returns Unknown", 42, gemara.Unknown},
	})
}

func TestReplicationStatusReported(t *testing.T) {
	synced := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	withSKU := func(sku string, stats *d.GeoReplicationStats) d.Payload {
		return d.Payload{StorageAccount: &d.StorageAccountData{SKU: &d.SKUData{Name: ptr(sku)}, GeoReplicationStats: stats}}
	}
	runStepCases(t, ReplicationStatusReported, []stepCase{
		{"GRS with last sync time returns Passed", withSKU("Standard_RAGRS", &d.GeoReplicationStats{LastSyncTime: &synced}), gemara.Passed},
		{"GZRS with last sync time returns Passed", withSKU("Standard_GZRS", &d.GeoReplicationStats{LastSyncTime: &synced}), gemara.Passed},
		{"GRS without stats returns NeedsReview", withSKU("Standard_GRS", nil), gemara.NeedsReview},
		{"GRS without last sync time returns NeedsReview", withSKU("Standard_GRS", &d.GeoReplicationStats{}), gemara.NeedsReview},
		{"ZRS returns NeedsReview", withSKU("Standard_ZRS", nil), gemara.NeedsReview},
		{"LRS returns NotApplicable", withSKU("Standard_LRS", nil), gemara.NotApplicable},
		{"unrecognized SKU returns Unknown", withSKU("Standard_XYZ", nil), gemara.Unknown},
		{"nil SKU returns Unknown", d.Payload{StorageAccount: &d.StorageAccountData{}}, gemara.Unknown},
		{"nil StorageAccount returns Unknown", d.Payload{}, gemara.Unknown},
		{"wrong type returns Unknown", "not a payload", gemara.Unknown},
	})
}

func TestSasSteps(t *testing.T) {
	for name, step := range map[string]gemara.AssessmentStep{
		"SasCreationAuditable":    SasCreationAuditable,
		"SasGenerationRestricted": SasGenerationRestricted,
	} {
		t.Run(name, func(t *testing.T) {
			runStepCases(t, step, []stepCase{
				{"shared key enabled returns Failed", d.Payload{StorageAccount: &d.StorageAccountData{AllowSharedKeyAccess: ptr(true)}}, gemara.Failed},
				{"shared key disabled returns NeedsReview", d.Payload{StorageAccount: &d.StorageAccountData{AllowSharedKeyAccess: ptr(false)}}, gemara.NeedsReview},
				{"nil AllowSharedKeyAccess returns Unknown", d.Payload{StorageAccount: &d.StorageAccountData{}}, gemara.Unknown},
				{"nil StorageAccount returns Unknown", d.Payload{}, gemara.Unknown},
				{"wrong type returns Unknown", 42, gemara.Unknown},
			})
		})
	}
}

func TestNoncurrentVersionExpiryReview(t *testing.T) {
	runStepCases(t, NoncurrentVersionExpiryReview, []stepCase{
		{"versioning on returns NeedsReview", d.Payload{BlobService: &d.BlobServiceData{IsVersioningEnabled: ptr(true)}}, gemara.NeedsReview},
		{"versioning off returns NotApplicable", d.Payload{BlobService: &d.BlobServiceData{IsVersioningEnabled: ptr(false)}}, gemara.NotApplicable},
		{"nil IsVersioningEnabled returns Unknown", d.Payload{BlobService: &d.BlobServiceData{}}, gemara.Unknown},
		{"nil BlobService returns Unknown", d.Payload{}, gemara.Unknown},
		{"wrong type returns Unknown", "not a payload", gemara.Unknown},
	})
}

func TestRetentionLockPeriodReview(t *testing.T) {
	withPolicy := func(state string, days *int32) d.Payload {
		return d.Payload{StorageAccount: &d.StorageAccountData{ImmutableStorageWithVersioning: &d.ImmutabilityData{
			Enabled:            ptr(true),
			ImmutabilityPolicy: &d.ImmutabilityPolicy{State: ptr(state), ImmutabilityPeriodSinceCreationInDays: days},
		}}}
	}
	result, message, _ := RetentionLockPeriodReview(withPolicy("Locked", ptr(int32(365))))
	if result != gemara.NeedsReview || !strings.Contains(message, "365 days") {
		t.Errorf("locked policy: got %v (%s), want NeedsReview naming 365 days", result, message)
	}
	runStepCases(t, RetentionLockPeriodReview, []stepCase{
		{"unlocked policy returns NeedsReview", withPolicy("Unlocked", ptr(int32(30))), gemara.NeedsReview},
		{"no immutability returns NeedsReview", d.Payload{StorageAccount: &d.StorageAccountData{}}, gemara.NeedsReview},
		{"nil StorageAccount returns Unknown", d.Payload{}, gemara.Unknown},
		{"wrong type returns Unknown", 42, gemara.Unknown},
	})
}

// TestManualReviewSteps covers the steps for requirements the collected
// data does not show: each asks for review, unless the payload is malformed.
func TestManualReviewSteps(t *testing.T) {
	steps := map[string]gemara.AssessmentStep{
		"IanaPortAssignmentsReview":       IanaPortAssignmentsReview,
		"MutualTlsReview":                 MutualTlsReview,
		"MfaForPortalReview":              MfaForPortalReview,
		"ApiCredentialReview":             ApiCredentialReview,
		"ControlPlaneChangesLogged":       ControlPlaneChangesLogged,
		"CrossTenantAccessReview":         CrossTenantAccessReview,
		"ExistenceHiddenReview":           ExistenceHiddenReview,
		"ManagementPlaneOriginReview":     ManagementPlaneOriginReview,
		"LogSettingChangeReview":          LogSettingChangeReview,
		"ChangeAlertsReview":              ChangeAlertsReview,
		"KeyAlgorithmReview":              KeyAlgorithmReview,
		"KeyRotationReview":               KeyRotationReview,
		"KeyAccessReview":                 KeyAccessReview,
		"BackupImmutabilityReview":        BackupImmutabilityReview,
		"RecentBackupReview":              RecentBackupReview,
		"SasTokenLimitsReview":            SasTokenLimitsReview,
		"PublicAccessSettingChangeReview": PublicAccessSettingChangeReview,
		"AccessTierTransitionReview":      AccessTierTransitionReview,
		"CorsOriginsReview":               CorsOriginsReview,
		"CrossAccountAccessReview":        CrossAccountAccessReview,
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			runStepCases(t, step, []stepCase{
				{"payload returns NeedsReview", d.Payload{}, gemara.NeedsReview},
				{"wrong type returns Unknown", "not a payload", gemara.Unknown},
			})
		})
	}
}

// tlsServer starts a local HTTPS server limited to the given TLS versions and
// makes the TLS steps trust it for the rest of the test.
func tlsServer(t *testing.T, minVersion, maxVersion uint16) d.Payload {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: minVersion, MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tlsRootCAs = pool
	t.Cleanup(func() { tlsRootCAs = nil })

	return d.Payload{StorageAccountURI: srv.URL}
}

// TestTlsStepsRequireTls13 checks CCC.Core.CN01.AR01's TLS steps against real
// handshakes: an endpoint that accepts TLS 1.2 must not pass.
func TestTlsStepsRequireTls13(t *testing.T) {
	steps := map[string]gemara.AssessmentStep{
		"CheckTlsVersion":                     CheckTlsVersion,
		"ConfirmOutdatedProtocolRequestsFail": ConfirmOutdatedProtocolRequestsFail,
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			t.Run("TLS 1.3 only returns Passed", func(t *testing.T) {
				result, message, _ := step(tlsServer(t, tls.VersionTLS13, tls.VersionTLS13))
				if result != gemara.Passed {
					t.Errorf("got %v (%s), want Passed", result, message)
				}
			})
			t.Run("TLS 1.2 at most returns Failed", func(t *testing.T) {
				result, message, _ := step(tlsServer(t, tls.VersionTLS12, tls.VersionTLS12))
				if result != gemara.Failed {
					t.Errorf("got %v (%s), want Failed", result, message)
				}
			})
		})
	}

	// An endpoint offering both negotiates TLS 1.3, so only the handshake
	// limited to TLS 1.2 shows that it still accepts 1.2.
	t.Run("TLS 1.2 and 1.3", func(t *testing.T) {
		payload := tlsServer(t, tls.VersionTLS12, tls.VersionTLS13)
		if result, message, _ := CheckTlsVersion(payload); result != gemara.Passed {
			t.Errorf("CheckTlsVersion: got %v (%s), want Passed", result, message)
		}
		if result, message, _ := ConfirmOutdatedProtocolRequestsFail(payload); result != gemara.Failed {
			t.Errorf("ConfirmOutdatedProtocolRequestsFail: got %v (%s), want Failed", result, message)
		}
	})
}
