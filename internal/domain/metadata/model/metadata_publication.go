package metadatamodel

// MetadataDefinitionPublication carries the tenant boundary required to
// atomically project Identity definitions into operational directories.
type MetadataDefinitionPublication struct {
	TenantID string
}
