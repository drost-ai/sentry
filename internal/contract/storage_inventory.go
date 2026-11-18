package contract

import "time"

const StorageInventoryFormat = "drost.sentry.storage-inventory.v1"

// StorageInventory is a point-in-time host observation for customer sizing.
// The current installation and any supplied requirement are tied to the report.
type StorageInventory struct {
	Format       string              `json:"format"`
	At           time.Time           `json:"at"`
	Installation string              `json:"installation"`
	DockerDaemon string              `json:"docker_daemon,omitempty"`
	Status       string              `json:"status"`
	Paths        []StoragePath       `json:"paths"`
	Filesystems  []StorageFilesystem `json:"filesystems"`
}

type StoragePath struct {
	Role           string `json:"role"`
	Path           string `json:"path,omitempty"`
	Device         string `json:"device,omitempty"`
	ContainerMount string `json:"container_mount,omitempty"`
	Status         string `json:"status"`
	Detail         string `json:"detail,omitempty"`
	RequiredBytes  uint64 `json:"required_bytes,omitempty"`
}

type StorageFilesystem struct {
	Device         string   `json:"device"`
	Roles          []string `json:"roles"`
	TotalBytes     uint64   `json:"total_bytes"`
	AvailableBytes uint64   `json:"available_bytes"`
	RequiredBytes  uint64   `json:"required_bytes"`
}
