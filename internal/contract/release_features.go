package contract

// PlatformFeatureObservationSizing identifies installed observation-only sizing.
const PlatformFeatureObservationSizing = "observation_sizing_v1"

// PlatformFeatureIsolatedSizingReport identifies the private report runner.
const PlatformFeatureIsolatedSizingReport = "isolated_sizing_report_v1"

// PlatformFeatureGatewayQualificationPeaks declares the opt-in capture meter.
const PlatformFeatureGatewayQualificationPeaks = "gateway_qualification_peaks_v1"

// PlatformFeatureTLSChannelBinding identifies the matched gateway/platform
// support for opted-in TLS channel commitments in captured v2 evidence.
const PlatformFeatureTLSChannelBinding = "tls_channel_binding_v1"

// PlatformFeatureMaterializedBackup identifies the opt-in PostgreSQL backup
// source reader and its managed-role resource policy.
const PlatformFeatureMaterializedBackup = "postgresql_materialized_backup_v1"
