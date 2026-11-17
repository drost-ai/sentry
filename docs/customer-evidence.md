# Customer qualification records

## Early Compose foundation

The foundation and edge runs exercised the Compose and native reference
installations, application capture, evidence delivery, edge attribution,
policy application, and operator recovery in the declared preview scopes.
The custody runs added encrypted archive publication, preservation, and
restore evidence. These runs establish the behavior of the named reference
paths. Deployment differences and qualifications are recorded in the
[preview contract](preview-contract.md) and [custody contract](e03-custody-contract.md).

## Compose preview

CP-15 exercised the Gitea and ntfy reference applications on the exact
operating system, Docker Engine, Compose, and storage combination in the
[support matrix](support-matrix.md). CP-17 independently accepted the
local Compose preview at rc.25. G-09 records that scope. The release gates
track additional readiness requirements.

### Development host

Gitea and ntfy were also exercised on the Docker Desktop development tuple
in the support matrix. This supports development and evaluation on that
tuple. Supported installation eligibility follows the preview contract.

## Reference capacity

G-11 independently accepted candidate `1f831ec` on November 16, 2026 for
`capacity-4c8g-r1` with ordinary HTTP, one catalog writer, local archive and
PostgreSQL 17 using `capacity-4c8g-v2`. The profile uses four CPUs and 8 GiB.
The workload was 100 complete 4 KiB request and response exchanges per
second, with about 765 base sensor records per second plus probes.
Independent review checked the package and run seals, rebuilt the three
Linux/amd64 binaries byte-for-byte, repeated the eight assessments, and
checked the database crash offer ledger.

The cases covered fresh and aged steady runs and repeats, protection
ordering, a bounded burst, a producer stall, finite overload and a
PostgreSQL process crash in the benchmark topology. The two aged runs
retired over 2.02 million logical raw and derived records each against
about 1.87 million required. Healthy runs had zero protection-capacity
refusals. The [supported configuration](supported-configuration.md)
describes the exact limits. Each topology, storage-provider, hardware and
retention extension needs its own evidence.

## Engineering measurements

The prechange delivery baseline, catalog and storage diagnostics, formal
checks, archive-reader and upgrade observations informed the engineering
contracts. Measurements apply to their original configurations and test
conditions. Use the reference capacity record above for the accepted load
envelope and the installation and recovery guides for operational procedures.

## Dependency screening

The release ledger records the revision associated with each dependency
screen. An official release requires screening at its own release commit,
plus disposition of any findings. The [dependency inventory](dependencies.md)
lists the components and their scopes.
