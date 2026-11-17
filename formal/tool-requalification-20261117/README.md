# TLAPS requalification, November 17, 2026

The previously pinned asset 733381380 returned HTTP 404 during the audit.
The previously expanded tree was available, and the recovered full archive
was for an older pin. The replacement is GitHub release asset 753937802,
TLAPS native arm64 Darwin at `bf665f4`. Its SHA-256 is
`05945a4e2c72d96a60b180fdb89403b36f9ef7a16d2f247c49667cafffb20318`.

The [old tool lock](old-tools.lock.json) records the original pin. The
[full replay](full-results.json) passed 139 finite-state cases and 14 proof
modules with 932 obligations. The completed lock adds the observed tool
version and official asset creation time. A separate [proof replay](proof-results.json)
from a fresh verified extraction using that lock passed all 14 modules and
932 obligations. The two result inventories contain the same model hashes.
Model assumptions, invariant checks and timeouts follow the existing runner.

All three positive backend controls proved their obligations, and all
three intentionally false controls returned exit 10 with failed obligations.
The [initial control assessment](initial-control-assessor.json) expected
exactly one obligation for a positive result. The logs showed multiple
proved obligations for those controls. The [corrected assessment](backend-controls.json)
checks the proof verdict, no backend errors, and the expected exit codes.

For clean bootstrap from the retained archive cache:

```sh
python3 scripts/formal/fetch.py --cache "$VERIFIED_FORMAL_CACHE" --tools "$NEW_TOOL_DIR"
python3 scripts/formal/check.py --suite full --tools "$NEW_TOOL_DIR" --out "$NEW_RESULT_DIR"
```

The cache contains `753937802` and `tlc-1.7.4.jar`. Bootstrap verifies
both archive digests and every extracted proof-tool file. Formal evidence
applies to these model assumptions and proof backends. The standalone
proof-tool package is qualified for Darwin arm64.
