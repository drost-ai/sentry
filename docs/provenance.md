# Source provenance

## Baseline

- Repository: `github.com/drost-ai/sentry` (local checkout `/workspace/drost/sentry`).
- Baseline commit: `f0a5e76` ("docs: clarify Sentry delivery milestones and
  agent interoperability"), containing only `README.md` and `.gitignore`.
- Implementation branch: `claude/e01-platform-foundation`, created from that
  baseline.

## Predecessor inspection

The predecessor `security-gateway` repository (local checkout, commit
`ca6760fb611a8aed4862388bb9b2b3ae3aa8cccc`, 2026-10-19) was inspected
read-only. It carries no LICENSE file; it is Drost-owned code. Its Git history
was not imported and nothing was modified there.

| Predecessor component | Disposition | Notes |
| --- | --- | --- |
| `caddycapture` (Caddy capture middleware) | Concepts adapted, no code copied | Tee-reader request capture, deferred-close drain of prefix-consumed bodies, response recorder preserving `Flusher`/`Hijacker`, and separation of forwarded-IP claims from the peer address informed `internal/gateway/capture`. The predecessor wrote plaintext body files and drained without bounds; Sentry re-implements capture into an encrypted spool with bounded draining. |
| `internal/defender` HTTP rules | Concepts adapted, no code copied | Rule classes (command-injection attempts, server-effect consequences with reflection control, scanner bursts) informed the generic deterministic rules in `internal/detect`. Predecessor target/challenge-specific logic is excluded. |
| `cmd/drostctl`, `internal/product` | Concepts only | The validate/plan/apply/status lifecycle shape is reused in name; implementation is new. |
| `defender-agent`, `defender-console`, investigator code, private agent-core | Excluded | Private agent/runtime code is not part of the platform. |
| `config/`, `deploy/`, `hardening/`, `docs/*qualification*`, `testdata` | Excluded | Target operational configuration, real evidence, transcripts and challenge machinery are not imported. |
| `internal/challengegroundtruth` and challenge commands | Excluded | Challenge/ground-truth machinery never becomes a detector input. |

If a later change ports predecessor code verbatim, add a row naming the exact
file, source commit and license/ownership basis before merging.
