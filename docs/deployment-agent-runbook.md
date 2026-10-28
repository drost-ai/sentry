# Deployment-agent runbook

This runbook is for an automated deployment agent installing or operating
the customer Compose preview, and for a person who wants to follow the
same decisions literally. It is the decision tree behind
[installing Drost Sentry](customer-installation.md). Sentry contains no
deployment agent and needs none.

A deployment agent is not a runtime agent. Runtime agents (yours, a third
party's or Drost's) use the public HTTP API or the MCP bridge under a
standing grant and never get deployment authority. A deployment agent runs
`drostctl` on the host with the installing user's Docker access, which is
host-administrator power: treat it as an administrator and give it only
this runbook's commands.

## Boundaries

**May run** (and parse the JSON output of):

| Command | Mutates | Notes |
| --- | --- | --- |
| `drostctl release verify -dir R -policy P -arch all` | no | |
| `drostctl discover -project NAME -json` | no | |
| `drostctl preview contract -json`, `drostctl profile adapters` | no | The supported matrix and adapters |
| `drostctl profile draft …`, `drostctl profile validate -profile F` | writes the profile file only | |
| `drostctl install plan -profile F -out plan.json` | writes the plan file only | |
| `drostctl install status|doctor|checkpoints -profile F [-json]` | no | |
| `drostctl deps list|verify|status` | no | |
| `drostctl emergency status -profile F` | no | |
| `drostctl install prepare -profile F -plan plan.json` | yes | after approval gate 1 |
| `drostctl install app-change -profile F -out change.json` | writes the change file only | |
| `drostctl install cutover -profile F -plan plan.json -app-change change.json` | yes | after approval gate 2 |
| `drostctl install verify -profile F` | a scoped, released control under the verifier's grant | |
| `drostctl install support-bundle -profile F -out FILE` | writes the bundle only | |
| `drostctl deps fetch|load` | engine images and the cache directory | only when the human chose offline acquisition |
| `drostctl agent create|list|test` | principals and grants | after approval gate 3 |

**Must not:** edit files under the state directory or the generated
Compose projects; run `docker` or `docker compose` against Sentry's or
the application's projects; write or run a script that turns a refusal
into a pass; pull an image by tag; patch, rebuild or replace Sentry
binaries; edit the application's files except as the reviewed change plan
does; open host ports or firewall rules; hold or use the operator
restoration private key (`emergency activate|end` are the operator's);
create principals or grants outside the profile and `drostctl agent`;
run `remove`, `purge`, `recover`, `backup` or rollbacks without an
explicit instruction for that operation.

**Asks the human for:** the release directory and trust policy (and
acceptance of an evaluation class), the application's Compose project
(and service, network, port if discovery finds several), the hostname and
client port, the client listen address, the TLS source and files, client
authentication and its files, the capture-failure policy, the catalog,
dependency acquisition, the operator restoration public key, the profile
owner, and every approval below.

## Decision tree

Each step names the command, how to read its result, and where to go.
**STOP** means: report the result (see [Reporting](#reporting)) and wait
for the human; never improvise around it.

1. **Release.** `release verify`. Non-zero: STOP (`release-unverified`,
   with the message). `class` other than `official`: continue only if the
   human accepted that class for this installation.
2. **Host and application.** `discover -json`.
   - `eligibility.status` `ineligible`: STOP (`unsupported`, with
     `reasons`).
   - `development_only`: continue only if the human said this is an
     evaluation; label every later result development evidence.
   - Any diagnostic with `severity` `unsupported` or `error` whose
     `subject` is `host`, the project or the chosen service: STOP with its
     `code`, `message` and `repair`.
   - `sentry_installations` already holds this installation name: this is
     an existing installation; go to [Operating](#operating).
3. **Choices.** Ask for the inputs above that discovery cannot answer.
   Never choose TLS, client authentication, the capture-failure policy or
   grants on the human's behalf.
4. **Draft.** `profile draft … -out customer-profile.json`. Non-zero
   ("no supported profile can be drafted"): STOP with every listed
   reason. Otherwise show the human the `explanation` and the
   `confirm_before_plan` items; change only fields the human specifies
   (typically `target` and `clients`).
5. **Validate.** `profile validate`. Errors name the field: fix only with
   values the human gives; an error about the topology itself is STOP
   (`unsupported`).
6. **Plan, approval gate 1.** `install plan -out plan.json`. Show the
   human the plan: release and class, ports and addresses, TLS, ownership
   (owned, joined, changed, untouched), privileges, dependencies and their
   acquisition, coverage limits, standing grants. Continue only on
   approval of this exact plan file.
7. **Prepare.** `install prepare -plan plan.json`. On failure read
   `install checkpoints`: run the same command once more (it resumes and
   checks the state of an interrupted step). Failing again at the same
   step: STOP with `install doctor -json` and a support bundle.
8. **Application change, approval gate 2.** `install app-change -out
   change.json`. Show the diff and the adapter's application settings
   (from the plan); the human makes the settings in the application's own
   configuration and approves the change (or makes the change and chooses
   `manual`).
9. **Cutover.** `install cutover -plan plan.json -app-change change.json`.
   On failure drostctl has already restored the application's files and
   exposure: STOP with its output and `install doctor -json`.
10. **Verify.** `install verify`. Every check `true`: continue. Any
    `false`: STOP with the report and `install doctor -json`.
11. **Agents, approval gate 3 (optional).** Only for agents the human
    names, with the capabilities and constraints the human approves:
    `agent create`, then `agent test`.
12. **Done.** Report `completed` with the verify report, `install status`
    and the plan digest.

## Operating

- **Health.** `install status -json` and `install doctor -json`; report
  problems with their repairs. A repair that is an operator action
  (certificate files, an emergency restoration, a rollback) goes to the
  human.
- **Upgrade or rollback.** On instruction: verify the new release (step
  1), the human updates `release.dir` and `revision`, then steps 6 and 7.
  A refused release change (no upgrade path, a catalog schema downgrade, a
  failed canary) is STOP: nothing was changed. A plan whose release change says
  `planned_maintenance` (the front door is recreated: up to 30 seconds
  without new connections, established connections closed) is shown to
  the human, who confirms the maintenance window before step 7; without
  that confirmation, STOP.
- **Certificate rotation.** The human places the files; steps 6 and 7.
- **Outage.** Report `install status` (front door cannot reach the
  gateway, platform unreachable) and `emergency status`. Restoration is
  the operator's decision and key; afterwards check that
  `install status` shows the coverage-loss audit reconciled and no
  coverage not restored.

## Reporting

Report every STOP and the end of a run with the exact command, its exit
status, the step, and drostctl's own result: the diagnostic `code`,
`message` and `repair`, the refusal reasons, the failing check names and
the paths of saved outputs (plan, change, verify report, support
bundle). Quote drostctl's words; do not reinterpret an `unsupported`
result as something that can be worked around. A configuration drostctl
does not support stays unsupported until a supported profile, adapter or
release exists; for an application without an adapter, the path is a
[separately reviewed adapter proposal](adapters.md#applications-without-an-adapter).
