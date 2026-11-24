# ADR 0005 · Launcher credential delivery

Status: **Proposed — Fable security review and Owner signature required**  
Scope: GOGO-18 / V2-017 (`Refs #18`)

## Context and platform UID model

The launcher must run every agent as the image-owned non-root principal `10001:10001` while preserving the isolation decisions in [ADR 0001](0001-v2-architecture.md): the repository and root filesystem are read-only, all capabilities are dropped, `no-new-privileges` is set, and the network is disabled except for the provider-specific egress socket.

A host bind of a protected login file does not preserve a useful workload identity on all supported daemons. On the qualified Linux rootless guest, host `1000:1000 0600` is visible as namespace `0:0 0600`; agent `1000:1000` maps to different subordinate host IDs and receives `EACCES`. A rootful Linux daemon and Docker Desktop use different mapping layers, so a host UID chosen by `stat(2)` is not a portable workload identity.

The source login remains in the operator trust domain. The delivered copy is a per-turn resource in the selected daemon trust domain. Operator access and control of that daemon remain trusted; this ADR does not claim protection from a malicious operator or daemon.

## Decision

Each admitted turn receives one credential copy in a new daemon-local named volume backed by bounded tmpfs. The volume uses the `local` driver with `type=tmpfs`, `device=tmpfs`, and exactly `nosuid,nodev,noexec,size=1048576`. A pre-existing name, a non-local driver, changed labels/options, or a non-tmpfs mount is rejected. The name and labels bind the slot nonce and attempt; the launcher keeps credential bytes and digests out of labels, names, logs, Docker configuration, argv, history, inventory and diagnostic artifacts. In token mode the Claude child receives the value through its private `CLAUDE_CODE_OAUTH_TOKEN` environment variable.

The launcher opens the selected source once with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, validates the same leaf inode with `lstat`/`fstat`/`lstat`, bounds a normal login to 1 MiB, and streams exactly the validated byte count from that FD through the helper's dedicated stdin. It re-runs `fstat` after the stream and rejects inode or size drift. Normal provider login keeps the existing rule: regular file, owner is not root, group/other bits are zero, and size is positive. A Claude token additionally requires the current non-root operator UID, exact mode `0600`, and 32–4096 bytes. The source is never changed or chowned. The open FD is closed after delivery or on every pre-start failure.

Node does not expose a portable `openat(2)`/directory-FD-relative traversal. The implementation therefore does **not** claim that holding and rechecking parent FDs defeats a privileged parent swap that is replaced and restored between observations. It rejects symlink leaves and observed parent drift, while operator/root mutation of a credential path remains inside the trusted operator domain. A future native `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` helper is the recommended hardening if that trust boundary changes.

The deployment authorizes each tenant/provider pair before the launcher opens a source. With `credentialBindings`, the chosen entry supplies the entire source. A Claude entry with only an operator home selects that home's `.claude/.credentials.json`. An explicit token file selects token mode. When the table is absent, compatibility with a preprovisioned single-tenant deployment requires an existing `<provider>.tenant.json` in the protected inventory directory naming the exact provider and tenant. Review legacy files created by first-use enrollment before upgrading. A fresh state requires operator provisioning. A missing or mismatched binding on either path raises `PreStartLauncherError`. The activity reports `provider_unavailable`, disposes its snapshot and releases its own claim. Sharing a login requires an explicit decision for each tenant.

A pinned trusted image is used in the same daemon and user-namespace mapping as the agent for both lifecycle containers:

- A holder starts before the copy, mounts the volume read-only, verifies tmpfs, runs as `10001:10001`, and keeps the mount alive until the agent has stopped.
- A single-purpose helper has `--network=none`, read-only rootfs, exact `no-new-privileges`, `--cap-drop=ALL`, and only `--cap-add=CHOWN`. It runs as namespace root solely to create one exclusive regular file at mode `0600`, copy dedicated stdin, `fchown(fd,10001,10001)`, re-`fstat`, fsync, and exit. Only the new volume is writable. The launcher uses `create`, inspects its image, command, binding, user, mount direction, network, rootfs and exact capability/security options **before** sending credential stdin, then uses `start --attach --interactive`, re-inspects the exit, removes it, and proves absence before agent start.

The agent always runs as `10001:10001`. It mounts the credential volume at `/run/turn-login` with `readonly,volume-nocopy`; the only allowed leaf is `provider-auth` or `provider-token`. The launcher uses `create`, inspects the exact stopped container and all mounts/security controls, and only then sends the prompt to `start --attach --interactive`. The tracked agent entrypoint itself verifies tmpfs, owner `10001:10001`, mode `0600`, bounded non-empty size, readable access, and denied write access before provider execution. There is no second untracked credential-probe or diagnostic container. Claude still opens its delivered token with `O_NOFOLLOW` and repeats the UID/mode/size/content checks. Scratch remains a separate bounded tmpfs owned by `10001:10001` at mode `0700`.

## Inventory, stop, quarantine, and receipts

Before creating a Docker resource, the launcher durably publishes an `intent` record containing the daemon, tenant, provider, request, slot nonce, attempt, lease ID/epoch, pinned image, resource names, agent command identity, source class and byte count. It never records source path, bytes, environment, or a credential digest.

Each inventory instance holds one SQLite connection in a `BEGIN EXCLUSIVE` transaction on the stable `.owner.sqlite` inode. A second connection, including one in the same process, fails before it can scan files or dispatch. Process exit releases the host file lock. New contenders acquire it through SQLite without reading or unlinking another contender's lock. The atomic owner metadata records PID and Linux boot ID plus kernel process start ticks. On macOS it records process start time and the boot session UUID when readable. A restricted host records a null boot ID. These fields support diagnosis. The SQLite lock determines ownership.

All workers sharing this state must run on one host, on a local filesystem supporting SQLite locking, in the **same PID namespace**, with stable directory and database inodes. Drain older binaries before switching lock protocols or rolling back. Under the new exclusive lock, migration archives a legacy PID marker only on `ESRCH`. Empty, unreadable or possibly live markers keep admission closed. The operator must investigate these with all workers drained. Keep one launcher instance alive through recovery, dispatch and cleanup. Recovery is single-flight, skips live slot nonces and completes before a waiting start proceeds. Cleanup waits for the in-flight start and runs once. Within this exclusive writer boundary, revision, attempt, lease ID and epoch fence JSON updates.

Effects checks the live PostgreSQL lease and writes the physical start marker. At each Docker creation or start, including both stdin transfers, the launcher calls back into Effects. It checks the same scoped lease ID, held state, epoch and expiry against database time, verifies the same pending started attempt and checks cancellation before submitting the command. Cleanup can still remove proven resources after lease revocation. A lease check and the subsequent Docker RPC are separate operations. Revocation after the check can race an already authorized command. The configured daemon socket and its routing must stay stable across the turn and its removal proofs. Daemon ID checks on separate CLI connections depend on that operational invariant.

Each create is preceded by its durable dispatch bit. A consistent `intent` with every bit false, all three container IDs null and no removal evidence proves that the launcher never dispatched. Only this case can mint a new release receipt without consulting Docker. Contradictory IDs, dispatch order or pre-dispatch phase keep the record quarantined. After dispatch, cleanup and recovery use the same volume proof. A matching owned volume can be removed and its absence verified. An absent volume with holder dispatch already recorded has durable evidence that the earlier volume create completed. With only volume dispatch recorded, repeated empty observations cannot settle a lost create acknowledgement. The slot stays closed until the exact labeled volume appears and is verifiably removed, or an operator completes incident recovery. A legacy volume-only terminal receipt without the new removal witness is quarantined on replay. Previously consumed legacy receipts require an operator inventory audit at upgrade.

An agent ID returned by create becomes eligible for removal only after ownership verification. An initial failed inspect quarantines the agent. A recovered agent that is still present requires its recorded successful identity check and matching immutable ID. Older or ambiguous live agents require operator inspection. Each cleanup step checks the daemon and uses bounded Docker calls. Failed inspect can establish absence only with an uninterrupted nonzero exit, empty stdout or JSON `[]`, an exact-name missing-object error (including `get <name>: no such volume`), and an independent successful empty exact-filter list. Timeout and malformed output keep the state unknown.

The receipt reaches `released` before slot release. Startup replay deletes only the exact provider, tenant, request and nonce still in state `held` in the DELETE itself. On a later startup it discards valid released receipts whose nonce no longer owns the slot. Quarantine evidence stays available to the operator. The inventory directory is launcher-owned with mode `0700`. Startup cleans stale temporary files under the lock and renames malformed JSON to `.quarantined`. Removing a local credential copy leaves provider-side revocation to the incident operator.

To clear quarantine, an operator closes admission, confirms the configured daemon ID, inventories containers by exact name plus `gogo.v2.turn`/`gogo.v2.attempt` labels, verifies the pinned image/command/mount/security identity, removes verified agent/helper/holder objects, verifies absence, validates and removes the exact labeled tmpfs volume, and archives the quarantined inventory evidence. Any mismatch stays quarantined and requires provider credential revocation. Admission reopens only after the slot is explicitly repaired/released and a clean reconciliation pass completes.

This extends ADR 0001 §§1 and 3 for restricted CLI execution, follows [ADR 0002](0002-workspace-and-ci.md) for exact-head CI evidence, and follows G5/V2-017 verified-stop semantics for quarantine and release ordering.

## Rejected alternatives

- Running the agent as `0:0` (C2) is rejected. Root has different meaning on rootful daemons, retains inode-owner DAC access on the rootless guest, and violates the Claude token guard.
- `--userns=host`, inferred subordinate IDs, or platform-specific UID configuration are rejected as non-portable and do not prove that the runtime principal can read the mounted inode.
- Relaxing modes, adding group/ACL access, chowning the source, granting the agent `DAC_OVERRIDE`, or weakening the Claude checks is rejected.
- Passing payload through Docker argv, environment, config, labels, logs, or a prompt/stdin shared with the agent is rejected.

## Verification and promotion evidence

The same exact head must preserve repository/rootfs read-only, capability drop, NNP, resource limits, network deny and provider-specific egress while running synthetic Codex login, Claude credentials and Claude token canaries.

| Lane | Required evidence |
| --- | --- |
| Linux guest rootless | Real user service, daemon security options and UID/GID maps; pinned image digest; source and delivered stat; tmpfs and RO mount flags; helper capability set; direct launcher and Temporal G2-02 success; redacted cleanup receipt. |
| CI Linux rootful | Non-root agent on a confirmed rootful daemon; the same launcher shard and negative controls; workspace/fairness/egress/quarantine preserved. |
| macOS Docker Desktop | Real Desktop socket and file sharing path; Engine/Desktop version; Linux VM view of source delivery, UID, mount flags and verified cleanup. |

Every lane must test two distinguishable slots, sequential tenants on one provider, cross-slot denial, source symlink/owner/mode rejection, source swap resistance, duplicate volume name, wrong driver/options, missing `chown`, RW agent mount, surplus helper capability, abort before/after copy, create-before-start cancellation, open FD during cancellation, lost daemon acknowledgement, and canary absence from inspect output, TAP, logs and history. Provider-real CLI tests require a separately authorized Owner window; synthetic canaries do not authorize real login use.

The historical FAIL-before is guest run `45258700352` at `9211a6f2d38f3938720365e72ceecdbb608a3990`: both direct launcher and Temporal G2-02 failed opening `/provider-auth` with `EACCES`. This ADR does not promote the change until PASS-after evidence exists for all required lanes. The unrelated failing `v2/check` slot in that acceptance run remains a separate open diagnosis.

## Rollback

Close launcher admission, drain turns whose verified-stop receipts are complete, and quarantine every ambiguous turn. Restore the previously qualified compatible launcher and image pins only after confirming no current credential volume, helper, holder, agent, or unverified inventory remains on the selected daemon. Reopening requires the prior image/launcher pair's recorded lane evidence; rollback never permits C2, weaker file modes, source chown, `DAC_OVERRIDE`, or an unpinned helper.

## Required review and Owner signature

Review and evidence for the code this ADR describes, which is identical to head `f5e5be12336748a531c0971b6e550626adebbb6b` (the commit that signs this digest changes this ADR file only):

- Hosted rootful CI (real Docker daemon) is green 11/11 on `f5e5be12336748a531c0971b6e550626adebbb6b`, CI run `45337144457`, including `integration-launcher`, `integration-postgres` and `integration-temporal-lifecycle`.
- Fable security re-read of `f5e5be1` (after the Astra SA fix and the test expectation correction) returned `clean`: no P0, P1 or P2. S-12, S-13 and S-14 are fixed. The three new P3 findings are S-15 (an agent that was created but fails its first inspect is quarantined, so its credential copy stays on the daemon until an operator removes it), S-16 (a tenant with no binding briefly holds the provider slot on each attempt before `prepare` rejects it, with no quarantine and no Docker call) and S-17 (this section; fixed by this text).
- Not yet qualified on this head: the Linux guest rootless lane (the lane of the original `EACCES` failure) and Docker Desktop. Promotion of this change to those lanes requires the corresponding evidence listed above; this signature does not substitute for it.

Fable reviews the exact head, and re-reviews on any later change, for source-FD races, helper privilege and image binding, cross-slot mounts, secret residue and inspection exposure, late creates, restart reconciliation, and release ordering.

After that review, the Owner signs the digest of this file and explicitly accepts:

1. the operator and selected Docker daemon as the remaining trusted domain;
2. namespace-root use only inside the pinned helper with sole `CHOWN` capability, never for the agent;
3. the bounded daemon tmpfs copy and the stated host/VM swap, backup and dump residual risks;
4. durable inventory and quarantine retention until verified removal, including operational reconciliation ownership;
5. the exact helper/agent image pins and separate promotion evidence for rootless guest, rootful CI and Docker Desktop;
6. any bounded window for real Codex/Claude login verification; and
7. rollback by closing admission and draining/quarantining before restoring a qualified compatible pair; and
8. the exact tenant/provider-to-login map, including intentional sharing, and which trusted principals may modify every credential path component pending FD-relative traversal;
9. same-host, same-PID-namespace local locking, stable Docker endpoint, drained protocol migration, review of legacy bindings and receipts, and the lease-check-to-RPC interval; and
10. the two bounded residuals S-15 and S-16 above: a quarantined agent that failed its first inspect keeps its credential copy on the daemon until an operator reconciles it, and an unmapped tenant briefly holds the provider slot on each attempt before being rejected.

## Dispositions

| Decision record | Architect | Security | Owner |
| --- | --- | --- | --- |
| ADR 0005, launcher credential delivery | Proposed by Astra design | Fable re-read of `f5e5be1`: `clean` (P3 only) | Pending digest-bound signature |
