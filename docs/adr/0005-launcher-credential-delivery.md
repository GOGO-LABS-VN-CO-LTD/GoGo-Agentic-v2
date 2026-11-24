# ADR 0005 · Launcher credential delivery

Status: **Proposed — Fable security review and Owner signature required**  
Scope: GOGO-18 / V2-017 (`Refs #18`)

## Context and platform UID model

The launcher must run every agent as the image-owned non-root principal `10001:10001` while preserving the isolation decisions in [ADR 0001](0001-v2-architecture.md): the repository and root filesystem are read-only, all capabilities are dropped, `no-new-privileges` is set, and the network is disabled except for the provider-specific egress socket.

A host bind of a protected login file does not preserve a useful workload identity on all supported daemons. On the qualified Linux rootless guest, host `1000:1000 0600` is visible as namespace `0:0 0600`; agent `1000:1000` maps to different subordinate host IDs and receives `EACCES`. A rootful Linux daemon and Docker Desktop use different mapping layers, so a host UID chosen by `stat(2)` is not a portable workload identity.

The source login remains in the operator trust domain. The delivered copy is a per-turn resource in the selected daemon trust domain. Operator access and control of that daemon remain trusted; this ADR does not claim protection from a malicious operator or daemon.

## Decision

Each admitted turn receives one credential copy in a new daemon-local named volume backed by bounded tmpfs. The volume uses the `local` driver with `type=tmpfs`, `device=tmpfs`, and exactly `nosuid,nodev,noexec,size=1048576`. A pre-existing name, a non-local driver, changed labels/options, or a non-tmpfs mount is rejected. The name and labels bind the slot nonce and attempt; no credential bytes or digest enter labels, names, logs, Docker configuration, argv, environment, history, inventory, or test artifacts.

The launcher opens the selected source once with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, validates the same leaf inode with `lstat`/`fstat`/`lstat`, bounds a normal login to 1 MiB, and streams exactly the validated byte count from that FD through the helper's dedicated stdin. It re-runs `fstat` after the stream and rejects inode or size drift. Normal provider login keeps the existing rule: regular file, owner is not root, group/other bits are zero, and size is positive. A Claude token additionally requires the current non-root operator UID, exact mode `0600`, and 32–4096 bytes. The source is never changed or chowned. The open FD is closed after delivery or on every pre-start failure.

Node does not expose a portable `openat(2)`/directory-FD-relative traversal. The implementation therefore does **not** claim that holding and rechecking parent FDs defeats a privileged parent swap that is replaced and restored between observations. It rejects symlink leaves and observed parent drift, while operator/root mutation of a credential path remains inside the trusted operator domain. A future native `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` helper is the recommended hardening if that trust boundary changes.

Credential selection is authorized before the source is opened. A deployment may provide an explicit tenant/provider binding to an operator home or Claude token. Without that resolver, the durable state directory binds each provider to the first tenant and rejects every different tenant; it is deliberately single-tenant. Multi-tenant admission must remain closed until every tenant is explicitly mapped, even when multiple tenants intentionally share one login.

A pinned trusted image is used in the same daemon and user-namespace mapping as the agent for both lifecycle containers:

- A holder starts before the copy, mounts the volume read-only, verifies tmpfs, runs as `10001:10001`, and keeps the mount alive until the agent has stopped.
- A single-purpose helper has `--network=none`, read-only rootfs, exact `no-new-privileges`, `--cap-drop=ALL`, and only `--cap-add=CHOWN`. It runs as namespace root solely to create one exclusive regular file at mode `0600`, copy dedicated stdin, `fchown(fd,10001,10001)`, re-`fstat`, fsync, and exit. Only the new volume is writable. The launcher uses `create`, inspects its image, command, binding, user, mount direction, network, rootfs and exact capability/security options **before** sending credential stdin, then uses `start --attach --interactive`, re-inspects the exit, removes it, and proves absence before agent start.

The agent always runs as `10001:10001`. It mounts the credential volume at `/run/turn-login` with `readonly,volume-nocopy`; the only allowed leaf is `provider-auth` or `provider-token`. The launcher uses `create`, inspects the exact stopped container and all mounts/security controls, and only then sends the prompt to `start --attach --interactive`. The tracked agent entrypoint itself verifies tmpfs, owner `10001:10001`, mode `0600`, bounded non-empty size, readable access, and denied write access before provider execution. There is no second untracked credential-probe or diagnostic container. Claude still opens its delivered token with `O_NOFOLLOW` and repeats the UID/mode/size/content checks. Scratch remains a separate bounded tmpfs owned by `10001:10001` at mode `0700`.

## Inventory, stop, quarantine, and receipts

Before creating a Docker resource, the launcher durably publishes an `intent` record containing the daemon, tenant, provider, request, slot nonce, attempt, lease ID/epoch, pinned image, resource names, agent command identity, source class and byte count. It never records source path, bytes, environment, or a credential digest. A live-process PID lock gives one worker process exclusive ownership of `credentialState`; stale locks may be reclaimed only after the recorded PID is proven dead. Revision compare-and-swap on every record update fences a stale launcher if reconciliation advances its record. A durable pre-dispatch phase precedes every volume/container create or start; atomic lifecycle updates then bind returned identities before secret/prompt input is sent.

Each Docker create/inspect/start/remove step has a bounded step timeout; provider execution retains its separate launch timeout. Cleanup reuses exact identity reconciliation for agent, helper and holder, verifies their absence on the same daemon, validates and removes the exact volume, revalidates the daemon, then proves absence from a successful well-formed `volume inspect` response. Timeout, malformed output and any non-canonical error are unknown state, never absence. The durable record reaches `released` only after all four verified-removal bits are true. This receipt is written before the caller releases the provider slot, and startup replays it only when the matching slot holder is still `held`.

The inventory directory must be owned by the launcher UID with mode `0700`; stale `.tmp` files are removed at startup. A malformed record is atomically renamed with `.quarantined` and does not crash the worker. Abort, timeout, restart, lost acknowledgement, late create, ambiguous identity, malformed inventory, or unverified removal leaves the record/file and provider slot closed for operator review. Reconciliation runs before new admission, is idempotent, compares the exact tenant/provider/request/nonce/command binding, and may release only after the same proof. Removing the local copy does not revoke a credential already disclosed to a provider; provider revocation is a separate incident action.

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

Fable independently reviews the exact head for source-FD races, helper privilege and image binding, cross-slot mounts, secret residue and inspection exposure, late creates, restart reconciliation, and release ordering.

After that review, the Owner signs the digest and explicitly accepts:

1. the operator and selected Docker daemon as the remaining trusted domain;
2. namespace-root use only inside the pinned helper with sole `CHOWN` capability, never for the agent;
3. the bounded daemon tmpfs copy and the stated host/VM swap, backup and dump residual risks;
4. durable inventory and quarantine retention until verified removal, including operational reconciliation ownership;
5. the exact helper/agent image pins and separate promotion evidence for rootless guest, rootful CI and Docker Desktop;
6. any bounded window for real Codex/Claude login verification; and
7. rollback by closing admission and draining/quarantining before restoring a qualified compatible pair; and
8. the current source-path trust boundary and tenant-to-login bindings. The recommended production choice is an explicit resolver for every admitted tenant; the fallback remains single-tenant and must not be widened by operator convention alone.

## Dispositions

| Decision record | Architect | Security | Owner |
| --- | --- | --- | --- |
| ADR 0005, launcher credential delivery | Proposed by Astra design | Pending Fable exact-head review | Pending digest-bound signature |
