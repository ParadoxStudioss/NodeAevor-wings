# NIXIE — Stage 07 local development completion

Status: DEVELOPMENT_DONE under owner-approved local-only scope. Release: NOT_QUALIFIED.

## Exact source revision

- Product: wings
- Local commit: 242b7a8f3cfee1569ee51e7365553f238ff29c76
- Git tree: b8779bc1ebfbb32067b2e403905be71472113d47
- Predecessor: 5c94a4052aa9ee82a78ec1016f81b8e68a7377ea
- Binary-safe incremental patch SHA-256: 067378926db3e990458fa47ae6ec1a03f80b97db13c49d6ccbc4c9bfcd1c25ba
- Exact independent patch reconstruction passed.

## Execution

Implement private durable file vault, quotas and retention, actor-bound write-ahead receipts, version capture and reviewed trash, exclusive atomic publication, checksum-staged transfers, pinned-key SFTP, reviewed HTTPS and authenticated immutable GitHub object retrieval with manifest approval.

## Validation

232 Go files parsed; 21 pure file/console/remote policy tests passed with race detection (9 new); 71 new static boundaries; disposable Linux no-replace syscall fixture and predecessor protected-path checks passed.

All six work packages have bounded implementations. Original 195 historical migrations, nine additive migrations and locked dependencies preserved. The vault is opt-in. 64 MiB per artifact, 16 MiB per reviewed remote file, 1 MiB chunks; seven-day version/trash retention, 24-hour transfer/snapshot retention; unresolved records retained for operator reconciliation. Download resume is within one browser tab, with durable server snapshot restart after reload. GitHub-only pinned file deployment, not a generic whole-repository sync; no hooks, execution or implicit overwrite. Multi-file publication stops on first failure with individual receipts. Trash requires stopped server and same filesystem, and publication requires supported Linux filesystem primitives; no distributed CAS or automatic rollback. Private artifact contents are not encrypted at rest. Existing SFTP identity and stock permissions retained.

Actual SFTP read policy and Git object retrieval tested with local file/HTTP doubles, not real SSH/provider handshakes. Full locked Laravel/React and Go 1.26.9 daemon builds, real authorization, browser, deployment, compatibility and rollback remain deferred release tests. No remote CI, live game infrastructure or production data modified. Shared missing prerequisite documents not fabricated.

This GitHub commit records exact locally committed revisions and evidence; it does NOT publish the expanded source tree or patch bytes. Exact source, logs and verified transfer files retained locally. Earlier full source publication restriction remains unresolved. No Stage 08 work.

THIS STAGE IS DONE (local development scope)

— NIXIE
ENGINEERING INTELLIGENCE
