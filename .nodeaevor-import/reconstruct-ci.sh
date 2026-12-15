#!/usr/bin/env bash
# Read-only reconstruction for disposable CI. This script never pushes a Git ref.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REPOSITORY:-}" = 'ParadoxStudioss/NodeAevor-wings'
test "${GITHUB_REF:-}" = refs/heads/main
upstream_commit=4ff4cae99a0c84c3823013ec91d381701d232a2d
upstream_tree=b77e42456d2b245bf82f6ba36f9b3233959af752
candidate_tree=e744c1272e57f13618d30b287bed3abd64146ff4
patch_sha256=3443766e3ba92d4a6174a1179f798c238cb67e3077cddf7904683272b6d098f8
patch_file=.nodeaevor-import/stage01.patch.b64
printf '%s  %s\n' "$patch_sha256" "$patch_file" | sha256sum --check --strict
base64 --decode "$patch_file" | gzip --decompress > "$RUNNER_TEMP/nodeaevor-stage01.patch"
git -c http.https://github.com/.extraheader= fetch --no-tags 'https://github.com/pterodactyl/wings.git' "$upstream_commit"
test "$(git rev-parse "$upstream_commit^{tree}")" = "$upstream_tree"
git update-ref refs/heads/upstream "$upstream_commit"
git worktree add --detach "$RUNNER_TEMP/nodeaevor-source" "$upstream_commit"
cd "$RUNNER_TEMP/nodeaevor-source"
git apply --index --binary --whitespace=nowarn "$RUNNER_TEMP/nodeaevor-stage01.patch"
test "$(git write-tree)" = "$candidate_tree"
printf 'Verified upstream and candidate source trees: %s %s\n' "$upstream_tree" "$candidate_tree"
