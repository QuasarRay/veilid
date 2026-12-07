# Veilid Git mirror / archival pipeline

Upstream: [Veilid on GitLab](https://gitlab.com/veilid/veilid). Controller: `QuasarRay/veilid`.

[The GitHub Actions workflow](.github/workflows/mirror-veilid.yml) runs at 00:17, 06:17, 12:17, and 18:17 UTC, when the workflow changes, or by manual dispatch (**Actions → Mirror upstream Veilid → Run workflow**). The runner uses PowerShell and the built-in `GITHUB_TOKEN` with `contents: write` permission.

## Compatibility

The GitLab source repository uses **SHA-1** Git objects, but this GitHub repository was created with **SHA-256**. GitHub does not allow changing a repository's hash algorithm after creation. Git can neither directly push those refs nor safely transform Veilid's Git submodule commit references into SHA-256 identifiers.

**Current behavior:** The workflow downloads the exact original Git object graph and publishes a verified `veilid-upstream.bundle` as a GitHub Actions artifact, available from the workflow run for 3 days. The bundle preserves GitLab commit and tag hashes, branch references, original history, and Git submodule pointers (not the separate submodule objects). It does not update GitHub branches. Download and restore using `git clone veilid-upstream.bundle veilid` after extracting the artifact.

**Normal branch mirroring:** If the destination uses the same Git object format as upstream, the workflow instead copies all upstream branches to `refs/heads/upstream/*` and tags to `refs/tags/upstream/*`, with pruning and SHA-by-SHA verification. The local `main` branch is always reserved for the controller. To mirror the Veilid source into browseable GitHub branches without changing hashes, create a **new SHA-1 GitHub repository** (the current SHA-256 repository cannot be changed), then move/adapt this workflow to run from it.

This synchronization does not mirror GitLab merge requests, issues, releases, CI pipeline history, or any separate Git LFS objects. It does not build, test, or publish Veilid binaries.
