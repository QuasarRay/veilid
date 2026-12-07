# Veilid upstream Git mirror

This GitHub repository mirrors the canonical [Veilid source repository](https://gitlab.com/veilid/veilid) on GitLab.

The workflow at [`.github/workflows/mirror-veilid.yml`](.github/workflows/mirror-veilid.yml) runs hourly (at minute 17 UTC), runs when the workflow file is updated, and can also be started in **Actions → Mirror upstream Veilid → Run workflow**. It copies upstream branch and tag references, retaining the original files and commit ancestry. Because the GitLab source and GitHub destination use different Git hash algorithms, the workflow automatically re-encodes Git objects, so commit/tag IDs are **different** and signed Git objects cannot retain valid original signatures. The workflow verifies pushed references against the converted repository. Removed upstream refs are also removed from their *namespaced* mirror equivalents.

| Upstream GitLab ref | GitHub mirror ref |
| --- | --- |
| `refs/heads/main` | `refs/heads/upstream/main` |
| `refs/heads/feature-x` | `refs/heads/upstream/feature-x` |
| `refs/tags/v1.0` | `refs/tags/upstream/v1.0` |

The GitHub `main` branch holds the controller workflow; it is **not** a byte-for-byte copy of the upstream `main` branch. Namespacing deliberately prevents upstream mirroring from deleting this scheduled workflow or overwriting local development branches and tags. For the source tree, choose the `upstream/main` branch in GitHub or clone with `git clone --branch upstream/main https://github.com/QuasarRay/veilid.git`.

The workflow uses the built-in `GITHUB_TOKEN` with `contents: write` permission; no personal access token is required. GitHub Actions must be enabled and permitted to write repository contents. This mirrors ordinary Git branches, tags, source files, and commit ancestry with rewritten object identifiers, but does not mirror GitLab merge-request metadata, issues, releases, GitLab CI, or Git LFS objects. It does not build, test, or publish Veilid.
