# Releasing Sygnetra

This guide is for maintainers. Releases are built from version tags by GitHub Actions; do not rely on generated files or uncommitted local changes.

## Versioning

Use Semantic Versioning tags in the form `vMAJOR.MINOR.PATCH` (for example, `v1.2.3`). Increment the major version for incompatible changes, the minor version for backwards-compatible features, and the patch version for backwards-compatible fixes. Use SemVer prerelease identifiers such as `v1.0.0-rc.1` for previews that are not stable releases.

## Prepare and validate

1. Merge the intended changes to `main` and confirm the working tree is clean.
2. Review the changes since the previous release, update maintained documentation, and confirm `LICENSE` and `SECURITY.md` are current.
3. Run the checks described in [Contributing](../CONTRIBUTING.md), including `docker build --target test -t sygnetra:test .`. CI also runs formatting, module verification, vet, normal and race tests, build, Go vulnerability scanning, and a production image smoke check.
4. Choose the next version according to the rules above. Do not reuse a tag for a different source revision.

## Create the tag and GitHub Release

From a clean checkout of the validated commit, create and push an annotated tag:

```sh
git switch main
git pull --ff-only
git status --short
git tag -a vX.Y.Z -m "Sygnetra vX.Y.Z"
git push origin vX.Y.Z
```

Pushing a `v*` tag starts the **Publish container** workflow. It validates the SemVer tag, runs the reusable CI workflow, and only then publishes the production Dockerfile image to `ghcr.io/camguise/sygnetra`. Stable releases receive `X.Y.Z`, `X.Y`, `X`, `latest`, and `sha-<commit>` tags. Prereleases receive their full version (without the leading `v`) and `sha-<commit>` only; they do not move stable tags. Publishing targets the GitHub runner's native platform (`linux/amd64`); multi-platform images are not enabled.

After the workflow succeeds, go to **Releases → Draft a new release**, select the pushed tag, and use **Generate release notes**. Review the generated notes, mark the release as a prerelease when applicable, and publish the GitHub Release. The workflow does not create a GitHub Release automatically.

The image includes OCI source, title, description, version, revision and licence labels. BuildKit generates an SBOM and provenance attestation. Publishing uses the workflow's built-in `GITHUB_TOKEN`; no PAT or registry secret is required.

## Verify the publication

Confirm the publish workflow completed after CI, inspect the package at the repository's GitHub **Packages** page, and check the tags listed there. Registry visibility can affect anonymous pulls: for the first publication, verify from a host not authenticated to GHCR:

```sh
docker logout ghcr.io
docker pull ghcr.io/camguise/sygnetra:X.Y.Z
```

Replace `X.Y.Z` with the actual released version. Do not advertise the image as publicly pullable until this anonymous pull succeeds. See the [GitHub configuration checklist](GITHUB_RELEASE_CHECKLIST.md) for the one-time package setup.

## Prereleases

Use a valid SemVer prerelease tag such as `v1.0.0-rc.1`. The same validation and publishing checks run. A prerelease does not receive `latest`, major or minor aliases. Create its GitHub Release as a prerelease and clearly describe its preview status.

## Correcting or withdrawing a release

If a tag or image is wrong, stop further promotion and communicate clearly on the GitHub Release. Do not force-move a tag to different source. For a corrected build, create a new patch or prerelease version from the corrected commit. If an image must be withdrawn, remove or deprecate its package version using GitHub's package controls where available; retain the release record with an explanation when that helps users understand the incident. Treat suspected security issues through the private process in [SECURITY.md](../SECURITY.md).
