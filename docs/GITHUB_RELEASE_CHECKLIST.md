# GitHub release setup checklist

This repository configuration does not change GitHub account or repository settings. Complete the essential steps before the first public release, then verify the package after the first tag is published.

## Essential before the first release

- [ ] Confirm the repository is `camguise/sygnetra`, public, and uses `main` as its default branch.
- [ ] In **Settings → Actions → General**, allow the workflows to run and permit `GITHUB_TOKEN` to receive the permissions declared per workflow. The workflows explicitly grant only read access by default and package write access to the publishing job.
- [ ] In **Settings → Security → Code security and analysis**, enable private vulnerability reporting. Verify the Security tab's private reporting link is available; see [SECURITY.md](../SECURITY.md).
- [ ] Review Actions permissions and ensure fork pull request workflows do not receive write tokens or secrets. The publishing workflow only runs on version tag pushes.
- [ ] After the first package appears, open the package settings, associate `ghcr.io/camguise/sygnetra` with this repository, enable inherited repository permissions where appropriate, and set package visibility to **Public**.
- [ ] Verify anonymous access from a host without GHCR credentials: `docker logout ghcr.io` followed by `docker pull ghcr.io/camguise/sygnetra:<published-version>`.

## Recommended safeguards

- [ ] Enable secret scanning and push protection if available for the repository plan.
- [ ] Confirm CodeQL results appear in **Security → Code scanning** after the CodeQL workflow runs. The first analysis may need to complete before branch rules can require it.
- [ ] Enable Dependabot alerts and security updates.
- [ ] Add branch protection or a ruleset for `main` requiring pull requests and successful CI checks before merge. Consider requiring CodeQL after its first successful run.
- [ ] Review the Actions workflow permissions and Dependabot settings periodically.
