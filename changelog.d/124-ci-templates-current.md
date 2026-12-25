### Changed

- **CI workflows at the current templates** (#124): code-review v5.22.0, code-review-claude v1.3.7, code-review-on-ci v1.1.3, failure-issue v1.2 and CodeQL v1.3, with this repository's local blocks kept. CI also runs on the merge queue (`merge_group`), every job and CI Gate as on a pull request.
- **`GO_BUILD_TAGS`** (#124): `make build`, `build-cli`, `vet`, `lint`, `gosec`, `vuln`, `test`, `coverage` and the integration targets add the given build tags (space or comma separated) to their own; unset, every command is unchanged. A `make -n` test covers each target.
- **Code review on opened and reopened pull requests** (#124): an opened or reopened pull request now gets a review straight away, not only after its next push.
- **CI runs the Claude fallback's regression suites** (#124): the executor handoff, a stale head, a scoped follow-up round and its verdict.

### Fixed

- **Closing a pull request keeps the runs of a reopened one** (#124): `pr-closed.yml` cancels only runs created before the close, and reads the pull request before each cancel. Once it is open again, nothing more is cancelled. A pull request it cannot read cancels nothing, and the job fails.
