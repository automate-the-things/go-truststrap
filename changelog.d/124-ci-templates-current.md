### Changed

- **CI workflows at the current templates** (#124): code-review v5.24.0, code-review-claude v1.3.9, code-review-on-ci v1.1.3, failure-issue v1.2 and CodeQL v1.3, with this repository's local blocks kept. CI also runs on the merge queue (`merge_group`), every job and CI Gate as on a pull request.
- **`GO_BUILD_TAGS`** (#124): `make build`, `build-cli`, `vet`, `lint`, `gosec`, `vuln`, `test`, `coverage` and the integration targets add the given build tags (space or comma separated) to their own; unset, every command is unchanged. A `make -n` test covers each target.
- **Code review on opened and reopened pull requests** (#124): an opened or reopened pull request now gets a review straight away, not only after its next push.
- **CI runs the Claude fallback's regression suites** (#124): the executor handoff, a stale head, a scoped follow-up round with its base and verdict. The suite for a repository with Codex reviews off runs too.

### Fixed

- **Closing a pull request keeps the runs of a reopened one** (#124): `pr-closed.yml` cancels only runs created before the close, and reads the pull request before each cancel. Once it is open again, nothing more is cancelled. A pull request it cannot read cancels nothing, and the job fails. A run is matched by its exact workflow path, with or without an `@<ref>` suffix.
- **A change exempt from review passes once CI does** (#124): when its Code Review check ran before CI was green, `code-review-on-ci.yml` now re-runs it when CI completes green. The check stayed red before.
- **Code Review reads CI Gate in every job that needs it** (#124): the hosted gate has `checks: read`, and the review guard keeps its token header for the CI Gate lookup and removes it however the step ends.
