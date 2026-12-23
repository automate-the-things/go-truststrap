### Changed

- **CI workflows at the current templates** (#124): code-review v5.22.0, code-review-claude v1.3.7, code-review-on-ci v1.1.3, failure-issue v1.2 and CodeQL v1.3, with this repository's local blocks kept. CI also runs on the merge queue (`merge_group`), every job and CI Gate as on a pull request.
- **`GO_BUILD_TAGS`** (#124): `make build`, `build-cli`, `vet`, `lint`, `gosec`, `vuln`, `test`, `coverage` and the integration targets add the given build tags (space or comma separated) to their own; unset, every command is unchanged.
