### Changed

- **`make release-alpha` takes the version and refuses an unsafe release** (#24).
  Run `make release-alpha VERSION=vX.Y.Z-alpha`; it no longer picks the next
  PATCH version itself. The recipe is in `make/release-alpha.mk`. Released in
  v0.5.0-alpha.
  - Before it creates the tag, it checks the form of the version, that the
    branch is `main`, that the tree is clean, that the remote resolves, that the
    tag exists neither locally nor on the remote, and that `CHANGELOG.md` has a
    section for the version.
  - The release commit and the annotated tag go through the signing wrapper named
    by `AGENT_GIT`, which is looked up on `PATH`.
  - It pushes the release commit and that one tag in one atomic push, and no
    other local tag. `RELEASE_REMOTE` names the remote and defaults to `dev`.
  - A `$(shell ...)` text in one of its inputs is not executed.

- **`make test-release-alpha` tests the release recipe** (#24) against throwaway
  repositories, with no network and no signing key. CI and `make ci-local` run it.

- **The Makefile's build version variable is `BUILD_VERSION`** (#24). `VERSION`
  is now only the argument of `make release-alpha`. The `VERSION` file and its
  format did not change.
