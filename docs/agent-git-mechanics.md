# Commit attribution and signature checks

Follow the commands in [Commit identity mechanics](../AGENTS.md#commit-identity-mechanics).
The author and committer fields use the repository's noreply identity.
The final signature line identifies the agent that produced the work.
Match that line to the agent label on the issue or pull request.

## Selecting one signing key

When multiple ed25519 keys are loaded, filtering by key type alone gives
Git a multi-line value it cannot use. The `signing_key()` helper intersects
the signing keys registered on GitHub with the keys loaded in the agent.
Require exactly one match, independent of comments or ordering.

## Checking the allowed-signers file

Use the bare email as the principal in the first field of the
allowed-signers file. SSH treats spaces in a display name as field
separators, which can produce `line 1: invalid key`.

A malformed file and an unrelated key can both report
`No principal matched.`. Verify both controls with a well-formed file. The
registered signing key must yield `G`. A file containing only a different
key must yield `U`. If the positive control fails, correct the setup
before interpreting the negative control.

## Dependabot grouping

`.github/dependabot.yml` groups the CodeQL action's `init` and `analyze`
steps as `codeql-action` so they update together. For a split update,
follow [GitHub conventions](../AGENTS.md#github-conventions).
