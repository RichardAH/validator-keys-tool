# Release Notes

# Change Log

# Releases

## Version 0.4.0

This release is for Xahau. The tool is rebuilt on xahaud's `libxrpl` and can generate post-quantum ("LR") validator and publisher keys for the PQSignatures amendment. Output for classical keys is unchanged, and existing key files work as they are.

### New and Improved Features

- `create_keys --pq` generates a master key with a post-quantum key (UOV) bound to it. `add_pq_key` binds one to the master key of an existing key file; it takes effect with the next token.
- For such a master key, `create_token` generates a post-quantum key for the ephemeral key as well: a manifest is LR throughout or not at all. No field is added anywhere. In the manifest each key field is the classical key followed by the post-quantum key, and each signature field the classical signature followed by the post-quantum one; in the token, `validation_secret_key` is the classical secret followed by the post-quantum secret.
- `revoke_keys`, `sign` and `attest_domain` sign with both master keys when there are two.
- `show_list_key` prints a publisher's `[validator_list_keys]` entry: the master key, followed by the SHA-512Half of its post-quantum key if it has one.
- `sign_with_token <token file> <data file>` signs a file with a token's ephemeral key or keys, as a publisher signs a validator list.
- The key file gains `pq_key_type` and `pq_secret_key` for LR keys.

### Notes

- Binding a post-quantum key cannot be undone: once a server has seen an LR manifest for a master key it accepts nothing less from that key, a revocation included.
- Servers accept LR manifests only once PQSignatures is enabled.

## Version 0.3.2

This release overhauls the Travis CI configuration to cover more cases more robustly, and fixes a Windows build error introduced in 0.3.1.

### New and Improved Features

- Restructure Travis CI builds to use rippled's infrastructure [[#16](https://github.com/ripple/validator-keys-tool/pull/16)].

### Bug Fixes

- Restores the windows.h include removed in 0.3.1, which is required for Windows builds.

## Version 0.3.1

This version brings the code up to date with the rippled code base's internal APIs and structures.

### Bug Fixes

- Update includes paths [[#14](https://github.com/ripple/validator-keys-tool/pull/14)].
