# Validator Keys Tool Guide

This guide explains how to set up a validator so its public key does not have to
change if the rippled config and/or server are compromised.

A validator uses a public/private key pair. The validator is identified by the
public key. The private key should be tightly controlled. It is used to:

*   sign tokens authorizing a rippled server to run as the validator identified
    by this public key.
*   sign revocations indicating that the private key has been compromised and
    the validator public key should no longer be trusted.

Each new token invalidates all previous tokens for the validator public key.
The current token needs to be present in the rippled config file.

Servers that trust the validator will adapt automatically when the token
changes.

## Validator Keys

When first setting up a validator, use the `validator-keys` tool to generate
its key pair:

```
  $ validator-keys create_keys
```

Sample output:
```
  Validator keys stored in /home/ubuntu/.ripple/validator-keys.json
```

Keep the key file in a secure but recoverable location, such as an encrypted
USB flash drive. Do not modify its contents.

## Validator Token

After first creating the [validator keys](#validator-keys) or if the previous
token has been compromised, use the `validator-keys` tool to create a new
validator token:

```
  $ validator-keys create_token
```

Sample output:

```
  Update xahaud.cfg file with these values:

  # validator public key: nHUtNnLVx7odrz5dnfb2xpIgbEeJPbzJWfdicSkGyVw1eE5GpjQr

  [validator_token]
  eyJ2YWxpZGF0aW9uX3NlY3J|dF9rZXkiOiI5ZWQ0NWY4NjYyNDFjYzE4YTI3NDdiNT
  QzODdjMDYyNTkwNzk3MmY0ZTcxOTAyMzFmYWE5Mzc0NTdmYT|kYWY2IiwibWFuaWZl
  c3QiOiJKQUFBQUFGeEllMUZ0d21pbXZHdEgyaUNjTUpxQzlnVkZLaWxHZncxL3ZDeE
  hYWExwbGMyR25NaEFrRTFhZ3FYeEJ3RHdEYklENk9NU1l1TTBGREFscEFnTms4U0tG
  bjdNTzJmZGtjd1JRSWhBT25ndTlzQUtxWFlvdUorbDJWMFcrc0FPa1ZCK1pSUzZQU2
  hsSkFmVXNYZkFpQnNWSkdlc2FhZE9KYy9hQVpva1MxdnltR21WcmxIUEtXWDNZeXd1
  NmluOEhBU1FLUHVnQkQ2N2tNYVJGR3ZtcEFUSGxHS0pkdkRGbFdQWXk1QXFEZWRGdj
  VUSmEydzBpMjFlcTNNWXl3TFZKWm5GT3I3QzBrdzJBaVR6U0NqSXpkaXRROD0ifQ==
```

For a new validator, add the [validator_token] value to the rippled config file.
For a pre-existing validator, replace the old [validator_token] value with the
newly generated one. A valid config file may only contain one [validator_token]
value. After the config is updated, restart xahaud.

There is a hard limit of 4,294,967,293 tokens that can be generated for a given
validator key pair.

## Key Revocation

If a validator private key is compromised, the key must be revoked permanently.
To revoke the validator key, use the `validator-keys` tool to generate a
revocation, which indicates to other servers that the key is no longer valid:

```
  $ validator-keys revoke_keys
```

Sample output:

```
  WARNING: This will revoke your validator keys!

  Update xahaud.cfg file with these values and restart xahaud:

  # validator public key: nHUtNnLVx7odrz5dnfb2xpIgbEeJPbzJWfdicSkGyVw1eE5GpjQr

  [validator_key_revocation]
  JP////9xIe0hvssbqmgzFH4/NDp1z|3ShkmCtFXuC5A0IUocppHopnASQN2MuMD1Puoyjvnr
  jQ2KJSO/2tsjRhjO6q0QQHppslQsKNSXWxjGQNIEa6nPisBOKlDDcJVZAMP4QcIyNCadzgM=
```

Add the `[validator_key_revocation]` value to this validator's config and
restart xahaud. Rename the old key file and generate new [validator keys](#validator-keys) and
a corresponding [validator token](#validator-token).

## Signing

The `validator-keys` tool can be used to sign arbitrary data with the validator
key.

```
  $ validator-keys sign "your data to sign"
```

Sample output:

```
  B91B73536235BBA028D344B81DBCBECF19C1E0034AC21FB51C2351A138C9871162F3193D7C41A49FB7AABBC32BC2B116B1D5701807BE462D8800B5AEA4F0550D
```

## Post-Quantum Keys (LR)

With the PQSignatures amendment a validator can bind a post-quantum key (UOV)
to its master key. The tool calls the result LR keys: L and R are Left and
Right, the classical key and the post-quantum key, and wherever a server
expected a key or a signature it now finds the classical one followed by the
post-quantum one, in the same field.

To generate LR keys:

```
  $ validator-keys create_keys --pq
```

To bind a post-quantum key to the master key of an existing key file:

```
  $ validator-keys add_pq_key
```

The key file then holds a second secret (`pq_secret_key`); back it up again.
Nothing changes on the network until the next token:

```
  $ validator-keys create_token
```

For an LR master key the token is LR as well. The tool generates a new
post-quantum key for the new ephemeral key, the manifest inside the token
carries both post-quantum keys (it is about 94 KB, and the token about
167 KB of base64), and `validation_secret_key` holds both ephemeral secrets.
A server started with such a token signs every validation and proposal with
both ephemeral keys.

Things to know before switching:

- It cannot be undone. Once a server has seen an LR manifest for a master
  key, it accepts only manifests that carry the same post-quantum key from
  that master key, revocations included. Losing `pq_secret_key` is as final
  as losing `secret_key`.
- Servers read LR manifests only once PQSignatures is enabled. Do not switch
  before.
- `revoke_keys`, `sign` and `attest_domain` sign with both master keys when
  the master key is LR.

### Validator list publishers

A publisher's keys are made the same way. Two more commands are for them:

```
  $ validator-keys show_list_key
```

prints the line a server puts under `[validator_list_keys]` to trust the
publisher: the hex master key, followed, for an LR key, by the fingerprint
(SHA-512Half) of its post-quantum key. The post-quantum key itself is never
configured; it reaches servers in the publisher's manifest, and the
fingerprint says which key that has to be.

```
  $ validator-keys sign_with_token <token file> <list file>
```

signs a file with the ephemeral key of a token, and with the ephemeral
post-quantum key too if the token is LR. The token file is the token alone,
the output of `create_token`, or a config file that has it under
`[validator_token]`. The list file is the list as it is before it is
base64-encoded into `blob`; the output is the hex `signature` that goes
beside it.
