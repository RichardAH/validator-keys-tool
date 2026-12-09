//------------------------------------------------------------------------------
/*
    This file is part of validator-keys-tool:
        https://github.com/ripple/validator-keys-tool
    Copyright (c) 2016 Ripple Labs Inc.

    Permission to use, copy, modify, and/or distribute this software for any
    purpose  with  or without fee is hereby granted, provided that the above
    copyright notice and this permission notice appear in all copies.

    THE  SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
    WITH  REGARD  TO  THIS  SOFTWARE  INCLUDING  ALL  IMPLIED  WARRANTIES  OF
    MERCHANTABILITY  AND  FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
    ANY  SPECIAL ,  DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
    WHATSOEVER  RESULTING  FROM  LOSS  OF USE, DATA OR PROFITS, WHETHER IN AN
    ACTION  OF  CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
    OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/
//==============================================================================

#ifndef VALIDATOR_KEYS_H_INCLUDED
#define VALIDATOR_KEYS_H_INCLUDED

#include <xrpl/basics/Blob.h>
#include <xrpl/basics/base_uint.h>
#include <xrpl/protocol/KeyType.h>
#include <xrpl/protocol/PQPublicKey.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/SecretKey.h>

#include <boost/optional.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace boost {
namespace filesystem {
class path;
}
}  // namespace boost

namespace ripple {

/*  Validator keys are classical ("L") or classical plus post-quantum ("LR").

    L and R are Left and Right. An LR validator has two master keys, a
    classical one and a post-quantum one, and nothing it publishes has a
    field for the second: the right-hand part is appended to the field that
    already holds the left-hand part.

      manifest PublicKey          master key | master post-quantum key
      manifest SigningPubKey      ephemeral key | ephemeral post-quantum key
      manifest MasterSignature    classical signature | post-quantum signature
      manifest Signature          classical signature | post-quantum signature
      token validation_secret_key ephemeral secret | ephemeral post-quantum
                                  secret
      any other signature         classical signature | post-quantum signature

    A manifest is LR throughout or not at all: if the master key is LR, so is
    every ephemeral key it issues. The classical master key remains the
    validator's identity, the one it is listed and looked up by.

    What a post-quantum key signs is pq::signingData(): what its classical
    key signed, and that key's signature.

    Binding a post-quantum key cannot be undone. Once a server has seen an LR
    manifest for a master key it accepts nothing less from that key, a
    revocation included.
*/

/** The secrets of the ephemeral keys, and the manifest that names them. */
struct ValidatorToken
{
    std::string const manifest;
    SecretKey const secretKey;

    /// The secret of the ephemeral post-quantum key, for an LR manifest.
    std::optional<pq::SecretSeed> const pqSecret;

    /// Returns base64-encoded JSON object. "validation_secret_key" is the
    /// classical secret, followed by the post-quantum secret if there is one.
    std::string
    toString() const;
};

/** A validator token as a server reads it out of its config, decoded. */
struct ParsedToken
{
    /// The manifest, serialized
    std::string manifest;

    /// The ephemeral key the manifest names, and its secret
    PublicKey publicKey;
    SecretKey secretKey;

    /// The secret of the ephemeral post-quantum key, for an LR manifest
    std::optional<pq::SecretSeed> pqSecret;

    /** Decode a token: what ValidatorToken::toString() returns, as printed,
        line breaks and other whitespace included.

        @throws std::runtime_error if it is not a token, or if its secrets
        are not those of the keys its manifest names
    */
    static ParsedToken
    parse(std::string const& token);

    /** Sign with the ephemeral key, as a server holding the token would.

        This is how a validator list is signed by its publisher.

        @return hex-encoded signature: classical, followed by a post-quantum
        signature if the manifest is LR
    */
    std::string
    sign(std::string const& data) const;
};

class ValidatorKeys
{
private:
    KeyType keyType_;

    // struct used to contain both public and secret keys
    struct Keys
    {
        PublicKey publicKey;
        SecretKey secretKey;

        Keys() = delete;
        Keys(std::pair<PublicKey, SecretKey> p)
            : publicKey(p.first), secretKey(p.second)
        {
        }
    };

    std::vector<std::uint8_t> manifest_;
    std::uint32_t tokenSequence_;
    bool revoked_;
    std::string domain_;
    Keys keys_;

    // The master post-quantum key: its secret, and the public key (type |
    // key) as it appears in a manifest. Both unset for a classical validator.
    std::optional<pq::SecretSeed> pqSecret_;
    Blob pqPublicKey_;

    void
    setPQSecret(pq::SecretSeed const& secret);

public:
    /** Generate new keys.

        @param keyType Type of the classical master key
        @param pq Whether to generate a post-quantum master key as well
    */
    explicit ValidatorKeys(KeyType const& keyType, bool pq = false);

    ValidatorKeys(
        KeyType const& keyType,
        SecretKey const& secretKey,
        std::uint32_t sequence,
        bool revoked = false,
        std::optional<pq::SecretSeed> const& pqSecret = std::nullopt);

    /** Returns ValidatorKeys constructed from JSON file

        @param keyFile Path to JSON key file

        @throws std::runtime_error if file content is invalid
    */
    static ValidatorKeys
    make_ValidatorKeys(boost::filesystem::path const& keyFile);

    ~ValidatorKeys() = default;
    ValidatorKeys(ValidatorKeys const&) = default;
    ValidatorKeys&
    operator=(ValidatorKeys const&) = default;

    inline bool
    operator==(ValidatorKeys const& rhs) const
    {
        return revoked_ == rhs.revoked_ && keyType_ == rhs.keyType_ &&
            tokenSequence_ == rhs.tokenSequence_ &&
            keys_.publicKey == rhs.keys_.publicKey &&
            keys_.secretKey == rhs.keys_.secretKey &&
            pqPublicKey_ == rhs.pqPublicKey_;
    }

    /** Write keys to JSON file

        @param keyFile Path to file to write

        @note Overwrites existing key file

        @throws std::runtime_error if unable to create parent directory
    */
    void
    writeToFile(boost::filesystem::path const& keyFile) const;

    /** Returns validator token for current sequence

        If the master key is LR the token is too: its manifest binds a new
        post-quantum key to the new ephemeral key, and it carries both
        secrets.

        @param keyType Key type for the token keys
    */
    boost::optional<ValidatorToken>
    createValidatorToken(KeyType const& keyType = KeyType::secp256k1);

    /** Revokes validator keys

        @return base64-encoded key revocation
    */
    std::string
    revoke();

    /** Signs string with validator key

        @param data String to sign

        @return hex-encoded signature: classical, followed by a post-quantum
        signature if the master key is LR
    */
    std::string
    sign(std::string const& data) const;

    /** Bind a new post-quantum key to the master key, making it LR.

        Takes effect with the next token: its manifest is the first to carry
        the key. This cannot be undone.

        @throws std::runtime_error if the keys are revoked or already LR
    */
    void
    addPQKey();

    /** Returns true if the master key has a post-quantum key bound to it. */
    bool
    isLR() const
    {
        return pqSecret_.has_value();
    }

    /** Returns the master post-quantum public key as it appears in a
        manifest (type | key). Empty for a classical validator. */
    Blob const&
    pqPublicKey() const
    {
        return pqPublicKey_;
    }

    /** Returns the fingerprint of the master post-quantum key: the
        SHA-512Half of pqPublicKey(). Unseated for a classical validator. */
    std::optional<uint256>
    pqKeyHash() const;

    /** Returns this key as a publisher's entry for [validator_list_keys]:
        the hex encoded master key, followed by the fingerprint of the
        master post-quantum key if it is LR. */
    std::string
    listKey() const;

    /** Returns the public key. */
    PublicKey const&
    publicKey() const
    {
        return keys_.publicKey;
    }

    /** Returns true if keys are revoked. */
    bool
    revoked() const
    {
        return revoked_;
    }

    /** Returns the domain associated with this key, if any */
    std::string
    domain() const
    {
        return domain_;
    }

    /** Sets the domain associated with this key */
    void
    domain(std::string d);

    /** Returns the last manifest we generated for this domain, if available. */
    std::vector<std::uint8_t>
    manifest() const
    {
        return manifest_;
    }

    /** Returns the sequence number of the last manifest generated. */
    std::uint32_t
    sequence() const
    {
        return tokenSequence_;
    }
};

}  // namespace ripple

#endif  // VALIDATOR_KEYS_H_INCLUDED
