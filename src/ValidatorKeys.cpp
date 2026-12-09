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

#include <ValidatorKeys.h>

#include <xrpl/basics/StringUtilities.h>
#include <xrpl/basics/base64.h>
#include <xrpl/beast/utility/rngfill.h>
#include <xrpl/crypto/csprng.h>
#include <xrpl/crypto/secure_erase.h>
#include <xrpl/json/json_reader.h>
#include <xrpl/json/to_string.h>
#include <xrpl/protocol/HashPrefix.h>
#include <xrpl/protocol/STObject.h>
#include <xrpl/protocol/Serializer.h>
#include <xrpl/protocol/Sign.h>

#include <boost/algorithm/clamp.hpp>
#include <boost/filesystem.hpp>
#include <boost/regex.hpp>

#include <algorithm>
#include <cctype>
#include <fstream>

namespace ripple {

namespace {

// The one post-quantum key type there is, and its name in a key file.
constexpr pq::KeyType pqKeyType = pq::KeyType::uovIp;
char const* const pqKeyTypeName = "uov-ip";

/** A new post-quantum secret. Never derived from a classical secret: a
    classical secret is what the post-quantum key is there to outlive. */
pq::SecretSeed
randomPQSecret()
{
    std::uint8_t buf[32];
    beast::rngfill(buf, sizeof(buf), crypto_prng());
    pq::SecretSeed const secret{Slice{buf, sizeof(buf)}};
    secure_erase(buf, sizeof(buf));
    return secret;
}

/** The public key (type | key) of a post-quantum secret. */
Blob
pqPublicKeyOf(pq::SecretSeed const& secret)
{
    auto key = pq::derivePublicKey(pqKeyType, secret);
    if (!key)
        throw std::runtime_error("Unable to derive the post-quantum key");
    return *key;
}

/** A key field: the classical key, followed by its post-quantum key (type |
    key) if it has one. */
Blob
keyField(PublicKey const& publicKey, Blob const& pqPublicKey)
{
    if (pqPublicKey.empty())
        return Blob(publicKey.slice().begin(), publicKey.slice().end());
    return pq::join(publicKey.slice(), makeSlice(pqPublicKey));
}

/** A signature of `data`: classical, followed by the post-quantum signature
    of pq::signingData(data, classical signature) if there is a post-quantum
    secret to make it with. */
Blob
signLR(
    PublicKey const& publicKey,
    SecretKey const& secretKey,
    pq::SecretSeed const* pqSecret,
    Slice const& data)
{
    auto const classical = ripple::sign(publicKey, secretKey, data);
    Blob signature(classical.data(), classical.data() + classical.size());
    if (!pqSecret)
        return signature;

    auto const both =
        pq::cosign(pqKeyType, *pqSecret, data, makeSlice(signature));
    if (!both)
        throw std::runtime_error("Unable to make the post-quantum signature");
    return *both;
}

/** Sign a manifest into one of its two signature fields.

    Every key signs the same bytes: the manifest without its signature
    fields, so with both key fields as they stand, post-quantum keys
    included.
*/
void
signManifest(
    STObject& st,
    SF_VL const& field,
    PublicKey const& publicKey,
    SecretKey const& secretKey,
    pq::SecretSeed const* pqSecret)
{
    Serializer ss;
    ss.add32(HashPrefix::manifest);
    st.addWithoutSigningFields(ss);
    st.setFieldVL(field, signLR(publicKey, secretKey, pqSecret, ss.slice()));
}

}  // namespace

std::string
ValidatorToken::toString() const
{
    // L | R: the classical secret, then the post-quantum one.
    std::string secret = strHex(secretKey);
    if (pqSecret)
        secret += strHex(Slice{pqSecret->data(), pqSecret->size()});

    Json::Value jv;
    jv["validation_secret_key"] = secret;
    jv["manifest"] = manifest;

    return ripple::base64_encode(to_string(jv));
}

ParsedToken
ParsedToken::parse(std::string const& token)
{
    auto const fail = [](std::string const& why) -> ParsedToken {
        throw std::runtime_error("Invalid validator token: " + why);
    };

    std::string text;
    std::copy_if(
        token.begin(), token.end(), std::back_inserter(text), [](char c) {
            return !std::isspace(static_cast<unsigned char>(c));
        });

    Json::Value jv;
    if (!Json::Reader{}.parse(ripple::base64_decode(text), jv) ||
        !jv.isObject() || !jv["manifest"].isString() ||
        !jv["validation_secret_key"].isString())
        return fail("not a base64-encoded token");

    auto const secret = strUnHex(jv["validation_secret_key"].asString());
    if (!secret || (secret->size() != 32 && secret->size() != 64))
        return fail("validation_secret_key must be 32 or 64 bytes");

    auto const manifest = ripple::base64_decode(jv["manifest"].asString());

    Blob signingKey;
    try
    {
        STObject st(sfGeneric);
        SerialIter sit(manifest.data(), manifest.size());
        st.set(sit);
        if (st.isFieldPresent(sfSigningPubKey))
            signingKey = st.getFieldVL(sfSigningPubKey);
    }
    catch (std::exception const&)
    {
        return fail("unreadable manifest");
    }

    auto const parts = pq::splitSigningKey(makeSlice(signingKey));
    if (!parts)
        return fail("manifest names no ephemeral key");

    PublicKey const publicKey{parts->classical};
    SecretKey const secretKey{Slice{secret->data(), 32}};
    if (derivePublicKey(*publicKeyType(publicKey), secretKey) != publicKey)
        return fail("the secret is not that of the manifest's ephemeral key");

    // An LR manifest has an LR secret, and no other has.
    if (parts->pq.empty() != (secret->size() == 32))
        return fail(
            "the manifest and the secret disagree about a post-quantum key");

    std::optional<pq::SecretSeed> pqSecret;
    if (!parts->pq.empty())
    {
        pqSecret.emplace(Slice{secret->data() + 32, 32});
        if (makeSlice(pqPublicKeyOf(*pqSecret)) != parts->pq)
            return fail(
                "the post-quantum secret is not that of the manifest's "
                "ephemeral post-quantum key");
    }

    return ParsedToken{manifest, publicKey, secretKey, pqSecret};
}

std::string
ParsedToken::sign(std::string const& data) const
{
    return strHex(signLR(
        publicKey,
        secretKey,
        pqSecret ? &*pqSecret : nullptr,
        makeSlice(data)));
}

ValidatorKeys::ValidatorKeys(KeyType const& keyType, bool pq)
    : keyType_(keyType)
    , tokenSequence_(0)
    , revoked_(false)
    , keys_(generateKeyPair(keyType_, randomSeed()))
{
    if (pq)
        setPQSecret(randomPQSecret());
}

ValidatorKeys::ValidatorKeys(
    KeyType const& keyType,
    SecretKey const& secretKey,
    std::uint32_t tokenSequence,
    bool revoked,
    std::optional<pq::SecretSeed> const& pqSecret)
    : keyType_(keyType)
    , tokenSequence_(tokenSequence)
    , revoked_(revoked)
    , keys_({derivePublicKey(keyType_, secretKey), secretKey})
{
    if (pqSecret)
        setPQSecret(*pqSecret);
}

void
ValidatorKeys::setPQSecret(pq::SecretSeed const& secret)
{
    pqPublicKey_ = pqPublicKeyOf(secret);
    pqSecret_.emplace(secret);
}

void
ValidatorKeys::addPQKey()
{
    if (revoked_)
        throw std::runtime_error("Validator keys have been revoked.");
    if (isLR())
        throw std::runtime_error(
            "The master key already has a post-quantum key.");

    setPQSecret(randomPQSecret());
}

std::optional<uint256>
ValidatorKeys::pqKeyHash() const
{
    if (!isLR())
        return std::nullopt;
    return pq::keyHash(makeSlice(pqPublicKey_));
}

std::string
ValidatorKeys::listKey() const
{
    // L | fingerprint. The key itself is only ever in the manifest.
    std::string key = strHex(keys_.publicKey);
    if (auto const hash = pqKeyHash())
        key += to_string(*hash);
    return key;
}

ValidatorKeys
ValidatorKeys::make_ValidatorKeys(boost::filesystem::path const& keyFile)
{
    std::ifstream ifsKeys(keyFile.c_str(), std::ios::in);

    if (!ifsKeys)
        throw std::runtime_error(
            "Failed to open key file: " + keyFile.string());

    Json::Reader reader;
    Json::Value jKeys;
    if (!reader.parse(ifsKeys, jKeys))
    {
        throw std::runtime_error(
            "Unable to parse json key file: " + keyFile.string());
    }

    static std::array<std::string, 4> const requiredFields{
        {"key_type", "secret_key", "token_sequence", "revoked"}};

    for (auto field : requiredFields)
    {
        if (!jKeys.isMember(field))
        {
            throw std::runtime_error(
                "Key file '" + keyFile.string() + "' is missing \"" + field +
                "\" field");
        }
    }

    auto const keyType = keyTypeFromString(jKeys["key_type"].asString());
    if (!keyType)
    {
        throw std::runtime_error(
            "Key file '" + keyFile.string() +
            "' contains invalid \"key_type\" field: " +
            jKeys["key_type"].toStyledString());
    }

    auto const secret = parseBase58<SecretKey>(
        TokenType::NodePrivate, jKeys["secret_key"].asString());

    if (!secret)
    {
        throw std::runtime_error(
            "Key file '" + keyFile.string() +
            "' contains invalid \"secret_key\" field: " +
            jKeys["secret_key"].toStyledString());
    }

    std::uint32_t tokenSequence;
    try
    {
        if (!jKeys["token_sequence"].isIntegral())
            throw std::runtime_error("");

        tokenSequence = jKeys["token_sequence"].asUInt();
    }
    catch (std::runtime_error&)
    {
        throw std::runtime_error(
            "Key file '" + keyFile.string() +
            "' contains invalid \"token_sequence\" field: " +
            jKeys["token_sequence"].toStyledString());
    }

    if (!jKeys["revoked"].isBool())
        throw std::runtime_error(
            "Key file '" + keyFile.string() +
            "' contains invalid \"revoked\" field: " +
            jKeys["revoked"].toStyledString());

    // The secret of the master post-quantum key, for an LR validator. It is
    // a field of its own, encoded like "secret_key", and not appended to
    // it: the two together are longer than a base58 token can be.
    std::optional<pq::SecretSeed> pqSecret;
    if (jKeys.isMember("pq_secret_key"))
    {
        if (!jKeys.isMember("pq_key_type") ||
            !jKeys["pq_key_type"].isString() ||
            jKeys["pq_key_type"].asString() != pqKeyTypeName)
            throw std::runtime_error(
                "Key file '" + keyFile.string() +
                "' contains invalid \"pq_key_type\" field: " +
                jKeys["pq_key_type"].toStyledString());

        auto const pqKey = jKeys["pq_secret_key"].isString()
            ? parseBase58<SecretKey>(
                  TokenType::NodePrivate, jKeys["pq_secret_key"].asString())
            : std::nullopt;
        if (!pqKey)
            throw std::runtime_error(
                "Key file '" + keyFile.string() +
                "' contains invalid \"pq_secret_key\" field: " +
                jKeys["pq_secret_key"].toStyledString());

        pqSecret.emplace(Slice{pqKey->data(), pqKey->size()});
    }

    ValidatorKeys vk(
        *keyType, *secret, tokenSequence, jKeys["revoked"].asBool(), pqSecret);

    if (jKeys.isMember("domain"))
    {
        if (!jKeys["domain"].isString())
            throw std::runtime_error(
                "Key file '" + keyFile.string() +
                "' contains invalid \"domain\" field: " +
                jKeys["domain"].toStyledString());

        vk.domain(jKeys["domain"].asString());
    }

    if (jKeys.isMember("manifest"))
    {
        if (!jKeys["manifest"].isString())
            throw std::runtime_error(
                "Key file '" + keyFile.string() +
                "' contains invalid \"manifest\" field: " +
                jKeys["manifest"].toStyledString());

        auto ret = strUnHex(jKeys["manifest"].asString());

        if (!ret || ret->size() == 0)
            throw std::runtime_error(
                "Key file '" + keyFile.string() +
                "' contains invalid \"manifest\" field: " +
                jKeys["manifest"].toStyledString());

        vk.manifest_.clear();
        vk.manifest_.reserve(ret->size());
        std::copy(ret->begin(), ret->end(), std::back_inserter(vk.manifest_));
    }

    return vk;
}

void
ValidatorKeys::writeToFile(boost::filesystem::path const& keyFile) const
{
    using namespace boost::filesystem;

    Json::Value jv;
    jv["key_type"] = to_string(keyType_);
    jv["public_key"] = toBase58(TokenType::NodePublic, keys_.publicKey);
    jv["secret_key"] = toBase58(TokenType::NodePrivate, keys_.secretKey);
    if (pqSecret_)
    {
        jv["pq_key_type"] = pqKeyTypeName;
        jv["pq_secret_key"] = toBase58(
            TokenType::NodePrivate,
            SecretKey{Slice{pqSecret_->data(), pqSecret_->size()}});
    }
    jv["token_sequence"] = Json::UInt(tokenSequence_);
    jv["revoked"] = revoked_;
    if (!domain_.empty())
        jv["domain"] = domain_;
    if (!manifest_.empty())
        jv["manifest"] = strHex(makeSlice(manifest_));

    if (!keyFile.parent_path().empty())
    {
        boost::system::error_code ec;
        if (!exists(keyFile.parent_path()))
            boost::filesystem::create_directories(keyFile.parent_path(), ec);

        if (ec || !is_directory(keyFile.parent_path()))
            throw std::runtime_error(
                "Cannot create directory: " + keyFile.parent_path().string());
    }

    std::ofstream o(keyFile.string(), std::ios_base::trunc);
    if (o.fail())
        throw std::runtime_error("Cannot open key file: " + keyFile.string());

    o << jv.toStyledString();
}

boost::optional<ValidatorToken>
ValidatorKeys::createValidatorToken(KeyType const& keyType)
{
    if (revoked() ||
        std::numeric_limits<std::uint32_t>::max() - 1 <= tokenSequence_)
        return boost::none;

    ++tokenSequence_;

    auto const tokenSecret = generateSecretKey(keyType, randomSeed());
    auto const tokenPublic = derivePublicKey(keyType, tokenSecret);

    // If the master key is LR, so is the ephemeral key: a manifest is LR
    // throughout or not at all. Its post-quantum key is as new as it is.
    std::optional<pq::SecretSeed> tokenPQSecret;
    Blob tokenPQPublic;
    if (isLR())
    {
        tokenPQSecret.emplace(randomPQSecret());
        tokenPQPublic = pqPublicKeyOf(*tokenPQSecret);
    }

    STObject st(sfGeneric);
    st[sfSequence] = tokenSequence_;
    st.setFieldVL(sfPublicKey, keyField(keys_.publicKey, pqPublicKey_));
    st.setFieldVL(sfSigningPubKey, keyField(tokenPublic, tokenPQPublic));

    if (!domain_.empty())
        st[sfDomain] = makeSlice(domain_);

    signManifest(
        st,
        sfSignature,
        tokenPublic,
        tokenSecret,
        tokenPQSecret ? &*tokenPQSecret : nullptr);
    signManifest(
        st,
        sfMasterSignature,
        keys_.publicKey,
        keys_.secretKey,
        pqSecret_ ? &*pqSecret_ : nullptr);

    Serializer s;
    st.add(s);

    manifest_.clear();
    manifest_.reserve(s.size());
    std::copy(s.begin(), s.end(), std::back_inserter(manifest_));

    return ValidatorToken{
        ripple::base64_encode(manifest_.data(), manifest_.size()),
        tokenSecret,
        tokenPQSecret};
}

std::string
ValidatorKeys::revoke()
{
    revoked_ = true;

    STObject st(sfGeneric);
    st[sfSequence] = std::numeric_limits<std::uint32_t>::max();
    st.setFieldVL(sfPublicKey, keyField(keys_.publicKey, pqPublicKey_));

    // An LR master key revokes itself with both keys: servers that know it
    // as LR accept no less.
    signManifest(
        st,
        sfMasterSignature,
        keys_.publicKey,
        keys_.secretKey,
        pqSecret_ ? &*pqSecret_ : nullptr);

    Serializer s;
    st.add(s);

    manifest_.clear();
    manifest_.reserve(s.size());
    std::copy(s.begin(), s.end(), std::back_inserter(manifest_));

    return ripple::base64_encode(manifest_.data(), manifest_.size());
}

std::string
ValidatorKeys::sign(std::string const& data) const
{
    return strHex(signLR(
        keys_.publicKey,
        keys_.secretKey,
        pqSecret_ ? &*pqSecret_ : nullptr,
        makeSlice(data)));
}

void
ValidatorKeys::domain(std::string d)
{
    if (!d.empty())
    {
        // A valid domain for a validator must be at least 4 characters
        // long, should contain at least one . and should not be longer
        // that 128 characters.
        if (d.size() < 4 || d.size() > 128)
            throw std::runtime_error(
                "The domain must be between 4 and 128 characters long.");

        // This regular expression should do a decent job of weeding out
        // obviously wrong domain names but it isn't perfect. It does not
        // really support IDNs. If this turns out to be an issue, a more
        // thorough regex can be used or this check can just be removed.
        static boost::regex const re(
            "^"                   // Beginning of line
            "("                   // Hostname or domain name
            "(?!-)"               //  - must not begin with '-'
            "[a-zA-Z0-9-]{1,63}"  //  - only alphanumeric and '-'
            "(?<!-)"              //  - must not end with '-'
            "\\."                 // segment separator
            ")+"                  // 1 or more segments
            "[A-Za-z]{2,63}"      // TLD
            "$"                   // End of line
            ,
            boost::regex_constants::optimize);

        if (!boost::regex_match(d, re))
            throw std::runtime_error(
                "The domain field must use the '[host.][subdomain.]domain.tld' "
                "format");
    }

    domain_ = std::move(d);
}

}  // namespace ripple
