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

#include <boost/optional.hpp>

#include <vector>

namespace boost {
namespace filesystem {
class path;
}
}  // namespace boost

std::string const&
getVersionString();

/** Generate validator keys and store them in a new key file.

    @param pq Also generate a post-quantum master key ("LR" keys)
*/
void
createKeyFile(boost::filesystem::path const& keyFile, bool pq = false);

/** Bind a post-quantum key to the master key of an existing key file. */
void
addPQKey(boost::filesystem::path const& keyFile);

/** Print the key as a publisher's [validator_list_keys] entry. */
void
showListKey(boost::filesystem::path const& keyFile);

/** Sign the contents of a file with the ephemeral key of a validator token,
    as a publisher signs a validator list. */
void
signWithToken(
    boost::filesystem::path const& tokenFile,
    boost::filesystem::path const& dataFile);

void
createToken(boost::filesystem::path const& keyFile);

void
createRevocation(boost::filesystem::path const& keyFile);

void
signData(std::string const& data, boost::filesystem::path const& keyFile);

int
runCommand(
    std::string const& command,
    std::vector<std::string> const& arg,
    boost::filesystem::path const& keyFile,
    bool pq = false);
