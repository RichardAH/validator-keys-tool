//------------------------------------------------------------------------------
/*
    This file is part of rippled: https://github.com/ripple/rippled
    Copyright 2016 Ripple Labs Inc.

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
#include <ValidatorKeysTool.h>

#include <test/KeyFileGuard.h>

#include <xrpl/basics/StringUtilities.h>
#include <xrpl/protocol/PQPublicKey.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/SecretKey.h>

#include <fstream>
#include <sstream>

namespace ripple {

namespace tests {

class ValidatorKeysTool_test : public beast::unit_test::suite
{
private:
    // Allow cout to be redirected.  Destructor restores old cout streambuf.
    class CoutRedirect
    {
    public:
        CoutRedirect(std::stringstream& sStream)
            : old_(std::cout.rdbuf(sStream.rdbuf()))
        {
        }

        ~CoutRedirect()
        {
            std::cout.rdbuf(old_);
        }

    private:
        std::streambuf* const old_;
    };

    void
    testCreateKeyFile()
    {
        testcase("Create Key File");

        std::stringstream coutCapture;
        CoutRedirect coutRedirect{coutCapture};

        using namespace boost::filesystem;

        path const subdir = "test_key_file";
        KeyFileGuard const g(*this, subdir.string());
        path const keyFile = subdir / "validator_keys.json";

        createKeyFile(keyFile);
        BEAST_EXPECT(exists(keyFile));

        std::string const expectedError =
            "Refusing to overwrite existing key file: " + keyFile.string();
        std::string error;
        try
        {
            createKeyFile(keyFile);
        }
        catch (std::exception const& e)
        {
            error = e.what();
        }
        BEAST_EXPECT(error == expectedError);
    }

    void
    testCreateToken()
    {
        testcase("Create Token");

        std::stringstream coutCapture;
        CoutRedirect coutRedirect{coutCapture};

        using namespace boost::filesystem;

        path const subdir = "test_key_file";
        KeyFileGuard const g(*this, subdir.string());
        path const keyFile = subdir / "validator_keys.json";

        auto testToken =
            [this](path const& keyFile, std::string const& expectedError) {
                try
                {
                    createToken(keyFile);
                    BEAST_EXPECT(expectedError.empty());
                }
                catch (std::exception const& e)
                {
                    BEAST_EXPECT(e.what() == expectedError);
                }
            };

        {
            std::string const expectedError =
                "Failed to open key file: " + keyFile.string();
            testToken(keyFile, expectedError);
        }

        createKeyFile(keyFile);

        {
            std::string const expectedError = "";
            testToken(keyFile, expectedError);
        }
        {
            auto const keyType = KeyType::ed25519;
            auto const kp = generateKeyPair(keyType, randomSeed());

            auto keys = ValidatorKeys(
                keyType,
                kp.second,
                std::numeric_limits<std::uint32_t>::max() - 1);

            keys.writeToFile(keyFile);
            std::string const expectedError =
                "Maximum number of tokens have already been generated.\n"
                "Revoke validator keys if previous token has been compromised.";
            testToken(keyFile, expectedError);
        }
        {
            createRevocation(keyFile);
            std::string const expectedError =
                "Validator keys have been revoked.";
            testToken(keyFile, expectedError);
        }
    }

    void
    testCreateRevocation()
    {
        testcase("Create Revocation");

        std::stringstream coutCapture;
        CoutRedirect coutRedirect{coutCapture};

        using namespace boost::filesystem;

        path const subdir = "test_key_file";
        KeyFileGuard const g(*this, subdir.string());
        path const keyFile = subdir / "validator_keys.json";

        auto expectedError = "Failed to open key file: " + keyFile.string();
        std::string error;
        try
        {
            createRevocation(keyFile);
        }
        catch (std::runtime_error& e)
        {
            error = e.what();
        }
        BEAST_EXPECT(error == expectedError);

        createKeyFile(keyFile);
        BEAST_EXPECT(exists(keyFile));

        createRevocation(keyFile);
        createRevocation(keyFile);
    }

    void
    testSign()
    {
        testcase("Sign");

        std::stringstream coutCapture;
        CoutRedirect coutRedirect{coutCapture};

        using namespace boost::filesystem;

        auto testSign = [this](
                            std::string const& data,
                            path const& keyFile,
                            std::string const& expectedError) {
            try
            {
                signData(data, keyFile);
                BEAST_EXPECT(expectedError.empty());
            }
            catch (std::exception const& e)
            {
                BEAST_EXPECT(e.what() == expectedError);
            }
        };

        std::string const data = "data to sign";

        path const subdir = "test_key_file";
        KeyFileGuard const g(*this, subdir.string());
        path const keyFile = subdir / "validator_keys.json";

        {
            std::string const expectedError =
                "Failed to open key file: " + keyFile.string();
            testSign(data, keyFile, expectedError);
        }

        createKeyFile(keyFile);
        BEAST_EXPECT(exists(keyFile));

        {
            std::string const emptyData = "";
            std::string const expectedError =
                "Syntax error: Must specify data string to sign";
            testSign(emptyData, keyFile, expectedError);
        }
        {
            std::string const expectedError = "";
            testSign(data, keyFile, expectedError);
        }
    }

    void
    testLR()
    {
        testcase("LR keys");

        std::stringstream coutCapture;
        CoutRedirect coutRedirect{coutCapture};

        using namespace boost::filesystem;

        path const subdir = "test_key_file";
        KeyFileGuard const g(*this, subdir.string());
        path const keyFile = subdir / "validator_keys.json";
        path const tokenFile = subdir / "token.txt";
        path const dataFile = subdir / "list.json";

        // The last line of what a command printed that is not empty
        auto const lastLine = [&coutCapture]() {
            std::string last;
            for (std::string line; std::getline(coutCapture, line);)
                if (!line.empty())
                    last = line;
            coutCapture.clear();
            coutCapture.str({});
            return last;
        };

        // Classical keys, then a post-quantum key bound to them, once.
        createKeyFile(keyFile);
        BEAST_EXPECT(!ValidatorKeys::make_ValidatorKeys(keyFile).isLR());

        showListKey(keyFile);
        BEAST_EXPECT(lastLine().size() == 66);

        addPQKey(keyFile);
        auto const keys = ValidatorKeys::make_ValidatorKeys(keyFile);
        BEAST_EXPECT(keys.isLR());

        try
        {
            addPQKey(keyFile);
            fail();
        }
        catch (std::runtime_error const& e)
        {
            BEAST_EXPECT(
                e.what() ==
                std::string{"The master key already has a post-quantum key."});
        }

        // The publisher's line: 33 bytes of key and 32 of fingerprint.
        showListKey(keyFile);
        {
            std::string listKey;
            for (std::string line; std::getline(coutCapture, line);)
                if (line == "[validator_list_keys]")
                {
                    std::getline(coutCapture, listKey);
                    break;
                }
            coutCapture.clear();
            coutCapture.str({});
            BEAST_EXPECT(listKey.size() == 130);
            BEAST_EXPECT(listKey == keys.listKey());
        }

        // A token, as printed for the config, signs a file with the
        // ephemeral keys.
        createToken(keyFile);
        {
            std::ofstream o(tokenFile.string(), std::ios_base::trunc);
            o << "# pasted from the config\n" << coutCapture.str();
        }
        coutCapture.clear();
        coutCapture.str({});

        std::string const list = "{\"sequence\":1,\"validators\":[]}";
        {
            std::ofstream o(
                dataFile.string(), std::ios_base::trunc | std::ios::binary);
            o << list;
        }

        signWithToken(tokenFile, dataFile);
        auto const signature = strUnHex(lastLine());
        if (BEAST_EXPECT(signature))
        {
            // The token is what stands under the header, up to the first
            // empty line: the rest of what was printed is not part of it.
            std::ifstream i(tokenFile.string());
            std::string text;
            bool under = false;
            for (std::string line; std::getline(i, line);)
            {
                if (line == "[validator_token]")
                    under = true;
                else if (under && line.empty())
                    break;
                else if (under)
                    text += line;
            }
            auto const token = ParsedToken::parse(text);
            BEAST_EXPECT(token.pqSecret.has_value());

            // Classical signature first, post-quantum signature after it.
            auto const parts = pq::splitSignature(
                *publicKeyType(token.publicKey), makeSlice(*signature));
            BEAST_EXPECT(
                parts.pq.size() == pq::signatureBytes(pq::KeyType::uovIp));
            BEAST_EXPECT(
                verify(token.publicKey, makeSlice(list), parts.classical));
        }

        try
        {
            signWithToken(dataFile, dataFile);
            fail();
        }
        catch (std::runtime_error const&)
        {
            pass();
        }

        // New keys, LR from the start.
        remove(keyFile);
        createKeyFile(keyFile, true);
        BEAST_EXPECT(ValidatorKeys::make_ValidatorKeys(keyFile).isLR());
    }

    void
    testRunCommand()
    {
        testcase("Run Command");

        std::stringstream coutCapture;
        CoutRedirect coutRedirect{coutCapture};

        using namespace boost::filesystem;

        path const subdir = "test_key_file";
        KeyFileGuard g(*this, subdir.string());
        path const keyFile = subdir / "validator_keys.json";

        auto testCommand = [this](
                               std::string const& command,
                               std::vector<std::string> const& args,
                               path const& keyFile,
                               std::string const& expectedError) {
            try
            {
                runCommand(command, args, keyFile);
                BEAST_EXPECT(expectedError.empty());
            }
            catch (std::exception const& e)
            {
                BEAST_EXPECT(e.what() == expectedError);
            }
        };

        std::vector<std::string> const noArgs;
        std::vector<std::string> const oneArg = {"some data"};
        std::vector<std::string> const twoArgs = {"data", "more data"};
        std::string const noError = "";
        std::string const argError = "Syntax error: Wrong number of arguments";
        {
            std::string const command = "unknown";
            std::string const expectedError = "Unknown command: " + command;
            testCommand(command, noArgs, keyFile, expectedError);
            testCommand(command, oneArg, keyFile, expectedError);
            testCommand(command, twoArgs, keyFile, expectedError);
        }
        {
            std::string const command = "create_keys";
            testCommand(command, noArgs, keyFile, noError);
            testCommand(command, oneArg, keyFile, argError);
            testCommand(command, twoArgs, keyFile, argError);
        }
        {
            std::string const command = "create_token";
            testCommand(command, noArgs, keyFile, noError);
            testCommand(command, oneArg, keyFile, argError);
            testCommand(command, twoArgs, keyFile, argError);
        }
        {
            std::string const command = "revoke_keys";
            testCommand(command, noArgs, keyFile, noError);
            testCommand(command, oneArg, keyFile, argError);
            testCommand(command, twoArgs, keyFile, argError);
        }
        {
            std::string const command = "sign";
            testCommand(command, noArgs, keyFile, argError);
            testCommand(command, oneArg, keyFile, noError);
            testCommand(command, twoArgs, keyFile, argError);
        }
        {
            std::string const command = "show_list_key";
            testCommand(command, noArgs, keyFile, noError);
            testCommand(command, oneArg, keyFile, argError);
        }
        {
            // The keys were revoked above
            std::string const command = "add_pq_key";
            testCommand(
                command, noArgs, keyFile, "Validator keys have been revoked.");
            testCommand(command, oneArg, keyFile, argError);
        }
        {
            std::string const command = "sign_with_token";
            testCommand(command, noArgs, keyFile, argError);
            testCommand(command, oneArg, keyFile, argError);
            testCommand(command, twoArgs, keyFile, "Failed to open file: data");
        }
        {
            // --pq goes with create_keys and nothing else
            try
            {
                runCommand("create_token", noArgs, keyFile, true);
                fail();
            }
            catch (std::exception const& e)
            {
                BEAST_EXPECT(
                    e.what() ==
                    std::string{
                        "Syntax error: --pq applies to create_keys only"});
            }

            path const pqKeyFile = subdir / "pq_validator_keys.json";
            BEAST_EXPECT(
                runCommand("create_keys", noArgs, pqKeyFile, true) == 0);
            BEAST_EXPECT(ValidatorKeys::make_ValidatorKeys(pqKeyFile).isLR());
            BEAST_EXPECT(runCommand("create_token", noArgs, pqKeyFile) == 0);
            BEAST_EXPECT(runCommand("revoke_keys", noArgs, pqKeyFile) == 0);
        }
    }

public:
    void
    run() override
    {
        getVersionString();

        testCreateKeyFile();
        testCreateToken();
        testCreateRevocation();
        testSign();
        testLR();
        testRunCommand();
    }
};

BEAST_DEFINE_TESTSUITE(ValidatorKeysTool, keys, ripple);

}  // namespace tests

}  // namespace ripple
