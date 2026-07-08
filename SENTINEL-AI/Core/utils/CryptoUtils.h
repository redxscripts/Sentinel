#pragma once

#include <string>
#include <vector>
#include <cstdint>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

namespace Sentinel {

    class CryptoUtils {
    public:
        static CryptoUtils& Instance();

        bool EncryptAES(const uint8_t* plaintext, size_t length,
                        const uint8_t* key, size_t keyLength,
                        std::vector<uint8_t>& outCiphertext);

        bool DecryptAES(const uint8_t* ciphertext, size_t length,
                        const uint8_t* key, size_t keyLength,
                        std::vector<uint8_t>& outPlaintext);

        bool EncryptFileAES(const std::string& inputPath, const std::string& outputPath,
                            const uint8_t* key, size_t keyLength);

        bool DecryptFileAES(const std::string& inputPath, const std::string& outputPath,
                            const uint8_t* key, size_t keyLength);

        std::vector<uint8_t> GenerateRandomBytes(size_t length);
        bool GenerateKey(uint8_t* key, size_t keyLength);

        std::string Base64Encode(const uint8_t* data, size_t length);
        std::vector<uint8_t> Base64Decode(const std::string& encoded);

        std::string XorEncrypt(const std::string& data, const std::string& key);
        std::string XorDecrypt(const std::string& data, const std::string& key);

        bool IsEncryptedFile(const std::string& filePath);

    private:
        CryptoUtils() = default;
        CryptoUtils(const CryptoUtils&) = delete;
        CryptoUtils& operator=(const CryptoUtils&) = delete;

        bool InitializeCryptoProvider(HCRYPTPROV& hProv);
        bool InitializeAESKey(HCRYPTPROV hProv, const uint8_t* key, size_t keyLength, HCRYPTKEY& hKey);
    };

}
