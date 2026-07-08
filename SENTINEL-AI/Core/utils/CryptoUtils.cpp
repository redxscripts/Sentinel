#include "CryptoUtils.h"
#include "Logger.h"

#include <iomanip>
#include <sstream>

#ifdef _WIN32
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
#endif

namespace Sentinel {

    CryptoUtils& CryptoUtils::Instance() {
        static CryptoUtils instance;
        return instance;
    }

    bool CryptoUtils::InitializeCryptoProvider(HCRYPTPROV& hProv) {
        if (!CryptAcquireContext(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            Logger::Instance().Error("Failed to acquire crypto context. Error: " + std::to_string(GetLastError()));
            return false;
        }
        return true;
    }

    bool CryptoUtils::InitializeAESKey(HCRYPTPROV hProv, const uint8_t* key, size_t keyLength, HCRYPTKEY& hKey) {
        HCRYPTHASH hHash = 0;
        if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
            return false;
        }

        if (!CryptHashData(hHash, key, static_cast<DWORD>(keyLength), 0)) {
            CryptDestroyHash(hHash);
            return false;
        }

        if (!CryptDeriveKey(hProv, CALG_AES_256, hHash, CRYPT_EXPORTABLE, &hKey)) {
            CryptDestroyHash(hHash);
            return false;
        }

        CryptDestroyHash(hHash);
        return true;
    }

    bool CryptoUtils::EncryptAES(const uint8_t* plaintext, size_t length,
                                 const uint8_t* key, size_t keyLength,
                                 std::vector<uint8_t>& outCiphertext) {
        HCRYPTPROV hProv = 0;
        HCRYPTKEY hKey = 0;
        bool success = false;

        if (!InitializeCryptoProvider(hProv)) return false;
        if (!InitializeAESKey(hProv, key, keyLength, hKey)) {
            CryptReleaseContext(hProv, 0);
            return false;
        }

        DWORD blockLen = 0;
        DWORD bufLen = 0;
        if (!CryptGetKeyParam(hKey, KP_BLOCKLEN, reinterpret_cast<BYTE*>(&blockLen), &bufLen, 0)) {
            goto cleanup;
        }
        blockLen /= 8;

        outCiphertext.resize(length + blockLen);
        memcpy(outCiphertext.data(), plaintext, length);

        DWORD dataLen = static_cast<DWORD>(length);
        if (!CryptEncrypt(hKey, 0, dataLen < length, 0, outCiphertext.data(), &dataLen,
                          static_cast<DWORD>(outCiphertext.size()))) {
            goto cleanup;
        }

        outCiphertext.resize(dataLen);
        success = true;

    cleanup:
        if (hKey) CryptDestroyKey(hKey);
        if (hProv) CryptReleaseContext(hProv, 0);
        return success;
    }

    bool CryptoUtils::DecryptAES(const uint8_t* ciphertext, size_t length,
                                 const uint8_t* key, size_t keyLength,
                                 std::vector<uint8_t>& outPlaintext) {
        HCRYPTPROV hProv = 0;
        HCRYPTKEY hKey = 0;
        bool success = false;

        if (!InitializeCryptoProvider(hProv)) return false;
        if (!InitializeAESKey(hProv, key, keyLength, hKey)) {
            CryptReleaseContext(hProv, 0);
            return false;
        }

        outPlaintext.resize(length);
        memcpy(outPlaintext.data(), ciphertext, length);

        DWORD dataLen = static_cast<DWORD>(length);
        if (!CryptDecrypt(hKey, 0, TRUE, 0, outPlaintext.data(), &dataLen)) {
            goto cleanup;
        }

        outPlaintext.resize(dataLen);
        success = true;

    cleanup:
        if (hKey) CryptDestroyKey(hKey);
        if (hProv) CryptReleaseContext(hProv, 0);
        return success;
    }

    bool CryptoUtils::EncryptFileAES(const std::string& inputPath, const std::string& outputPath,
                                     const uint8_t* key, size_t keyLength) {
        std::ifstream inFile(inputPath, std::ios::binary);
        if (!inFile.is_open()) return false;

        std::ofstream outFile(outputPath, std::ios::binary);
        if (!outFile.is_open()) return false;

        HCRYPTPROV hProv = 0;
        HCRYPTKEY hKey = 0;
        bool success = false;

        if (!InitializeCryptoProvider(hProv)) return false;
        if (!InitializeAESKey(hProv, key, keyLength, hKey)) {
            CryptReleaseContext(hProv, 0);
            return false;
        }

        const size_t bufferSize = 65536;
        std::vector<uint8_t> inBuffer(bufferSize);
        std::vector<uint8_t> outBuffer(bufferSize + 32);

        DWORD blockLen = 0;
        DWORD bufLen = sizeof(DWORD);
        CryptGetKeyParam(hKey, KP_BLOCKLEN, reinterpret_cast<BYTE*>(&blockLen), &bufLen, 0);
        blockLen /= 8;

        while (inFile) {
            inFile.read(reinterpret_cast<char*>(inBuffer.data()), bufferSize);
            size_t bytesRead = static_cast<size_t>(inFile.gcount());
            if (bytesRead == 0) break;

            memcpy(outBuffer.data(), inBuffer.data(), bytesRead);
            DWORD dataLen = static_cast<DWORD>(bytesRead);
            DWORD outLen = static_cast<DWORD>(bytesRead + blockLen);

            if (!CryptEncrypt(hKey, 0, inFile.eof() ? TRUE : FALSE, 0, outBuffer.data(), &dataLen, outLen)) {
                goto cleanup;
            }

            outFile.write(reinterpret_cast<char*>(outBuffer.data()), dataLen);
        }

        success = true;

    cleanup:
        if (hKey) CryptDestroyKey(hKey);
        if (hProv) CryptReleaseContext(hProv, 0);
        return success;
    }

    bool CryptoUtils::DecryptFileAES(const std::string& inputPath, const std::string& outputPath,
                                     const uint8_t* key, size_t keyLength) {
        std::ifstream inFile(inputPath, std::ios::binary);
        if (!inFile.is_open()) return false;

        std::ofstream outFile(outputPath, std::ios::binary);
        if (!outFile.is_open()) return false;

        HCRYPTPROV hProv = 0;
        HCRYPTKEY hKey = 0;
        bool success = false;

        if (!InitializeCryptoProvider(hProv)) return false;
        if (!InitializeAESKey(hProv, key, keyLength, hKey)) {
            CryptReleaseContext(hProv, 0);
            return false;
        }

        const size_t bufferSize = 65536;
        std::vector<uint8_t> inBuffer(bufferSize);
        std::vector<uint8_t> outBuffer(bufferSize + 32);

        while (inFile) {
            inFile.read(reinterpret_cast<char*>(inBuffer.data()), bufferSize);
            size_t bytesRead = static_cast<size_t>(inFile.gcount());
            if (bytesRead == 0) break;

            memcpy(outBuffer.data(), inBuffer.data(), bytesRead);
            DWORD dataLen = static_cast<DWORD>(bytesRead);

            BOOL final = inFile.eof() ? TRUE : FALSE;
            if (!CryptDecrypt(hKey, 0, final, 0, outBuffer.data(), &dataLen)) {
                goto cleanup;
            }

            outFile.write(reinterpret_cast<char*>(outBuffer.data()), dataLen);
        }

        success = true;

    cleanup:
        if (hKey) CryptDestroyKey(hKey);
        if (hProv) CryptReleaseContext(hProv, 0);
        return success;
    }

    std::vector<uint8_t> CryptoUtils::GenerateRandomBytes(size_t length) {
        std::vector<uint8_t> buffer(length);
#ifdef _WIN32
        HCRYPTPROV hProv = 0;
        if (CryptAcquireContext(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            CryptGenRandom(hProv, static_cast<DWORD>(length), buffer.data());
            CryptReleaseContext(hProv, 0);
        }
#endif
        return buffer;
    }

    bool CryptoUtils::GenerateKey(uint8_t* key, size_t keyLength) {
        std::vector<uint8_t> random = GenerateRandomBytes(keyLength);
        if (random.size() != keyLength) return false;
        memcpy(key, random.data(), keyLength);
        return true;
    }

    std::string CryptoUtils::Base64Encode(const uint8_t* data, size_t length) {
        static const char* base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string result;
        result.reserve(((length + 2) / 3) * 4);

        size_t i = 0;
        while (i < length) {
            uint32_t octetA = (i < length) ? data[i++] : 0;
            uint32_t octetB = (i < length) ? data[i++] : 0;
            uint32_t octetC = (i < length) ? data[i++] : 0;

            uint32_t triple = (octetA << 16) | (octetB << 8) | octetC;

            result += base64Chars[(triple >> 18) & 0x3F];
            result += base64Chars[(triple >> 12) & 0x3F];
            result += base64Chars[(triple >> 6) & 0x3F];
            result += base64Chars[triple & 0x3F];
        }

        for (size_t j = 0; j < (3 - length % 3) % 3; ++j) {
            result[result.size() - 1 - j] = '=';
        }

        return result;
    }

    std::vector<uint8_t> CryptoUtils::Base64Decode(const std::string& encoded) {
        static const int8_t decoding[] = {
            -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
            -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
            -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
            52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
            -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
            15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
            -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
            41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1
        };

        std::vector<uint8_t> result;
        if (encoded.empty()) return result;

        size_t encodedLen = encoded.size();
        while (encodedLen > 0 && encoded[encodedLen - 1] == '=') {
            encodedLen--;
        }

        result.reserve((encodedLen * 3) / 4);

        for (size_t i = 0; i < encodedLen; ) {
            uint32_t triple = 0;
            int bytesRemaining = static_cast<int>(encodedLen - i);

            for (int j = 0; j < 4; ++j) {
                if (i + j < encoded.size()) {
                    char c = encoded[i + j];
                    if (c >= 0 && c < 64 && decoding[static_cast<size_t>(c)] != -1) {
                        triple = (triple << 6) | decoding[static_cast<size_t>(c)];
                    } else if (c == '=') {
                        triple = triple << 6;
                    }
                } else {
                    triple = triple << 6;
                }
            }

            if (bytesRemaining >= 4) {
                result.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
            }
            if (bytesRemaining >= 3) {
                result.push_back(static_cast<uint8_t>((triple >> 8) & 0xFF));
            }
            if (bytesRemaining >= 2) {
                result.push_back(static_cast<uint8_t>(triple & 0xFF));
            }

            i += 4;
        }

        return result;
    }

    std::string CryptoUtils::XorEncrypt(const std::string& data, const std::string& key) {
        if (key.empty()) return data;
        std::string result = data;
        for (size_t i = 0; i < result.size(); ++i) {
            result[i] ^= key[i % key.size()];
        }
        return result;
    }

    std::string CryptoUtils::XorDecrypt(const std::string& data, const std::string& key) {
        return XorEncrypt(data, key);
    }

    bool CryptoUtils::IsEncryptedFile(const std::string& filePath) {
        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer, 1024)) return false;

        if (buffer.size() < 4) return false;

        uint32_t header = (buffer[0] << 24) | (buffer[1] << 16) | (buffer[2] << 8) | buffer[3];

        if (header == 0x504B0304) return false;
        if (header == 0x4D5A9000) return false;
        if (header == 0x89504E47) return false;
        if (header == 0x25504446) return false;
        if (header == 0x52494658) return false;

        double entropy = 0.0;
        std::vector<int> counts(256, 0);
        for (uint8_t byte : buffer) {
            counts[byte]++;
        }

        for (int count : counts) {
            if (count > 0) {
                double p = static_cast<double>(count) / buffer.size();
                entropy -= p * std::log2(p);
            }
        }

        return entropy > 7.0;
    }

}
