#include "HashCalculator.h"
#include "Logger.h"

#include <iomanip>
#include <sstream>

#ifdef _WIN32
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
#endif

namespace Sentinel {

    HashCalculator& HashCalculator::Instance() {
        static HashCalculator instance;
        return instance;
    }

    std::string HashCalculator::BytesToHex(const uint8_t* bytes, size_t length) {
        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (size_t i = 0; i < length; ++i) {
            ss << std::setw(2) << static_cast<int>(bytes[i]);
        }
        return ss.str();
    }

    std::string HashCalculator::HashToHex(const uint8_t* hash, uint32_t length) {
        return BytesToHex(hash, length);
    }

    std::string HashCalculator::FormatHash(const uint8_t* hash, DWORD length) {
        return BytesToHex(hash, length);
    }

    bool HashCalculator::CalculateHash(const std::string& filePath, ALG_ID algId, std::string& outHash) {
        HCRYPTPROV hProv = 0;
        HCRYPTHASH hHash = 0;
        HANDLE hFile = INVALID_HANDLE_VALUE;
        bool success = false;

        hFile = CreateFileA(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            Logger::Instance().Warning("Failed to open file for hashing: " + filePath);
            return false;
        }

        if (!CryptAcquireContext(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            CloseHandle(hFile);
            return false;
        }

        if (!CryptCreateHash(hProv, algId, 0, 0, &hHash)) {
            CryptReleaseContext(hProv, 0);
            CloseHandle(hFile);
            return false;
        }

        const DWORD bufferSize = 65536;
        std::vector<uint8_t> buffer(bufferSize);
        DWORD bytesRead = 0;

        while (ReadFile(hFile, buffer.data(), bufferSize, &bytesRead, nullptr) && bytesRead > 0) {
            if (!CryptHashData(hHash, buffer.data(), bytesRead, 0)) {
                goto cleanup;
            }
        }

        DWORD hashSize = 0;
        DWORD hashSizeLen = sizeof(DWORD);
        if (!CryptGetHashParam(hHash, HP_HASHSIZE, reinterpret_cast<BYTE*>(&hashSize), &hashSizeLen, 0)) {
            goto cleanup;
        }

        std::vector<uint8_t> hashBytes(hashSize);
        if (!CryptGetHashParam(hHash, HP_HASHVAL, hashBytes.data(), &hashSize, 0)) {
            goto cleanup;
        }

        outHash = FormatHash(hashBytes.data(), hashSize);
        success = true;

    cleanup:
        if (hHash) CryptDestroyHash(hHash);
        if (hProv) CryptReleaseContext(hProv, 0);
        if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
        return success;
    }

    bool HashCalculator::CalculateBufferHash(const uint8_t* data, size_t length, ALG_ID algId, std::string& outHash) {
        HCRYPTPROV hProv = 0;
        HCRYPTHASH hHash = 0;
        bool success = false;

        if (!CryptAcquireContext(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            return false;
        }

        if (!CryptCreateHash(hProv, algId, 0, 0, &hHash)) {
            CryptReleaseContext(hProv, 0);
            return false;
        }

        if (!CryptHashData(hHash, data, static_cast<DWORD>(length), 0)) {
            goto cleanup;
        }

        DWORD hashSize = 0;
        DWORD hashSizeLen = sizeof(DWORD);
        if (!CryptGetHashParam(hHash, HP_HASHSIZE, reinterpret_cast<BYTE*>(&hashSize), &hashSizeLen, 0)) {
            goto cleanup;
        }

        std::vector<uint8_t> hashBytes(hashSize);
        if (!CryptGetHashParam(hHash, HP_HASHVAL, hashBytes.data(), &hashSize, 0)) {
            goto cleanup;
        }

        outHash = FormatHash(hashBytes.data(), hashSize);
        success = true;

    cleanup:
        if (hHash) CryptDestroyHash(hHash);
        if (hProv) CryptReleaseContext(hProv, 0);
        return success;
    }

    bool HashCalculator::CalculateMD5(const std::string& filePath, std::string& outHash) {
        return CalculateHash(filePath, CALG_MD5, outHash);
    }

    bool HashCalculator::CalculateSHA1(const std::string& filePath, std::string& outHash) {
        return CalculateHash(filePath, CALG_SHA1, outHash);
    }

    bool HashCalculator::CalculateSHA256(const std::string& filePath, std::string& outHash) {
        return CalculateHash(filePath, CALG_SHA_256, outHash);
    }

    bool HashCalculator::CalculateAllHashes(const std::string& filePath,
                                             std::string& md5, std::string& sha1, std::string& sha256) {
        bool md5Ok = CalculateMD5(filePath, md5);
        bool sha1Ok = CalculateSHA1(filePath, sha1);
        bool sha256Ok = CalculateSHA256(filePath, sha256);
        return md5Ok && sha1Ok && sha256Ok;
    }

    std::string HashCalculator::CalculateBufferMD5(const uint8_t* data, size_t length) {
        std::string hash;
        CalculateBufferHash(data, length, CALG_MD5, hash);
        return hash;
    }

    std::string HashCalculator::CalculateBufferSHA256(const uint8_t* data, size_t length) {
        std::string hash;
        CalculateBufferHash(data, length, CALG_SHA_256, hash);
        return hash;
    }

}
