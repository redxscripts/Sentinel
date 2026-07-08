#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <fstream>
#include <filesystem>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
#endif

namespace Sentinel {

    class HashCalculator {
    public:
        static HashCalculator& Instance();

        bool CalculateMD5(const std::string& filePath, std::string& outHash);
        bool CalculateSHA1(const std::string& filePath, std::string& outHash);
        bool CalculateSHA256(const std::string& filePath, std::string& outHash);
        bool CalculateAllHashes(const std::string& filePath,
                                 std::string& md5, std::string& sha1, std::string& sha256);

        std::string CalculateBufferMD5(const uint8_t* data, size_t length);
        std::string CalculateBufferSHA256(const uint8_t* data, size_t length);

        std::string HashToHex(const uint8_t* hash, uint32_t length);
        static std::string BytesToHex(const uint8_t* bytes, size_t length);

    private:
        HashCalculator() = default;
        HashCalculator(const HashCalculator&) = delete;
        HashCalculator& operator=(const HashCalculator&) = delete;

        bool CalculateHash(const std::string& filePath, ALG_ID algId, std::string& outHash);
        bool CalculateBufferHash(const uint8_t* data, size_t length, ALG_ID algId, std::string& outHash);
        std::string FormatHash(const uint8_t* hash, DWORD length);
    };

}
