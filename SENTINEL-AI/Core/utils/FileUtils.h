#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <filesystem>
#include <functional>

#ifdef _WIN32
#include <windows.h>
#endif

namespace Sentinel {

    class FileUtils {
    public:
        static FileUtils& Instance();

        bool FileExists(const std::string& path);
        bool IsDirectory(const std::string& path);
        bool IsFile(const std::string& path);
        uint64_t GetFileSize(const std::string& path);
        std::string GetFileExtension(const std::string& path);
        std::string GetFileName(const std::string& path);
        std::string GetDirectoryPath(const std::string& path);
        std::string GetAbsolutePath(const std::string& path);

        bool ReadFileToBuffer(const std::string& path, std::vector<uint8_t>& outBuffer, size_t maxSize = 0);
        bool WriteBufferToFile(const std::string& path, const uint8_t* data, size_t length);

        void EnumerateFiles(const std::string& directory,
                           std::vector<std::string>& outFiles,
                           bool recursive = true,
                           const std::vector<std::string>& excludeExtensions = {});

        void EnumerateFilesParallel(const std::string& directory,
                                   std::vector<std::string>& outFiles,
                                   bool recursive = true,
                                   const std::vector<std::string>& excludeExtensions = {},
                                   size_t maxThreads = 0);

        bool IsExecutable(const std::string& extension);
        bool IsArchive(const std::string& extension);
        bool IsSystemFile(const std::string& path);
        bool IsHiddenFile(const std::string& path);
        bool IsSuspiciousExtension(const std::string& extension);

        std::vector<std::string> GetSystemDrives();
        std::vector<std::string> GetFixedDrives();
        std::vector<std::string> GetRemovableDrives();

        bool DeleteFile(const std::string& path);
        bool MoveFile(const std::string& source, const std::string& destination);
        bool CopyFile(const std::string& source, const std::string& destination);

        std::string ExpandEnvironmentVariables(const std::string& path);
        std::string GetSpecialFolderPath(int csidl);
        std::string GetTempPath();

    private:
        FileUtils() = default;
        FileUtils(const FileUtils&) = delete;
        FileUtils& operator=(const FileUtils&) = delete;

        void EnumerateFilesRecursive(const std::string& directory,
                                     std::vector<std::string>& outFiles,
                                     const std::vector<std::string>& excludeExtensions);
        bool HasExtension(const std::string& path, const std::string& ext);
    };

}
