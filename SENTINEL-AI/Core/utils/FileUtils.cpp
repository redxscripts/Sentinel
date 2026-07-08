#include "FileUtils.h"
#include "Logger.h"

#include <algorithm>
#include <thread>
#include <mutex>
#include <atomic>

#ifdef _WIN32
#include <shlobj.h>
#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")
#endif

namespace Sentinel {

    FileUtils& FileUtils::Instance() {
        static FileUtils instance;
        return instance;
    }

    bool FileUtils::FileExists(const std::string& path) {
        return std::filesystem::exists(path);
    }

    bool FileUtils::IsDirectory(const std::string& path) {
        return std::filesystem::is_directory(path);
    }

    bool FileUtils::IsFile(const std::string& path) {
        return std::filesystem::is_regular_file(path);
    }

    uint64_t FileUtils::GetFileSize(const std::string& path) {
        if (!std::filesystem::exists(path)) return 0;
        return static_cast<uint64_t>(std::filesystem::file_size(path));
    }

    std::string FileUtils::GetFileExtension(const std::string& path) {
        return std::filesystem::path(path).extension().string();
    }

    std::string FileUtils::GetFileName(const std::string& path) {
        return std::filesystem::path(path).filename().string();
    }

    std::string FileUtils::GetDirectoryPath(const std::string& path) {
        return std::filesystem::path(path).parent_path().string();
    }

    std::string FileUtils::GetAbsolutePath(const std::string& path) {
        return std::filesystem::absolute(path).string();
    }

    bool FileUtils::ReadFileToBuffer(const std::string& path, std::vector<uint8_t>& outBuffer, size_t maxSize) {
        std::ifstream file(path, std::ios::binary);
        if (!file.is_open()) {
            Logger::Instance().Warning("Failed to open file: " + path);
            return false;
        }

        file.seekg(0, std::ios::end);
        size_t fileSize = static_cast<size_t>(file.tellg());
        file.seekg(0, std::ios::beg);

        if (maxSize > 0 && fileSize > maxSize) {
            fileSize = maxSize;
        }

        outBuffer.resize(fileSize);
        file.read(reinterpret_cast<char*>(outBuffer.data()), fileSize);
        file.close();

        return file.gcount() == static_cast<std::streamsize>(fileSize);
    }

    bool FileUtils::WriteBufferToFile(const std::string& path, const uint8_t* data, size_t length) {
        std::ofstream file(path, std::ios::binary);
        if (!file.is_open()) {
            Logger::Instance().Warning("Failed to create file: " + path);
            return false;
        }

        file.write(reinterpret_cast<const char*>(data), length);
        file.close();

        return true;
    }

    void FileUtils::EnumerateFiles(const std::string& directory,
                                   std::vector<std::string>& outFiles,
                                   bool recursive,
                                   const std::vector<std::string>& excludeExtensions) {
        if (!std::filesystem::exists(directory)) return;

        std::error_code ec;
        if (recursive) {
            for (const auto& entry : std::filesystem::recursive_directory_iterator(directory, ec)) {
                if (ec) continue;
                if (!entry.is_regular_file(ec)) continue;

                std::string ext = GetFileExtension(entry.path().string());
                std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

                bool excluded = false;
                for (const auto& exExt : excludeExtensions) {
                    if (ext == exExt) {
                        excluded = true;
                        break;
                    }
                }

                if (!excluded) {
                    outFiles.push_back(entry.path().string());
                }
            }
        } else {
            for (const auto& entry : std::filesystem::directory_iterator(directory, ec)) {
                if (ec) continue;
                if (!entry.is_regular_file(ec)) continue;

                std::string ext = GetFileExtension(entry.path().string());
                std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

                bool excluded = false;
                for (const auto& exExt : excludeExtensions) {
                    if (ext == exExt) {
                        excluded = true;
                        break;
                    }
                }

                if (!excluded) {
                    outFiles.push_back(entry.path().string());
                }
            }
        }
    }

    void FileUtils::EnumerateFilesParallel(const std::string& directory,
                                          std::vector<std::string>& outFiles,
                                          bool recursive,
                                          const std::vector<std::string>& excludeExtensions,
                                          size_t maxThreads) {
        if (maxThreads == 0) {
            maxThreads = std::thread::hardware_concurrency();
            if (maxThreads == 0) maxThreads = 4;
        }

        std::vector<std::string> subdirs;
        std::vector<std::string> localFiles;
        std::mutex filesMutex;

        std::error_code ec;
        if (!std::filesystem::exists(directory, ec)) return;

        for (const auto& entry : std::filesystem::directory_iterator(directory, ec)) {
            if (ec) continue;
            if (entry.is_directory(ec)) {
                subdirs.push_back(entry.path().string());
            } else if (entry.is_regular_file(ec)) {
                std::string ext = GetFileExtension(entry.path().string());
                std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
                bool excluded = false;
                for (const auto& exExt : excludeExtensions) {
                    if (ext == exExt) { excluded = true; break; }
                }
                if (!excluded) {
                    localFiles.push_back(entry.path().string());
                }
            }
        }

        {
            std::lock_guard<std::mutex> lock(filesMutex);
            outFiles.insert(outFiles.end(), localFiles.begin(), localFiles.end());
        }

        if (!recursive || subdirs.empty()) return;

        std::atomic<size_t> subdirIndex{0};
        std::vector<std::thread> workers;

        for (size_t i = 0; i < maxThreads; ++i) {
            workers.emplace_back([&]() {
                while (true) {
                    size_t index = subdirIndex.fetch_add(1);
                    if (index >= subdirs.size()) break;

                    std::vector<std::string> threadFiles;
                    EnumerateFiles(subdirs[index], threadFiles, true, excludeExtensions);

                    std::lock_guard<std::mutex> lock(filesMutex);
                    outFiles.insert(outFiles.end(), threadFiles.begin(), threadFiles.end());
                }
            });
        }

        for (auto& thread : workers) {
            thread.join();
        }
    }

    bool FileUtils::IsExecutable(const std::string& extension) {
        static const std::vector<std::string> exeExts = {
            ".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".com"
        };
        std::string ext = extension;
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
        return std::find(exeExts.begin(), exeExts.end(), ext) != exeExts.end();
    }

    bool FileUtils::IsArchive(const std::string& extension) {
        static const std::vector<std::string> archiveExts = {
            ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".cab", ".iso"
        };
        std::string ext = extension;
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
        return std::find(archiveExts.begin(), archiveExts.end(), ext) != archiveExts.end();
    }

    bool FileUtils::IsSystemFile(const std::string& path) {
#ifdef _WIN32
        DWORD attrs = GetFileAttributesA(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) return false;
        return (attrs & FILE_ATTRIBUTE_SYSTEM) != 0;
#else
        return false;
#endif
    }

    bool FileUtils::IsHiddenFile(const std::string& path) {
#ifdef _WIN32
        DWORD attrs = GetFileAttributesA(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) return false;
        return (attrs & FILE_ATTRIBUTE_HIDDEN) != 0;
#else
        std::string fileName = std::filesystem::path(path).filename().string();
        return !fileName.empty() && fileName[0] == '.';
#endif
    }

    bool FileUtils::IsSuspiciousExtension(const std::string& extension) {
        static const std::vector<std::string> suspExts = {
            ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".pif", ".com"
        };
        std::string ext = extension;
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
        return std::find(suspExts.begin(), suspExts.end(), ext) != suspExts.end();
    }

    std::vector<std::string> FileUtils::GetSystemDrives() {
        std::vector<std::string> drives;
#ifdef _WIN32
        char buffer[MAX_PATH];
        if (GetSystemDirectoryA(buffer, MAX_PATH)) {
            drives.push_back(std::string(buffer, 3));
        }
#endif
        return drives;
    }

    std::vector<std::string> FileUtils::GetFixedDrives() {
        std::vector<std::string> drives;
#ifdef _WIN32
        DWORD drivesMask = GetLogicalDrives();
        for (char letter = 'A'; letter <= 'Z'; ++letter) {
            if (drivesMask & 1) {
                std::string drive = std::string(1, letter) + ":\\";
                UINT type = GetDriveTypeA(drive.c_str());
                if (type == DRIVE_FIXED) {
                    drives.push_back(drive);
                }
            }
            drivesMask >>= 1;
        }
#endif
        return drives;
    }

    std::vector<std::string> FileUtils::GetRemovableDrives() {
        std::vector<std::string> drives;
#ifdef _WIN32
        DWORD drivesMask = GetLogicalDrives();
        for (char letter = 'A'; letter <= 'Z'; ++letter) {
            if (drivesMask & 1) {
                std::string drive = std::string(1, letter) + ":\\";
                UINT type = GetDriveTypeA(drive.c_str());
                if (type == DRIVE_REMOVABLE) {
                    drives.push_back(drive);
                }
            }
            drivesMask >>= 1;
        }
#endif
        return drives;
    }

    bool FileUtils::DeleteFile(const std::string& path) {
        try {
            return std::filesystem::remove(path);
        } catch (...) {
            return false;
        }
    }

    bool FileUtils::MoveFile(const std::string& source, const std::string& destination) {
        try {
            std::error_code ec;
            std::filesystem::rename(source, destination, ec);
            return !ec;
        } catch (...) {
            return false;
        }
    }

    bool FileUtils::CopyFile(const std::string& source, const std::string& destination) {
        try {
            std::error_code ec;
            std::filesystem::copy_file(source, destination, std::filesystem::copy_options::overwrite_existing, ec);
            return !ec;
        } catch (...) {
            return false;
        }
    }

    std::string FileUtils::ExpandEnvironmentVariables(const std::string& path) {
        if (path.empty()) return path;
#ifdef _WIN32
        char expanded[MAX_PATH] = {0};
        DWORD result = ExpandEnvironmentStringsA(path.c_str(), expanded, MAX_PATH);
        if (result > 0 && result < MAX_PATH) {
            return std::string(expanded);
        }
#endif
        return path;
    }

    std::string FileUtils::GetSpecialFolderPath(int csidl) {
#ifdef _WIN32
        char path[MAX_PATH] = {0};
        if (SUCCEEDED(SHGetFolderPathA(nullptr, csidl, nullptr, 0, path))) {
            return std::string(path);
        }
#endif
        return "";
    }

    std::string FileUtils::GetTempPath() {
#ifdef _WIN32
        char path[MAX_PATH] = {0};
        GetTempPathA(MAX_PATH, path);
        return std::string(path);
#else
        return "/tmp/";
#endif
    }

    void FileUtils::EnumerateFilesRecursive(const std::string& directory,
                                           std::vector<std::string>& outFiles,
                                           const std::vector<std::string>& excludeExtensions) {
        std::error_code ec;
        if (!std::filesystem::exists(directory, ec)) return;

        for (const auto& entry : std::filesystem::recursive_directory_iterator(directory, ec)) {
            if (ec) continue;
            if (!entry.is_regular_file(ec)) continue;

            std::string ext = GetFileExtension(entry.path().string());
            std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

            bool excluded = false;
            for (const auto& exExt : excludeExtensions) {
                if (ext == exExt) { excluded = true; break; }
            }

            if (!excluded) {
                outFiles.push_back(entry.path().string());
            }
        }
    }

    bool FileUtils::HasExtension(const std::string& path, const std::string& ext) {
        std::string pathExt = GetFileExtension(path);
        std::transform(pathExt.begin(), pathExt.end(), pathExt.begin(), ::tolower);
        std::string searchExt = ext;
        std::transform(searchExt.begin(), searchExt.end(), searchExt.begin(), ::tolower);
        return pathExt == searchExt;
    }

}
