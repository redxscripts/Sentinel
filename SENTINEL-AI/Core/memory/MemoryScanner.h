#pragma once

#include "CommonTypes.h"
#include <string>
#include <vector>
#include <mutex>
#include <cstdint>
#include <thread>
#include <atomic>
#include <unordered_set>

#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#endif

namespace Sentinel {

    struct MemoryRegion {
        uint64_t baseAddress;
        uint64_t size;
        std::string state;
        std::string protection;
        std::string type;
        std::string moduleName;
        bool isExecutable;
        bool isWritable;
        bool isReadable;
        double entropy;
    };

    struct InjectionSignature {
        std::string name;
        std::string description;
        ThreatSeverity severity;
        std::vector<uint8_t> pattern;
        size_t patternOffset;
    };

    class MemoryScanner {
    public:
        static MemoryScanner& Instance();

        bool Initialize();
        void Shutdown();

        void SetThreatCallback(ThreatCallback onThreat);
        void SetProgressCallback(ProgressCallback onProgress);

        std::vector<ThreatInfo> ScanProcessMemory(uint32_t pid);
        std::vector<ThreatInfo> ScanAllProcesses();
        std::vector<ThreatInfo> ScanProcessHollowing(uint32_t pid);
        std::vector<ThreatInfo> ScanCodeInjection(uint32_t pid);
        std::vector<ThreatInfo> ScanDLLHijacking(uint32_t pid);
        std::vector<ThreatInfo> ScanShellcodePatterns(uint32_t pid);

        std::vector<MemoryRegion> GetProcessMemoryRegions(uint32_t pid);
        std::vector<MemoryRegion> GetSuspiciousMemoryRegions(uint32_t pid);

        bool IsProcessHollowed(uint32_t pid);
        bool DetectReflectiveDLL(uint32_t pid);
        bool DetectProcessDoppelganging(uint32_t pid);
        bool DetectAtomBombing(uint32_t pid);

        std::vector<ProcessInfo> GetRunningProcesses();
        std::vector<ProcessInfo> GetSuspiciousProcesses();

        bool TerminateProcess(uint32_t pid);
        bool SuspendProcess(uint32_t pid);
        bool ResumeProcess(uint32_t pid);

        double CalculateRegionEntropy(const uint8_t* data, size_t length);
        std::vector<std::string> ExtractStringsFromRegion(const uint8_t* data, size_t length, size_t minLength = 4);

    private:
        MemoryScanner() = default;
        MemoryScanner(const MemoryScanner&) = delete;
        MemoryScanner& operator=(const MemoryScanner&) = delete;

        bool ReadProcessMemory(uint32_t pid, uint64_t address, uint8_t* buffer, size_t length, size_t& bytesRead);
        bool IsAddressReadable(uint32_t pid, uint64_t address);
        std::vector<uint8_t> ReadMemoryChunk(uint32_t pid, uint64_t address, size_t length);

        bool DetectShellcode(const uint8_t* data, size_t length);
        bool DetectROPChain(const uint8_t* data, size_t length);
        bool DetectHeapSpray(const uint8_t* data, size_t length);
        bool DetectStackPivot(const uint8_t* data, size_t length);

        std::vector<InjectionSignature> m_injectionSignatures;
        std::atomic<bool> m_initialized{false};
        std::atomic<bool> m_scanning{false};
        mutable std::mutex m_mutex;
    };

}
