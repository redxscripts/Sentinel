#include "MemoryScanner.h"
#include "ThreatDetector.h"
#include "HashCalculator.h"
#include "Logger.h"
#include "FileUtils.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#ifdef _WIN32
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "dbghelp.lib")
#endif

namespace Sentinel {

    MemoryScanner& MemoryScanner::Instance() {
        static MemoryScanner instance;
        return instance;
    }

    bool MemoryScanner::Initialize() {
        if (m_initialized.load()) return true;

        m_injectionSignatures = {
            {"Shellcode_Common", "Common shellcode pattern", ThreatSeverity::High,
             {0x90, 0x90, 0x90, 0x90, 0xCC}, 0},
            {"ProcessHollowing", "Process hollowing indicator", ThreatSeverity::Critical,
             {0x55, 0x8B, 0xEC, 0x83, 0xEC}, 0},
            {"ReflectiveLoader", "Reflective DLL loader pattern", ThreatSeverity::High,
             {0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x8B, 0x40}, 0},
            {"StackPivot", "Stack pivot gadget", ThreatSeverity::High,
             {0x5C, 0x5D, 0xC3}, 0},
            {"ROP_Gadget", "Common ROP gadget pattern", ThreatSeverity::Medium,
             {0xC3, 0x90, 0x90}, 0},
        };

        SymInitialize(GetCurrentProcess(), nullptr, TRUE);
        m_initialized.store(true);
        Logger::Instance().Info("MemoryScanner initialized with " + std::to_string(m_injectionSignatures.size()) + " signatures");
        return true;
    }

    void MemoryScanner::Shutdown() {
        m_scanning.store(false);
        m_initialized.store(false);
        SymCleanup(GetCurrentProcess());
    }

    void MemoryScanner::SetThreatCallback(ThreatCallback onThreat) {
    }

    void MemoryScanner::SetProgressCallback(ProgressCallback onProgress) {
    }

    std::vector<ProcessInfo> MemoryScanner::GetRunningProcesses() {
        std::vector<ProcessInfo> processes;

#ifdef _WIN32
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            return processes;
        }

        PROCESSENTRY32A pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32A);

        if (!Process32FirstA(hSnapshot, &pe32)) {
            CloseHandle(hSnapshot);
            return processes;
        }

        do {
            ProcessInfo info{};
            info.pid = pe32.th32ProcessID;
            info.parentPid = pe32.th32ParentProcessID;
            info.name = pe32.szExeFile;
            info.user = "";

            HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe32.th32ProcessID);
            if (hProcess) {
                char path[MAX_PATH] = {0};
                if (GetModuleFileNameExA(hProcess, nullptr, path, MAX_PATH)) {
                    info.path = path;
                }

                PROCESS_MEMORY_COUNTERS pmc;
                if (GetProcessMemoryInfo(hProcess, &pmc, sizeof(pmc))) {
                    info.memoryUsageMB = static_cast<uint32_t>(pmc.WorkingSetSize / (1024 * 1024));
                }

                FILETIME ftCreate, ftExit, ftKernel, ftUser;
                if (GetProcessTimes(hProcess, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
                    ULARGE_INTEGER uli;
                    uli.LowPart = ftUser.dwLowDateTime;
                    uli.HighPart = ftUser.dwHighDateTime;
                    double cpuTime = static_cast<double>(uli.QuadPart) / 10000000.0;
                    info.cpuUsage = cpuTime;
                }

                CloseHandle(hProcess);
            }

            info.isSystemProcess = (pe32.th32ProcessID == 4) ||
                                   info.name == "System" ||
                                   info.name == "smss.exe" ||
                                   info.name == "csrss.exe" ||
                                   info.name == "wininit.exe" ||
                                   info.name == "winlogon.exe" ||
                                   info.name == "services.exe" ||
                                   info.name == "lsass.exe";

            processes.push_back(info);
        } while (Process32NextA(hSnapshot, &pe32));

        CloseHandle(hSnapshot);
#endif

        return processes;
    }

    std::vector<ProcessInfo> MemoryScanner::GetSuspiciousProcesses() {
        auto processes = GetRunningProcesses();
        std::vector<ProcessInfo> suspicious;

        std::vector<std::string> suspiciousNames = {
            "svchost.exe", "rundll32.exe", "mshta.exe", "cmd.exe",
            "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
            "msbuild.exe", "installutil.exe"
        };

        for (const auto& proc : processes) {
            if (proc.isSystemProcess) continue;

            std::string name = proc.name;
            std::transform(name.begin(), name.end(), name.begin(), ::tolower);

            for (const auto& suspName : suspiciousNames) {
                if (name == suspName) {
                    proc.isSuspicious = true;
                    proc.riskLevel = ThreatSeverity::Medium;
                    suspicious.push_back(proc);
                    break;
                }
            }
        }

        return suspicious;
    }

    std::vector<MemoryRegion> MemoryScanner::GetProcessMemoryRegions(uint32_t pid) {
        std::vector<MemoryRegion> regions;

#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (hProcess == nullptr) return regions;

        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);

        for (uint64_t addr = reinterpret_cast<uint64_t>(sysInfo.lpMinimumApplicationAddress);
             addr < reinterpret_cast<uint64_t>(sysInfo.lpMaximumApplicationAddress); ) {

            MEMORY_BASIC_INFORMATION mbi;
            SIZE_T result = VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
            if (result == 0) break;

            MemoryRegion region{};
            region.baseAddress = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            region.size = static_cast<uint64_t>(mbi.RegionSize);
            region.state = (mbi.State == MEM_COMMIT) ? "Committed" : "Reserved";
            region.type = (mbi.Type == MEM_IMAGE) ? "Image" :
                         (mbi.Type == MEM_MAPPED) ? "Mapped" :
                         (mbi.Type == MEM_PRIVATE) ? "Private" : "Unknown";

            region.isReadable = (mbi.Protect & PAGE_READONLY) || (mbi.Protect & PAGE_READWRITE) ||
                                (mbi.Protect & PAGE_WRITECOPY) || (mbi.Protect & PAGE_EXECUTE_READ) ||
                                (mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_WRITECOPY);
            region.isWritable = (mbi.Protect & PAGE_READWRITE) || (mbi.Protect & PAGE_WRITECOPY) ||
                                (mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_WRITECOPY);
            region.isExecutable = (mbi.Protect & PAGE_EXECUTE) || (mbi.Protect & PAGE_EXECUTE_READ) ||
                                  (mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_WRITECOPY);

            if (region.isExecutable && region.size > 0 && region.size < 10 * 1024 * 1024) {
                std::vector<uint8_t> buffer(static_cast<size_t>(std::min<uint64_t>(region.size, 65536)));
                SIZE_T bytesRead = 0;
                if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), buffer.size(), &bytesRead)) {
                    region.entropy = CalculateRegionEntropy(buffer.data(), bytesRead);
                }
            }

            regions.push_back(region);
            addr += mbi.RegionSize;
        }

        CloseHandle(hProcess);
#endif

        return regions;
    }

    std::vector<MemoryRegion> MemoryScanner::GetSuspiciousMemoryRegions(uint32_t pid) {
        auto regions = GetProcessMemoryRegions(pid);
        std::vector<MemoryRegion> suspicious;

        for (const auto& region : regions) {
            if (region.isExecutable && region.isWritable && region.entropy > 6.5) {
                suspicious.push_back(region);
            }
        }

        return suspicious;
    }

    std::vector<ThreatInfo> MemoryScanner::ScanProcessMemory(uint32_t pid) {
        std::vector<ThreatInfo> threats;
        auto regions = GetProcessMemoryRegions(pid);

        for (const auto& region : regions) {
            if (!region.isExecutable) continue;
            if (region.size < 64 || region.size > 100 * 1024 * 1024) continue;

            if (region.entropy > 7.0) {
                ThreatInfo info{};
                info.id = 0;
                info.name = "Suspicious Memory Region";
                info.displayName = "High entropy executable memory in PID " + std::to_string(pid);
                info.type = ThreatType::FilelessMalware;
                info.severity = ThreatSeverity::High;
                info.processName = "PID:" + std::to_string(pid);
                info.processId = pid;
                info.description = "Executable memory region with high entropy (possible encrypted shellcode)";
                info.recommendation = "Investigate process and dump memory for analysis";
                info.aiConfidence = 0.75;
                info.detectedAt = std::chrono::system_clock::now();
                info.quarantined = false;
                info.whitelisted = false;
                threats.push_back(info);
            }
        }

        return threats;
    }

    std::vector<ThreatInfo> MemoryScanner::ScanAllProcesses() {
        std::vector<ThreatInfo> allThreats;
        auto processes = GetRunningProcesses();

        for (const auto& proc : processes) {
            if (proc.pid == 0 || proc.pid == 4) continue;
            auto threats = ScanProcessMemory(proc.pid);
            allThreats.insert(allThreats.end(), threats.begin(), threats.end());
        }

        return allThreats;
    }

    std::vector<ThreatInfo> MemoryScanner::ScanProcessHollowing(uint32_t pid) {
        std::vector<ThreatInfo> threats;
#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (hProcess == nullptr) return threats;

        char exePath[MAX_PATH] = {0};
        if (GetModuleFileNameExA(hProcess, nullptr, exePath, MAX_PATH)) {
            std::string path(exePath);
            std::transform(path.begin(), path.end(), path.begin(), ::tolower);

            std::vector<MemoryRegion> regions = GetProcessMemoryRegions(pid);
            for (const auto& region : regions) {
                if (region.isExecutable && region.size > 0x1000) {
                    std::vector<uint8_t> buffer(static_cast<size_t>(std::min<uint64_t>(region.size, 65536)));
                    SIZE_T bytesRead = 0;
                    if (ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(region.baseAddress),
                                          buffer.data(), buffer.size(), &bytesRead)) {
                        if (DetectShellcode(buffer.data(), bytesRead) || DetectROPChain(buffer.data(), bytesRead)) {
                            ThreatInfo info{};
                            info.id = 0;
                            info.name = "Process Hollowing Detected";
                            info.displayName = "Suspicious code in process memory";
                            info.type = ThreatType::ProcessHollowing;
                            info.severity = ThreatSeverity::Critical;
                            info.processId = pid;
                            info.processName = std::to_string(pid);
                            info.description = "Executable memory region contains shellcode or ROP chain";
                            info.recommendation = "Terminate process immediately and investigate";
                            info.aiConfidence = 0.85;
                            info.detectedAt = std::chrono::system_clock::now();
                            info.quarantined = false;
                            info.whitelisted = false;
                            threats.push_back(info);
                        }
                    }
                }
            }
        }

        CloseHandle(hProcess);
#endif
        return threats;
    }

    std::vector<ThreatInfo> MemoryScanner::ScanCodeInjection(uint32_t pid) {
        std::vector<ThreatInfo> threats;
#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, pid);
        if (hProcess == nullptr) return threats;

        auto regions = GetProcessMemoryRegions(pid);
        for (const auto& region : regions) {
            if (region.isWritable && region.size >= 4096 && region.entropy > 6.0) {
                std::vector<uint8_t> buffer(static_cast<size_t>(std::min<uint64_t>(region.size, 65536)));
                SIZE_T bytesRead = 0;
                if (ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(region.baseAddress),
                                      buffer.data(), buffer.size(), &bytesRead)) {
                    if (DetectShellcode(buffer.data(), bytesRead)) {
                        ThreatInfo info{};
                        info.id = 0;
                        info.name = "Code Injection Detected";
                        info.displayName = "Shellcode in writable memory region";
                        info.type = ThreatType::CodeInjection;
                        info.severity = ThreatSeverity::Critical;
                        info.processId = pid;
                        info.processName = std::to_string(pid);
                        info.description = "Writable memory region contains shellcode patterns";
                        info.recommendation = "Terminate process and analyze dumped memory";
                        info.aiConfidence = 0.8;
                        info.detectedAt = std::chrono::system_clock::now();
                        info.quarantined = false;
                        info.whitelisted = false;
                        threats.push_back(info);
                    }
                }
            }
        }

        CloseHandle(hProcess);
#endif
        return threats;
    }

    std::vector<ThreatInfo> MemoryScanner::ScanDLLHijacking(uint32_t pid) {
        std::vector<ThreatInfo> threats;
        return threats;
    }

    std::vector<ThreatInfo> MemoryScanner::ScanShellcodePatterns(uint32_t pid) {
        std::vector<ThreatInfo> threats;

        for (const auto& sig : m_injectionSignatures) {
            if (sig.pattern.empty()) continue;
        }

        return threats;
    }

    bool MemoryScanner::IsProcessHollowed(uint32_t pid) {
        auto hollowing = ScanProcessHollowing(pid);
        return !hollowing.empty();
    }

    bool MemoryScanner::DetectReflectiveDLL(uint32_t pid) {
        return false;
    }

    bool MemoryScanner::DetectProcessDoppelganging(uint32_t pid) {
        return false;
    }

    bool MemoryScanner::DetectAtomBombing(uint32_t pid) {
        return false;
    }

    bool MemoryScanner::TerminateProcess(uint32_t pid) {
#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (hProcess == nullptr) return false;
        bool result = TerminateProcess(hProcess, 1);
        CloseHandle(hProcess);
        return result;
#else
        return false;
#endif
    }

    bool MemoryScanner::SuspendProcess(uint32_t pid) {
#ifdef _WIN32
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        THREADENTRY32 te32;
        te32.dwSize = sizeof(THREADENTRY32);

        if (!Thread32First(hSnapshot, &te32)) {
            CloseHandle(hSnapshot);
            return false;
        }

        do {
            if (te32.th32OwnerProcessID == pid) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te32.th32ThreadID);
                if (hThread) {
                    SuspendThread(hThread);
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te32));

        CloseHandle(hSnapshot);
        return true;
#else
        return false;
#endif
    }

    bool MemoryScanner::ResumeProcess(uint32_t pid) {
#ifdef _WIN32
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        THREADENTRY32 te32;
        te32.dwSize = sizeof(THREADENTRY32);

        if (!Thread32First(hSnapshot, &te32)) {
            CloseHandle(hSnapshot);
            return false;
        }

        do {
            if (te32.th32OwnerProcessID == pid) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te32.th32ThreadID);
                if (hThread) {
                    ResumeThread(hThread);
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te32));

        CloseHandle(hSnapshot);
        return true;
#else
        return false;
#endif
    }

    double MemoryScanner::CalculateRegionEntropy(const uint8_t* data, size_t length) {
        if (length == 0) return 0.0;

        std::vector<int> counts(256, 0);
        for (size_t i = 0; i < length; ++i) {
            counts[data[i]]++;
        }

        double entropy = 0.0;
        for (int count : counts) {
            if (count > 0) {
                double p = static_cast<double>(count) / length;
                entropy -= p * std::log2(p);
            }
        }
        return entropy;
    }

    std::vector<std::string> MemoryScanner::ExtractStringsFromRegion(const uint8_t* data, size_t length, size_t minLength) {
        std::vector<std::string> strings;
        std::string current;

        for (size_t i = 0; i < length; ++i) {
            if (data[i] >= 0x20 && data[i] <= 0x7E) {
                current += static_cast<char>(data[i]);
            } else {
                if (current.length() >= minLength) {
                    strings.push_back(current);
                }
                current.clear();
            }
        }

        if (current.length() >= minLength) {
            strings.push_back(current);
        }

        return strings;
    }

    bool MemoryScanner::DetectShellcode(const uint8_t* data, size_t length) {
        if (length < 16) return false;

        for (const auto& sig : m_injectionSignatures) {
            if (sig.pattern.empty()) continue;
            for (size_t i = 0; i <= length - sig.pattern.size(); ++i) {
                bool match = true;
                for (size_t j = 0; j < sig.pattern.size(); ++j) {
                    if (sig.pattern[j] != 0x00 && data[i + j] != sig.pattern[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) return true;
            }
        }

        int nopCount = 0;
        for (size_t i = 0; i < length; ++i) {
            if (data[i] == 0x90) nopCount++;
        }
        if (nopCount > static_cast<int>(length * 0.3)) return true;

        return false;
    }

    bool MemoryScanner::DetectROPChain(const uint8_t* data, size_t length) {
        if (length < 16) return false;

        int retCount = 0;
        for (size_t i = 0; i < length - 1; ++i) {
            if (data[i] == 0xC3 && data[i+1] == 0xCC) {
                retCount++;
            }
        }
        return retCount > 3;
    }

    bool MemoryScanner::DetectHeapSpray(const uint8_t* data, size_t length) {
        if (length < 256) return false;

        std::vector<int> counts(256, 0);
        for (size_t i = 0; i < length; ++i) {
            counts[data[i]]++;
        }

        int maxCount = 0;
        for (int count : counts) {
            maxCount = std::max(maxCount, count);
        }

        return (static_cast<double>(maxCount) / length) > 0.5;
    }

    bool MemoryScanner::DetectStackPivot(const uint8_t* data, size_t length) {
        if (length < 16) return false;

        for (size_t i = 0; i < length - 2; ++i) {
            if (data[i] == 0x5C && data[i+1] == 0x5D && data[i+2] == 0xC3) {
                return true;
            }
        }
        return false;
    }

    bool MemoryScanner::ReadProcessMemory(uint32_t pid, uint64_t address, uint8_t* buffer, size_t length, size_t& bytesRead) {
#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_VM_READ, FALSE, pid);
        if (hProcess == nullptr) {
            bytesRead = 0;
            return false;
        }

        SIZE_T read = 0;
        BOOL result = ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(address), buffer, length, &read);
        CloseHandle(hProcess);

        bytesRead = static_cast<size_t>(read);
        return result == TRUE;
#else
        bytesRead = 0;
        return false;
#endif
    }

    bool MemoryScanner::IsAddressReadable(uint32_t pid, uint64_t address) {
#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (hProcess == nullptr) return false;

        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T result = VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi));
        CloseHandle(hProcess);

        if (result == 0) return false;
        return mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_READONLY || mbi.Protect & PAGE_READWRITE || mbi.Protect & PAGE_EXECUTE_READ);
#else
        return false;
#endif
    }

    std::vector<uint8_t> MemoryScanner::ReadMemoryChunk(uint32_t pid, uint64_t address, size_t length) {
        std::vector<uint8_t> buffer(length);
        size_t bytesRead = 0;
        if (ReadProcessMemory(pid, address, buffer.data(), length, bytesRead)) {
            buffer.resize(bytesRead);
        } else {
            buffer.clear();
        }
        return buffer;
    }

}
