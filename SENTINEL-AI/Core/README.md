# SENTINEL AI Core Engine

Production-ready C++23 security scanning engine for SENTINEL AI v4.0.0.

## Components

- **ScanEngine**: Master orchestrator for all scan types
- **ThreatDetector**: Multi-layered threat analysis (PE, scripts, documents, entropy, heuristics)
- **SignatureScanner**: Hash-based and pattern-based malware detection with indexed lookup
- **MemoryScanner**: Process memory analysis, injection detection, hollowing detection, shellcode patterns
- **NetworkMonitor**: TCP/UDP connection enumeration, C2 detection, firewall rule management
- **RegistryScanner**: Persistence mechanism detection, startup entry analysis, suspicious value detection
- **RealtimeMonitor**: Real-time guard for file system, processes, network, and registry
- **Utilities**: HashCalculator, FileUtils, CryptoUtils, Logger

## Build

```bash
cmake -B build -S .
cmake --build build --config Release
```

## CLI Usage

```bash
SentinelCLI --quick       # Quick scan (critical areas)
SentinelCLI --full        # Full system scan
SentinelCLI --memory      # Memory-only scan
SentinelCLI --network     # Network scan
SentinelCLI --registry    # Registry scan
SentinelCLI --scan C:\\Users\\User\\Downloads  # Custom path scan
```

## Requirements

- Windows 10/11 (x64)
- Visual Studio 2022 with C++23 support
- CMake 3.20+
- Windows SDK 10.0.22621+
