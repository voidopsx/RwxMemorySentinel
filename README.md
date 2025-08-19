# 🛡️ RwxMemorySentinel

RwxMemorySentinel is an **APT-grade live forensic scanner** for Windows, engineered to **hunt, expose and analyze stealth in-memory threats** operating inside **RWX (Read-Write-Execute) memory regions**.  
It delivers **precision detection with zero noise**, crafted for elite blue team analysts and red team operators.

---

## 🚀 Core Capabilities
- 🔍 **RWX Memory Intelligence** – hunts rogue executable regions across all active processes  
- 🧩 **Shellcode & Reflective Loader Detection** – unmasks manual maps, reflective DLLs, and inline shellcode payloads  
- 📊 **Entropy & Heuristic Engine** – flags encrypted or packed memory blocks with high randomness  
- 🧵 **Thread Origin Analysis** – detects hidden threads starting from unbacked memory areas  
- 🛠 **Syscall Stub & Hook Tracing** – reveals stealth API bypasses and anti-forensic tricks  
- 📦 **Memory Auto-Dump** – extracts suspicious segments for forensic triage and reverse engineering  
- 📑 **JSON/Log Export** – machine-ready structured intelligence for SIEM and IR pipelines  
- ⚡ **High-Performance** – modern C++ core, optimized for speed with minimal footprint  

---

## 📸 Example Scan
```
PID     Process         Suspicious RWX Regions   Threat Level
-------------------------------------------------------------
1048    explorer.exe    2 (dumped)               High
2764    winword.exe     1 (shellcode)            Critical
3980    powershell.exe  3 (manual map, hooks)    Critical
```

---

## 🛠 Build Instructions
```bash
git clone https://github.com/voidopsx/RwxMemorySentinel.git
cd RwxMemorySentinel
msbuild RwxMemorySentinel.sln /p:Configuration=Release
```

Binary output:
```
bin/Release/RwxMemorySentinel.exe
```

---

## ⚡ Usage
Run with elevated privileges (Administrator) for full visibility:
```bash
RwxMemorySentinel.exe
```

Arguments:
```
  -json <file>     Export results to JSON
  -dump            Auto-dump flagged memory
  -verbose         Enable extended forensic telemetry
```

---

## 🧬 Detection Matrix
✔️ RWX private pages without module mapping  
✔️ Hidden manual maps / reflective loaders  
✔️ Encrypted shellcode (high entropy detection)  
✔️ Thread execution from suspicious memory regions  
✔️ Inline syscalls & API stubs hooking  
✔️ Packed/unbacked PE images in memory  

---

## ⚖️ License
Distributed under the **MIT License**.  
See [LICENSE](LICENSE) for more information.

---

## 👤 Author
Developed by **voidopsx**  
🔗 Forged for blue team defense and red team precision.  

---

⭐ If this project pushes your analysis to the next level, **star it** and contribute to its evolution.
