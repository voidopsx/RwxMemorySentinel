// RwxMemorySentinel
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <vector>
#include <string>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <unordered_set>

#pragma comment(lib,"psapi.lib")

// colores
static void EnableVT() {
    DWORD m; HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE) return; if (!GetConsoleMode(h, &m)) return;
    SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}
static const char* C0 = "\x1b[0m", * CDIM = "\x1b[2m", * CRED = "\x1b[31m", * CYEL = "\x1b[33m", * CGRN = "\x1b[32m", * CCYN = "\x1b[36m", * CMAG = "\x1b[35m";

// util mem
static bool has_exec(DWORD p) { p &= 0xFF; return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY; }
static bool is_rwx(DWORD p) { p &= 0xFF; return p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY; }
static const char* pstr(DWORD p) { switch (p & 0xFF) { case PAGE_EXECUTE:return"X--"; case PAGE_EXECUTE_READ:return"RX-"; case PAGE_EXECUTE_READWRITE:return"RWX"; case PAGE_EXECUTE_WRITECOPY:return"RCX"; case PAGE_READWRITE:return"RW-"; case PAGE_READONLY:return"R--"; default:return"?"; } }
                                                                        static const char* tstr(DWORD t) { if (t == MEM_IMAGE)return"IMAGE"; if (t == MEM_MAPPED)return"MAPPED"; if (t == MEM_PRIVATE)return"PRIVATE"; return"?"; }
                                                                        static std::string baseName(const std::string& s) { size_t p = s.find_last_of("\\/"); return p == std::string::npos ? s : s.substr(p + 1); }
                                                                        static std::string getProcName(HANDLE h) { char b[MAX_PATH]{}; if (GetProcessImageFileNameA(h, b, MAX_PATH)) return baseName(b); return "unknown.exe"; }

                                                                        struct ModSpan { uintptr_t lo; size_t sz; };
                                                                        static std::vector<ModSpan> getSpans(HANDLE p) {
                                                                            std::vector<ModSpan> v; HMODULE m[2048]; DWORD cb = 0;
                                                                            if (EnumProcessModulesEx(p, m, sizeof(m), &cb, LIST_MODULES_ALL)) {
                                                                                size_t n = cb / sizeof(HMODULE); v.reserve(n);
                                                                                for (size_t i = 0; i < n; i++) {
                                                                                    MODULEINFO mi{}; if (GetModuleInformation(p, m[i], &mi, sizeof(mi)))
                                                                                        v.push_back({ (uintptr_t)mi.lpBaseOfDll,(size_t)mi.SizeOfImage });
                                                                                }
                                                                                std::sort(v.begin(), v.end(), [](auto& a, auto& b) {return a.lo < b.lo; });
                                                                            } return v;
                                                                        }
                                                                        static bool addrInImage(const std::vector<ModSpan>& sp, uintptr_t a) {
                                                                            size_t lo = 0, hi = sp.size(); while (lo < hi) {
                                                                                size_t mid = (lo + hi) / 2; auto& m = sp[mid];
                                                                                if (a < m.lo) hi = mid; else if (a >= m.lo + m.sz) lo = mid + 1; else return true;
                                                                            } return false;
                                                                        }

                                                                        // features
                                                                        static double entropy(const uint8_t* d, size_t n) {
                                                                            if (!d || !n) return 0.0; double f[256]{}; for (size_t i = 0; i < n; i++) f[d[i]]++;
                                                                            double H = 0.0; for (int i = 0; i < 256; i++) if (f[i]) { double p = f[i] / n; H -= p * (std::log(p) / std::log(2.0)); } return H;
                                                                        }
                                                                        static bool hasASCII(const uint8_t* d, size_t n, const char* s) { size_t m = strlen(s); if (n < m) return false; for (size_t i = 0; i <= n - m; i++) if (!memcmp(d + i, s, m)) return true; return false; }
                                                                        static size_t countPIC(const uint8_t* d, size_t n) {
                                                                            size_t c = 0; for (size_t i = 0; i < n; i++) {
                                                                                uint8_t b = d[i];
                                                                                if (b == 0xE8 || b == 0xE9 || b == 0xCC) c++;
                                                                                else if (b == 0xFF && i + 1 < n) { uint8_t b2 = d[i + 1] & 0x38; if (b2 == 0x10 || b2 == 0x20) c++; }
                                                                                else if (b == 0x0F && i + 1 < n && d[i + 1] == 0x05) c++;
                                                                            } return c;
                                                                        }
                                                                        static bool looksPE(const uint8_t* d, size_t n) {
                                                                            if (n < 0x40) return false;
                                                                            if (!(d[0] == 'M' && d[1] == 'Z')) return false;
                                                                            if (hasASCII(d, n, "This program cannot be run in DOS mode")) return true;
                                                                            uint32_t e = *(uint32_t*)(d + 0x3C); return (e + 4 < n && d[e] == 'P' && d[e + 1] == 'E' && d[e + 2] == 0 && d[e + 3] == 0);
                                                                        }
                                                                        // stub de syscall ntdll clásico: 4C 8B D1  B8 ?? ?? 00 00  0F 05  C3
                                                                        static bool hasSyscallStub(const uint8_t* d, size_t n) {
                                                                            if (n < 11) return false;
                                                                            for (size_t i = 0; i + 11 <= n; i++) if (d[i] == 0x4C && d[i + 1] == 0x8B && d[i + 2] == 0xD1 && d[i + 3] == 0xB8 && d[i + 8] == 0x0F && d[i + 9] == 0x05 && d[i + 10] == 0xC3) return true;
                                                                            return false;
                                                                        }

                                                                        // Win32StartAddress
                                                                        typedef LONG NTSTATUS;
                                                                        typedef NTSTATUS(NTAPI* PFN_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
                                                                        static PFN_NtQueryInformationThread pNtQIT = nullptr;
                                                                        static void initNt() { if (!pNtQIT) pNtQIT = (PFN_NtQueryInformationThread)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread"); }
                                                                        static bool anyThreadStartsInside(DWORD pid, uintptr_t base, SIZE_T size) {
                                                                            initNt(); if (!pNtQIT) return false;
                                                                            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); if (snap == INVALID_HANDLE_VALUE) return false;
                                                                            THREADENTRY32 te{}; te.dwSize = sizeof(te); bool hit = false;
                                                                            if (Thread32First(snap, &te)) {
                                                                                do {
                                                                                    if (te.th32OwnerProcessID != pid) continue;
                                                                                    HANDLE th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                                                                                    if (!th) continue; PVOID start = nullptr;
                                                                                    if (pNtQIT(th, 9, &start, sizeof(start), nullptr) == 0) { uintptr_t a = (uintptr_t)start; if (a >= base && a < base + size) { hit = true; CloseHandle(th); break; } }
                                                                                    CloseHandle(th);
                                                                                } while (Thread32Next(snap, &te));
                                                                            }
                                                                            CloseHandle(snap); return hit;
                                                                        }

                                                                        // whitelist
                                                                        static bool isWhitelisted(std::string n) {
                                                                            for (auto& c : n) c = (char)tolower(c);
                                                                            const char* k[] = { "brave.exe","chrome.exe","msedge.exe","msedgewebview2.exe","discord.exe","spotify.exe",
                                                                                             "devenv.exe","msbuild.exe","perfwatson2.exe","vctip.exe",
                                                                                             "dotnet.exe","java.exe","node.exe","lm studio.exe" };
                                                                            for (auto s : k) if (n.find(s) != std::string::npos) return true; return false;
                                                                        }

                                                                        // types
                                                                        struct Finding {
                                                                            DWORD pid; std::string proc; void* base; SIZE_T size; DWORD prot; DWORD type;
                                                                            bool inImage; bool rwx; double H; double picRatio;
                                                                            bool hasPE, hasMZ, hasNET, hasAPI, hasSysStub, threadIn;
                                                                            int score; const char* sev;
                                                                        };

                                                                        struct Opts { bool paranoid = false; int autoDump = 1; const char* jsonPath = nullptr; bool showWL = false; };

                                                                        // scan helpers
                                                                        static void featureScan(HANDLE p, uintptr_t addr, SIZE_T rsz, Finding& f) {
                                                                            SIZE_T smp = (SIZE_T)std::min<SIZE_T>(rsz, 96 * 1024);
                                                                            std::vector<uint8_t> buf(smp); SIZE_T rd = 0;
                                                                            if (!ReadProcessMemory(p, (LPCVOID)addr, buf.data(), smp, &rd) || !rd) { f.H = 0.0; return; }
                                                                            f.H = entropy(buf.data(), rd);
                                                                            size_t pic = countPIC(buf.data(), rd);
                                                                            f.picRatio = rd ? (double)pic / (double)rd : 0.0;
                                                                            f.hasMZ = (rd > 2 && buf[0] == 'M' && buf[1] == 'Z');
                                                                            f.hasPE = looksPE(buf.data(), rd);
                                                                            f.hasNET = hasASCII(buf.data(), rd, "http://") || hasASCII(buf.data(), rd, "https://") ||
                                                                                hasASCII(buf.data(), rd, "powershell") || hasASCII(buf.data(), rd, "PowerShell");
                                                                            f.hasAPI = hasASCII(buf.data(), rd, "VirtualAlloc") || hasASCII(buf.data(), rd, "VirtualProtect") ||
                                                                                hasASCII(buf.data(), rd, "CreateRemoteThread") || hasASCII(buf.data(), rd, "LoadLibrary") ||
                                                                                hasASCII(buf.data(), rd, "WinExec") || hasASCII(buf.data(), rd, "ShellExecute");
                                                                            f.hasSysStub = hasSyscallStub(buf.data(), rd);
                                                                        }

                                                                        // clasificación dura (sin score inflado)
                                                                        static bool classifyStrict(const Finding& f, bool wl, const char** sevOut, int* scoreOut) {
                                                                            // señales
                                                                            bool hardA = f.threadIn || f.hasSysStub || f.hasPE || f.hasMZ;            // ejecución/loader evidente
                                                                            bool hardB = f.rwx || f.H >= 6.8 || f.picRatio >= 0.03 || f.hasAPI || f.hasNET;

                                                                            // baseline candidato
                                                                            if (!(f.type == MEM_PRIVATE && has_exec(f.prot) && !f.inImage)) return false;

                                                                            // whitelist: ignora RWX puro (sin señales), pero alerta si hay duro
                                                                            if (wl) {
                                                                                // RX privada en WL sin hilo → suprime
                                                                                bool rxPriv = (!f.rwx && ((f.prot & 0xFF) == PAGE_EXECUTE_READ));
                                                                                if (rxPriv && !f.threadIn) return false;

                                                                                // RWX-only o sin combinación fuerte → suprime
                                                                                if (!(hardA && hardB)) return false;
                                                                            }
                                                                            else {
                                                                                // no WL: exige ≥2 señales fuertes entre A/B
                                                                                int strong = 0;
                                                                                if (f.rwx) strong++;
                                                                                if (f.threadIn) strong++;
                                                                                if (f.hasSysStub) strong++;
                                                                                if (f.hasPE || f.hasMZ) strong++;
                                                                                if (f.H >= 6.8 || f.picRatio >= 0.03) strong++;
                                                                                if (f.hasAPI || f.hasNET) strong++;
                                                                                if (strong < 2) return false;
                                                                            }

                                                                            // severidad
                                                                            // nunca CRITICAL por PR+RWX+OI solo
                                                                            if (hardA && (f.rwx || f.H >= 6.8 || f.picRatio >= 0.03)) {
                                                                                *sevOut = "CRITICAL";
                                                                            }
                                                                            else {
                                                                                *sevOut = "HIGH"; // pasó filtros pero sin prueba de ejecución directa
                                                                            }

                                                                            // score: base conservador + boosts
                                                                            int s = 20;                                 // base por candidato
                                                                            if (f.rwx) s += 18;
                                                                            if (f.threadIn) s += 30;                     // ejecución real
                                                                            if (f.hasSysStub) s += 16;
                                                                            if (f.hasPE || f.hasMZ) s += 22;               // reflective
                                                                            if (f.H > 7.5) s += 18; else if (f.H < 6.0) s -= 8;
                                                                            if (f.picRatio >= 0.03) s += 8;
                                                                            if (f.hasAPI || f.hasNET) s += 6;
                                                                            if (s < 0) s = 0; if (s > 100) s = 100;
                                                                            *scoreOut = s;
                                                                            return true;
                                                                        }

                                                                        static std::vector<DWORD> listPids() {
                                                                            std::vector<DWORD> v; HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                                                                            if (sn == INVALID_HANDLE_VALUE) return v; PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
                                                                            if (Process32First(sn, &pe)) { do v.push_back(pe.th32ProcessID); while (Process32Next(sn, &pe)); } CloseHandle(sn); return v;
                                                                        }

                                                                        static bool dumpRegion(DWORD pid, HANDLE h, void* base, SIZE_T sz, const char* tag, size_t maxKB, std::string& out) {
                                                                            SIZE_T cap = (SIZE_T)std::min<SIZE_T>(sz, maxKB * 1024);
                                                                            std::vector<uint8_t> buf(cap); SIZE_T rd = 0;
                                                                            if (!ReadProcessMemory(h, base, buf.data(), cap, &rd) || !rd) return false;
                                                                            char name[256]; snprintf(name, sizeof(name), "dump_%lu_0x%llX_%s_%zukb.bin", (unsigned long)pid, (unsigned long long)(uintptr_t)base, tag, (size_t)(rd / 1024));
                                                                            std::ofstream f(name, std::ios::binary); if (!f) return false; f.write((char*)buf.data(), rd); f.close(); out = name; return true;
                                                                        }

                                                                        static void writeJSON(const char* path, const std::vector<Finding>& v) {
                                                                            std::ofstream f(path, std::ios::binary); if (!f) return;
                                                                            f << "[\n";
                                                                            for (size_t i = 0; i < v.size(); ++i) {
                                                                                auto& x = v[i];
                                                                                f << " {\"pid\":" << x.pid << ",\"process\":\"" << x.proc << "\",\"base\":\"0x" << std::hex << (unsigned long long)(uintptr_t)x.base << std::dec
                                                                                    << "\",\"size_kb\":" << (unsigned long long)(x.size / 1024)
                                                                                    << ",\"prot\":\"" << pstr(x.prot) << "\",\"type\":\"" << tstr(x.type) << "\",\"entropy\":" << x.H
                                                                                    << ",\"flags\":{\"out_image\":" << (x.inImage ? "false" : "true") << ",\"private\":" << (x.type == MEM_PRIVATE ? "true" : "false")
                                                                                    << ",\"rwx\":" << (x.rwx ? "true" : "false") << ",\"pe\":" << (x.hasPE ? "true" : "false")
                                                                                    << ",\"sysstub\":" << (x.hasSysStub ? "true" : "false") << ",\"api\":" << (x.hasAPI ? "true" : "false")
                                                                                    << ",\"net\":" << (x.hasNET ? "true" : "false") << ",\"thread_in\":" << (x.threadIn ? "true" : "false")
                                                                                    << ",\"pic_ratio\":" << x.picRatio << "}"
                                                                                    << ",\"score\":" << x.score << ",\"severity\":\"" << x.sev << "\"}";
                                                                                if (i + 1 < v.size()) f << ",";
                                                                                f << "\n";
                                                                            } f << "]\n";
                                                                        }

                                                                        static void scanPid(DWORD pid, bool paranoid, bool showWL, std::vector<Finding>& out) {
                                                                            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
                                                                            if (!h) return;
                                                                            std::string pname = getProcName(h);
                                                                            auto spans = getSpans(h);
                                                                            SYSTEM_INFO si{}; GetSystemInfo(&si);
                                                                            uintptr_t a = (uintptr_t)si.lpMinimumApplicationAddress, maxa = (uintptr_t)si.lpMaximumApplicationAddress;
                                                                            MEMORY_BASIC_INFORMATION mbi{};
                                                                            while (a < maxa) {
                                                                                SIZE_T g = VirtualQueryEx(h, (LPCVOID)a, &mbi, sizeof(mbi)); if (!g) break;
                                                                                if (mbi.State == MEM_COMMIT && has_exec(mbi.Protect)) {
                                                                                    bool img = (mbi.Type == MEM_IMAGE);
                                                                                    bool in = addrInImage(spans, (uintptr_t)a);
                                                                                    if (!paranoid) {
                                                                                        if (img && in && !is_rwx(mbi.Protect)) { a += mbi.RegionSize; continue; }
                                                                                        if (mbi.RegionSize < 4096) { a += mbi.RegionSize; continue; }
                                                                                    }
                                                                                    Finding f{}; f.pid = pid; f.proc = pname; f.base = (void*)a; f.size = mbi.RegionSize; f.prot = mbi.Protect; f.type = mbi.Type; f.inImage = img && in; f.rwx = is_rwx(mbi.Protect);
                                                                                    // features + hilo
                                                                                    featureScan(h, a, mbi.RegionSize, f);
                                                                                    f.threadIn = anyThreadStartsInside(pid, a, mbi.RegionSize);

                                                                                    // decidir
                                                                                    const bool wl = isWhitelisted(pname);
                                                                                    const char* sev = nullptr; int sc = 0;
                                                                                    bool ok = paranoid
                                                                                        ? (f.type == MEM_PRIVATE && has_exec(f.prot) && !f.inImage && (f.rwx || f.threadIn || f.hasSysStub || f.H >= 6.0))
                                                                                        : classifyStrict(f, wl, &sev, &sc);

                                                                                    if (ok) {
                                                                                        // si está en whitelist y el usuario no pidió mostrarlos, ocúltalo salvo que sea CRITICAL
                                                                                        if (wl && !showWL && (!sev || strcmp(sev, "CRITICAL") != 0)) { a += mbi.RegionSize; continue; }
                                                                                        f.sev = sev ? sev : (f.threadIn || f.hasSysStub || f.hasPE || f.hasMZ ? "CRITICAL" : "HIGH");
                                                                                        f.score = sc ? sc : 60;
                                                                                        out.push_back(std::move(f));
                                                                                    }
                                                                                }
                                                                                a += mbi.RegionSize;
                                                                            }
                                                                            CloseHandle(h);
                                                                        }

                                                                        int main(int argc, char** argv) {
                                                                            EnableVT(); SetConsoleOutputCP(65001);
                                                                            Opts opt;
                                                                            for (int i = 1; i < argc; i++) {
                                                                                if (!strcmp(argv[i], "--paranoid")) opt.paranoid = true;
                                                                                else if (!strcmp(argv[i], "--json") && i + 1 < argc) opt.jsonPath = argv[++i];
                                                                                else if (!strcmp(argv[i], "--dump") && i + 1 < argc) opt.autoDump = atoi(argv[++i]);
                                                                                else if (!strcmp(argv[i], "--show-whitelisted")) opt.showWL = true;
                                                                            }

                                                                            // pids
                                                                            std::vector<DWORD> pids; HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                                                                            if (sn != INVALID_HANDLE_VALUE) {
                                                                                PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
                                                                                if (Process32First(sn, &pe)) { do pids.push_back(pe.th32ProcessID); while (Process32Next(sn, &pe)); }
                                                                                CloseHandle(sn);
                                                                            }

                                                                            std::vector<Finding> hits;
                                                                            for (auto pid : pids) scanPid(pid, opt.paranoid, opt.showWL, hits);

                                                                            // 1 por proceso + ordenar
                                                                            std::sort(hits.begin(), hits.end(), [](const Finding& a, const Finding& b) {
                                                                                auto rank = [](const char* s) { return !strcmp(s, "CRITICAL") ? 3 : !strcmp(s, "HIGH") ? 2 : 1; };
                                                                                int ra = rank(a.sev), rb = rank(b.sev);
                                                                                if (ra != rb) return ra > rb;
                                                                                if (a.threadIn != b.threadIn) return a.threadIn > b.threadIn;
                                                                                if (a.rwx != b.rwx) return a.rwx > b.rwx;
                                                                                if (a.H != b.H) return a.H > b.H;
                                                                                return a.size > b.size;
                                                                                });
                                                                            std::vector<Finding> pruned; std::string cur;
                                                                            for (auto& f : hits) { if (f.proc != cur) { pruned.push_back(f); cur = f.proc; } }

                                                                            // header
                                                                            printf("%sMemory Sentinel LITE v2%s — modo: %s%s%s  (auto)\n", CMAG, C0, opt.paranoid ? CRED : "", opt.paranoid ? "PARANOID" : "STRICT", C0);
                                                                            printf("%sPID   %-20s %-18s %-7s %-6s %-7s %5s  %-18s %-5s %s%s\n", CDIM, "PROCESS", "BASE", "SIZEKB", "PROT", "TYPE", "H", "FLAGS", "SCORE", "SEV", C0);

                                                                            // print
                                                                            for (auto& f : pruned) {
                                                                                char flags[80]{}; snprintf(flags, sizeof(flags), "%s%s%s%s%s%s%s",
                                                                                    (!f.inImage ? "OI " : ""), (f.type == MEM_PRIVATE ? "PR " : ""), (f.rwx ? "RWX " : ""),
                                                                                    ((f.hasPE || f.hasMZ) ? "PE " : ""), (f.hasSysStub ? "SYSC " : ""), (f.hasAPI || f.hasNET ? "NET " : ""), (f.threadIn ? "TH " : ""));
                                                                                const char* col = (!strcmp(f.sev, "CRITICAL")) ? CRED : CYEL;
                                                                                printf("%-5lu %-20s 0x%016llX %-7llu %-6s %-7s %5.2f  %-18s %-5d %s%s%s\n",
                                                                                    f.pid, f.proc.c_str(), (unsigned long long)(uintptr_t)f.base,
                                                                                    (unsigned long long)(f.size / 1024), pstr(f.prot), tstr(f.type),
                                                                                    f.H, flags[0] ? flags : "-", f.score, col, f.sev, C0);
                                                                            }
                                                                            if (pruned.empty()) printf("%sno detecciones tras filtros estrictos%s\n", CGRN, C0);

                                                                            if (opt.jsonPath) { writeJSON(opt.jsonPath, pruned); printf("%sexportado JSON → %s%s\n", CCYN, opt.jsonPath, C0); }

                                                                            // dump: sólo CRITICAL, 1 por proceso
                                                                            if (opt.autoDump > 0) {
                                                                                int d = 0;
                                                                                for (auto& f : pruned) {
                                                                                    if (strcmp(f.sev, "CRITICAL") != 0) continue;
                                                                                    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, f.pid);
                                                                                    if (!p) continue; std::string out; char tag[16]; snprintf(tag, sizeof(tag), "%s%s", f.rwx ? "rwx" : "rx", f.threadIn ? "_th" : "");
                                                                                    if (dumpRegion(f.pid, p, f.base, f.size, tag, 512, out)) {
                                                                                        printf("%sDUMP%s pid=%lu %s base=0x%llX -> %s\n", CCYN, C0, (unsigned long)f.pid, f.proc.c_str(),
                                                                                            (unsigned long long)(uintptr_t)f.base, out.c_str()); d++;
                                                                                    }
                                                                                    CloseHandle(p);
                                                                                }
                                                                                if (d == 0) printf("%sno dumps generados (sin CRITICAL)%s\n", CYEL, C0);
                                                                            }
                                                                            return 0;
                                                                        }
