using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace OffTun
{
    public static class Injector
    {
        private const uint PROCESS_CREATE_THREAD = 0x0002;
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PROCESS_VM_OPERATION = 0x0008;
        private const uint PROCESS_VM_WRITE = 0x0020;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint PROCESS_ALL_INJECT = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;

        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_RESERVE = 0x2000;
        private const uint MEM_RELEASE = 0x8000;
        private const uint PAGE_READWRITE = 0x04;
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint LIST_MODULES_32BIT = 0x01;
        private const uint LIST_MODULES_ALL = 0x03;
        private const uint WAIT_OBJECT_0 = 0x00000000;
        private const uint TH32CS_SNAPPROCESS = 0x00000002;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOW
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize;
            public int dwXCountChars, dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, UIntPtr dwStackSize,
            IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out IntPtr lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("psapi.dll", SetLastError = true)]
        private static extern bool EnumProcessModulesEx(IntPtr hProcess, [Out] IntPtr[] lphModule, uint cb, out uint lpcbNeeded, uint dwFilterFlag);

        [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetModuleBaseNameW(IntPtr hProcess, IntPtr hModule, StringBuilder lpBaseName, uint nSize);

        private static uint _cachedSysWow64LoadLibRva = 0;
        private static IntPtr _cachedWow64LoadLibAddr = IntPtr.Zero;

        /* Zero-Process-allocation lightweight native process enumeration */
        public static void EnumerateProcesses(Action<int, string> visitor)
        {
            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == INVALID_HANDLE_VALUE) return;
            try
            {
                PROCESSENTRY32W pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(snap, ref pe))
                {
                    do
                    {
                        visitor((int)pe.th32ProcessID, pe.szExeFile ?? "");
                    }
                    while (Process32NextW(snap, ref pe));
                }
            }
            finally
            {
                CloseHandle(snap);
            }
        }

        public static string GetDllPath(string baseDir, bool is32Bit)
        {
            return Path.Combine(baseDir, is32Bit ? "offtun_hook32.dll" : "offtun_hook64.dll");
        }

        public static bool IsProcess32Bit(IntPtr hProcess)
        {
            if (IntPtr.Size == 4) return true;
            bool wow64 = false;
            if (IsWow64Process(hProcess, out wow64))
            {
                return wow64;
            }
            return false;
        }

        public static bool IsDllAlreadyLoaded(IntPtr hProcess, string dllFileName)
        {
            try
            {
                IntPtr[] mods = new IntPtr[512];
                uint needed = 0;
                if (!EnumProcessModulesEx(hProcess, mods, (uint)(mods.Length * IntPtr.Size), out needed, LIST_MODULES_ALL))
                    return false;

                int count = Math.Min(mods.Length, (int)(needed / (uint)IntPtr.Size));
                StringBuilder sb = new StringBuilder(260);
                for (int i = 0; i < count; i++)
                {
                    sb.Clear();
                    if (GetModuleBaseNameW(hProcess, mods[i], sb, (uint)sb.Capacity) > 0)
                    {
                        if (string.Equals(sb.ToString(), dllFileName, StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        public static bool InjectProcess(int pid, string dllDir, out string error)
        {
            int win32Error;
            return InjectProcess(pid, dllDir, out error, out win32Error);
        }

        public static bool InjectProcess(int pid, string dllDir, out string error, out int win32Error)
        {
            error = "";
            win32Error = 0;
            if (pid == Process.GetCurrentProcess().Id)
            {
                error = "Cannot inject self";
                return false;
            }

            IntPtr hProc = OpenProcess(PROCESS_ALL_INJECT, false, pid);
            if (hProc == IntPtr.Zero)
            {
                win32Error = Marshal.GetLastWin32Error();
                error = "OpenProcess failed (Win32=" + win32Error + ")";
                return false;
            }

            try
            {
                return InjectHandle(hProc, dllDir, out error, out win32Error);
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static bool InjectHandle(IntPtr hProc, string dllDir, out string error, out int win32Error)
        {
            error = "";
            win32Error = 0;
            bool is32 = IsProcess32Bit(hProc);
            string dllPath = GetDllPath(dllDir, is32);
            string dllName = Path.GetFileName(dllPath);

            if (!File.Exists(dllPath))
            {
                error = "Hook DLL missing: " + dllPath;
                return false;
            }

            if (IsDllAlreadyLoaded(hProc, dllName))
            {
                return true;
            }

            IntPtr loadLibAddr;
            if (!is32 || IntPtr.Size == 4)
            {
                loadLibAddr = GetProcAddress(GetModuleHandleW("kernel32.dll"), "LoadLibraryW");
            }
            else
            {
                loadLibAddr = FindRemoteWow64LoadLibraryW(hProc, dllDir);
            }

            if (loadLibAddr == IntPtr.Zero)
            {
                error = "Failed to resolve LoadLibraryW in target architecture";
                return false;
            }

            byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
            IntPtr remoteMem = VirtualAllocEx(hProc, IntPtr.Zero, (UIntPtr)pathBytes.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (remoteMem == IntPtr.Zero)
            {
                win32Error = Marshal.GetLastWin32Error();
                error = "VirtualAllocEx failed (Win32=" + win32Error + ")";
                return false;
            }

            bool canFreeRemote = true;
            try
            {
                UIntPtr written;
                if (!WriteProcessMemory(hProc, remoteMem, pathBytes, (UIntPtr)pathBytes.Length, out written))
                {
                    win32Error = Marshal.GetLastWin32Error();
                    error = "WriteProcessMemory failed (Win32=" + win32Error + ")";
                    return false;
                }

                IntPtr tid;
                IntPtr hThread = CreateRemoteThread(hProc, IntPtr.Zero, UIntPtr.Zero, loadLibAddr, remoteMem, 0, out tid);
                if (hThread == IntPtr.Zero)
                {
                    win32Error = Marshal.GetLastWin32Error();
                    error = "CreateRemoteThread failed (Win32=" + win32Error + ")";
                    return false;
                }

                uint waitRc;
                uint exitCode = 0;
                try
                {
                    waitRc = WaitForSingleObject(hThread, 4000);
                    if (waitRc == WAIT_OBJECT_0)
                    {
                        GetExitCodeThread(hThread, out exitCode);
                    }
                    else
                    {
                        // Remote LoadLibraryW is still running; do NOT free remoteMem or target may crash!
                        canFreeRemote = false;
                        error = "Remote LoadLibraryW timed out (wait=" + waitRc + ")";
                        return false;
                    }
                }
                finally
                {
                    CloseHandle(hThread);
                }

                // Verify DLL actually loaded (exitCode on x64 is low 32 bits of HMODULE; double-check module list if 0)
                if (exitCode == 0 && !IsDllAlreadyLoaded(hProc, dllName))
                {
                    win32Error = 5; // Likely blocked by sandbox / CIG / mitigation policy
                    error = "LoadLibraryW returned NULL (process may be sandboxed or protected)";
                    return false;
                }

                return true;
            }
            finally
            {
                if (canFreeRemote)
                {
                    VirtualFreeEx(hProc, remoteMem, UIntPtr.Zero, MEM_RELEASE);
                }
            }
        }

        private static IntPtr FindRemoteWow64LoadLibraryW(IntPtr hProc, string dllDir)
        {
            if (_cachedWow64LoadLibAddr != IntPtr.Zero) return _cachedWow64LoadLibAddr;

            string helper = Path.Combine(dllDir, "offtun_inject32.exe");
            if (File.Exists(helper))
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(helper, "--addr");
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.RedirectStandardOutput = true;
                    using (Process p = Process.Start(psi))
                    {
                        string line = p.StandardOutput.ReadLine();
                        p.WaitForExit(3000);
                        uint addr;
                        if (!string.IsNullOrWhiteSpace(line) &&
                            uint.TryParse(line.Trim(), System.Globalization.NumberStyles.HexNumber, null, out addr) &&
                            addr != 0)
                        {
                            _cachedWow64LoadLibAddr = new IntPtr(addr);
                            return _cachedWow64LoadLibAddr;
                        }
                    }
                }
                catch { }
            }

            uint rva = GetSysWow64LoadLibraryWRva();
            if (rva == 0) return IntPtr.Zero;

            IntPtr[] mods = new IntPtr[256];
            uint needed = 0;
            if (!EnumProcessModulesEx(hProc, mods, (uint)(mods.Length * IntPtr.Size), out needed, LIST_MODULES_32BIT))
                return IntPtr.Zero;

            int count = Math.Min(mods.Length, (int)(needed / (uint)IntPtr.Size));
            StringBuilder sb = new StringBuilder(260);
            for (int i = 0; i < count; i++)
            {
                sb.Clear();
                if (GetModuleBaseNameW(hProc, mods[i], sb, (uint)sb.Capacity) > 0)
                {
                    if (string.Equals(sb.ToString(), "kernel32.dll", StringComparison.OrdinalIgnoreCase))
                    {
                        _cachedWow64LoadLibAddr = new IntPtr(mods[i].ToInt64() + rva);
                        return _cachedWow64LoadLibAddr;
                    }
                }
            }
            return IntPtr.Zero;
        }

        private static uint GetSysWow64LoadLibraryWRva()
        {
            if (_cachedSysWow64LoadLibRva != 0) return _cachedSysWow64LoadLibRva;
            try
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string k32 = Path.Combine(winDir, @"SysWOW64\kernel32.dll");
                if (!File.Exists(k32)) return 0;

                byte[] pe = File.ReadAllBytes(k32);
                int e_lfanew = BitConverter.ToInt32(pe, 0x3C);
                int numSections = BitConverter.ToUInt16(pe, e_lfanew + 6);
                int optHeaderSize = BitConverter.ToUInt16(pe, e_lfanew + 20);
                uint exportRva = BitConverter.ToUInt32(pe, e_lfanew + 24 + 96);
                int secTable = e_lfanew + 24 + optHeaderSize;

                int exportRaw = RvaToRaw(pe, secTable, numSections, exportRva);
                if (exportRaw < 0) return 0;

                int numNames = BitConverter.ToInt32(pe, exportRaw + 24);
                uint addrOfFuncsRva = BitConverter.ToUInt32(pe, exportRaw + 28);
                uint addrOfNamesRva = BitConverter.ToUInt32(pe, exportRaw + 32);
                uint addrOfOrdsRva = BitConverter.ToUInt32(pe, exportRaw + 36);

                int funcsRaw = RvaToRaw(pe, secTable, numSections, addrOfFuncsRva);
                int namesRaw = RvaToRaw(pe, secTable, numSections, addrOfNamesRva);
                int ordsRaw = RvaToRaw(pe, secTable, numSections, addrOfOrdsRva);

                for (int i = 0; i < numNames; i++)
                {
                    uint nameRva = BitConverter.ToUInt32(pe, namesRaw + i * 4);
                    int nameRaw = RvaToRaw(pe, secTable, numSections, nameRva);
                    if (nameRaw < 0) continue;
                    string name = ReadAsciiZ(pe, nameRaw);
                    if (name == "LoadLibraryW")
                    {
                        ushort ord = BitConverter.ToUInt16(pe, ordsRaw + i * 2);
                        uint funcRva = BitConverter.ToUInt32(pe, funcsRaw + ord * 4);
                        _cachedSysWow64LoadLibRva = funcRva;
                        return funcRva;
                    }
                }
            }
            catch { }
            return 0;
        }

        private static int RvaToRaw(byte[] pe, int secTable, int numSections, uint rva)
        {
            for (int i = 0; i < numSections; i++)
            {
                int off = secTable + i * 40;
                uint vSize = BitConverter.ToUInt32(pe, off + 8);
                uint vAddr = BitConverter.ToUInt32(pe, off + 12);
                uint rawSize = BitConverter.ToUInt32(pe, off + 16);
                uint rawPtr = BitConverter.ToUInt32(pe, off + 20);
                uint span = Math.Max(vSize, rawSize);
                if (rva >= vAddr && rva < vAddr + span)
                {
                    return (int)(rawPtr + (rva - vAddr));
                }
            }
            return -1;
        }

        private static string ReadAsciiZ(byte[] data, int off)
        {
            int end = off;
            while (end < data.Length && data[end] != 0) end++;
            return Encoding.ASCII.GetString(data, off, end - off);
        }

        public static int LaunchWithHook(string exePath, string args, string workingDir, string dllDir, UpstreamProxyInfo proxy, out string error)
        {
            int unusedExit;
            return LaunchWithHookInternal(exePath, args, workingDir, dllDir, proxy, false, out unusedExit, out error);
        }

        public static int LaunchWithHookAndWait(string exePath, string args, string workingDir, string dllDir, UpstreamProxyInfo proxy, out int exitCode, out string error)
        {
            return LaunchWithHookInternal(exePath, args, workingDir, dllDir, proxy, true, out exitCode, out error);
        }

        private static int LaunchWithHookInternal(string exePath, string args, string workingDir, string dllDir, UpstreamProxyInfo proxy, bool waitForExit, out int exitCode, out string error)
        {
            error = "";
            exitCode = -1;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                error = "Empty executable path";
                return -1;
            }

            string resolvedExe = ResolveExecutable(exePath);
            if (string.IsNullOrEmpty(resolvedExe))
            {
                error = "Executable not found: " + exePath;
                return -1;
            }

            StringBuilder cmd = new StringBuilder();
            cmd.Append('"').Append(resolvedExe).Append('"');
            if (!string.IsNullOrWhiteSpace(args))
            {
                cmd.Append(' ').Append(args);
            }

            string workDir = string.IsNullOrWhiteSpace(workingDir)
                ? Path.GetDirectoryName(resolvedExe)
                : workingDir;

            byte[] envBlock = BuildEnvBlock(proxy);
            IntPtr envPtr = Marshal.AllocHGlobal(envBlock.Length);
            try
            {
                Marshal.Copy(envBlock, 0, envPtr, envBlock.Length);
                STARTUPINFOW si = new STARTUPINFOW();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));
                PROCESS_INFORMATION pi;

                bool ok = CreateProcessW(
                    resolvedExe,
                    cmd,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                    envPtr,
                    workDir,
                    ref si,
                    out pi);

                if (!ok)
                {
                    error = "CreateProcessW failed (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return -1;
                }

                try
                {
                    string injErr;
                    int win32Err;
                    if (!InjectHandle(pi.hProcess, dllDir, out injErr, out win32Err))
                    {
                        Logger.Warn("Launch inject warning for PID " + pi.dwProcessId + ": " + injErr);
                    }
                    ResumeThread(pi.hThread);
                    if (waitForExit)
                    {
                        Logger.Info(string.Format("Launched {0} (PID {1}). Waiting for exit...", Path.GetFileName(resolvedExe), pi.dwProcessId));
                        WaitForSingleObject(pi.hProcess, 0xFFFFFFFFu);
                        uint code;
                        exitCode = GetExitCodeProcess(pi.hProcess, out code) ? unchecked((int)code) : 1;
                    }
                    return pi.dwProcessId;
                }
                finally
                {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(envPtr);
            }
        }

        private static byte[] BuildEnvBlock(UpstreamProxyInfo proxy)
        {
            SortedDictionary<string, string> env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (System.Collections.DictionaryEntry de in Environment.GetEnvironmentVariables())
            {
                string k = de.Key as string;
                string v = de.Value as string;
                if (!string.IsNullOrEmpty(k) && v != null) env[k] = v;
            }

            if (proxy != null && proxy.Enabled && proxy.Port > 0)
            {
                string uri = proxy.ToUriString();
                env["HTTP_PROXY"] = uri;
                env["HTTPS_PROXY"] = uri;
                env["ALL_PROXY"] = uri;
                env["http_proxy"] = uri;
                env["https_proxy"] = uri;
                env["all_proxy"] = uri;
                env["NO_PROXY"] = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local";
                env["no_proxy"] = env["NO_PROXY"];
            }

            StringBuilder sb = new StringBuilder();
            foreach (KeyValuePair<string, string> kv in env)
            {
                sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            sb.Append('\0');
            return Encoding.Unicode.GetBytes(sb.ToString());
        }

        public static string ResolveExecutable(string exePath)
        {
            if (File.Exists(exePath)) return Path.GetFullPath(exePath);
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            string[] dirs = pathEnv.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string d in dirs)
            {
                try
                {
                    string cand = Path.Combine(d.Trim(), exePath);
                    if (File.Exists(cand)) return cand;
                    if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        string candExe = cand + ".exe";
                        if (File.Exists(candExe)) return candExe;
                    }
                }
                catch { }
            }
            return null;
        }
    }

    public sealed class ProcessWatcher : IDisposable
    {
        private readonly string _dllDir;
        private readonly object _lock = new object();
        private OffTunConfig _cfg;
        private Regex[] _watchRegexes = new Regex[0];
        private Regex[] _ignoreRegexes = new Regex[0];
        private Timer _timer;
        private int _currentIntervalMs;
        private int _inTick;
        private readonly HashSet<int> _hookedPids = new HashSet<int>();
        private readonly Dictionary<int, int> _failCounts = new Dictionary<int, int>();
        private readonly Dictionary<int, string> _hookedNames = new Dictionary<int, string>();
        private volatile bool _running;

        public ProcessWatcher(string dllDir, OffTunConfig cfg)
        {
            _dllDir = dllDir;
            ApplyConfigLocked(cfg);
        }

        private void ApplyConfigLocked(OffTunConfig cfg)
        {
            _cfg = cfg;
            _watchRegexes = CompilePatterns(cfg != null ? cfg.WatchProcesses : null);
            _ignoreRegexes = CompilePatterns(cfg != null ? cfg.IgnoreProcesses : null);
        }

        public void UpdateConfig(OffTunConfig cfg)
        {
            int newInterval = Math.Max(400, cfg.WatchIntervalMs);
            lock (_lock)
            {
                ApplyConfigLocked(cfg);
                if (_timer != null && _running && newInterval != _currentIntervalMs)
                {
                    _currentIntervalMs = newInterval;
                    _timer.Change(200, newInterval);
                }
            }
        }

        public void RegisterExternalHooked(int pid, string exeName)
        {
            if (pid <= 0) return;
            lock (_lock)
            {
                _hookedPids.Add(pid);
                _hookedNames[pid] = string.IsNullOrEmpty(exeName) ? ("pid-" + pid) : exeName;
                _failCounts.Remove(pid);
            }
        }

        public void Start()
        {
            _running = true;
            _currentIntervalMs = Math.Max(400, _cfg.WatchIntervalMs);
            _timer = new Timer(Tick, null, 200, _currentIntervalMs);
        }

        public int HookedCount
        {
            get
            {
                lock (_lock) { return _hookedPids.Count; }
            }
        }

        public List<string> GetHookedSummary()
        {
            lock (_lock)
            {
                List<string> list = new List<string>(_hookedNames.Count);
                foreach (KeyValuePair<int, string> kv in _hookedNames)
                {
                    list.Add(string.Format("{0} (PID {1})", kv.Value, kv.Key));
                }
                return list;
            }
        }

        private void Tick(object state)
        {
            if (!_running) return;
            // Re-entrancy guard: never overlap scans if an injection takes longer than WatchIntervalMs
            if (Interlocked.CompareExchange(ref _inTick, 1, 0) != 0) return;

            try
            {
                bool enabled;
                Regex[] watchRx;
                Regex[] ignoreRx;
                lock (_lock)
                {
                    enabled = _cfg != null && _cfg.Enabled;
                    watchRx = _watchRegexes;
                    ignoreRx = _ignoreRegexes;
                }
                if (!enabled && _hookedPids.Count == 0) return;

                HashSet<int> livePids = new HashSet<int>();
                List<KeyValuePair<int, string>> toInject = null;
                int selfPid = Process.GetCurrentProcess().Id;

                Injector.EnumerateProcesses((pid, exeName) =>
                {
                    livePids.Add(pid);
                    if (!enabled || watchRx.Length == 0) return;
                    if (pid <= 4 || pid == selfPid || string.IsNullOrEmpty(exeName)) return;
                    if (MatchesAny(exeName, ignoreRx)) return;
                    if (!MatchesAny(exeName, watchRx)) return;

                    lock (_lock)
                    {
                        if (_hookedPids.Contains(pid)) return;
                        int fails;
                        if (_failCounts.TryGetValue(pid, out fails) && fails >= 3) return;
                    }

                    if (toInject == null) toInject = new List<KeyValuePair<int, string>>(4);
                    toInject.Add(new KeyValuePair<int, string>(pid, exeName));
                });

                if (toInject != null)
                {
                    for (int i = 0; i < toInject.Count; i++)
                    {
                        int pid = toInject[i].Key;
                        string exeName = toInject[i].Value;
                        string err;
                        int win32Err;
                        if (Injector.InjectProcess(pid, _dllDir, out err, out win32Err))
                        {
                            lock (_lock)
                            {
                                _hookedPids.Add(pid);
                                _hookedNames[pid] = exeName;
                                _failCounts.Remove(pid);
                            }
                            Logger.Info(string.Format("Auto-hooked process: {0} (PID {1})", exeName, pid));
                        }
                        else
                        {
                            int failCount;
                            lock (_lock)
                            {
                                // Win32=5 (Access Denied / sandboxed child) is permanent; skip immediately without retries
                                failCount = (win32Err == 5) ? 3 : (_failCounts.ContainsKey(pid) ? _failCounts[pid] + 1 : 1);
                                _failCounts[pid] = failCount;
                            }
                            if (failCount == 1 || win32Err == 5)
                            {
                                Logger.Warn(string.Format("Could not hook {0} (PID {1}): {2}", exeName, pid, err));
                            }
                        }
                    }
                }

                // Prune exited PIDs
                lock (_lock)
                {
                    _hookedPids.RemoveWhere(id => !livePids.Contains(id));
                    RemoveDeadKeys(_hookedNames, livePids);
                    RemoveDeadKeys(_failCounts, livePids);
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _inTick, 0);
            }
        }

        private static void RemoveDeadKeys<TVal>(Dictionary<int, TVal> dict, HashSet<int> live)
        {
            if (dict.Count == 0) return;
            List<int> dead = null;
            foreach (int id in dict.Keys)
            {
                if (!live.Contains(id))
                {
                    if (dead == null) dead = new List<int>();
                    dead.Add(id);
                }
            }
            if (dead != null)
            {
                for (int i = 0; i < dead.Count; i++) dict.Remove(dead[i]);
            }
        }

        private static Regex[] CompilePatterns(List<string> patterns)
        {
            if (patterns == null || patterns.Count == 0) return new Regex[0];
            List<Regex> list = new List<Regex>(patterns.Count);
            foreach (string raw in patterns)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string pat = raw.Trim();
                if (!pat.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !pat.Contains("*") && !pat.Contains("?"))
                {
                    pat = pat + ".exe";
                }
                string rxStr = "^" + Regex.Escape(pat).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
                list.Add(new Regex(rxStr, RegexOptions.IgnoreCase | RegexOptions.Compiled));
            }
            return list.ToArray();
        }

        private static bool MatchesAny(string exeName, Regex[] regexes)
        {
            for (int i = 0; i < regexes.Length; i++)
            {
                if (regexes[i].IsMatch(exeName)) return true;
            }
            return false;
        }

        public void Dispose()
        {
            _running = false;
            if (_timer != null) _timer.Dispose();
        }
    }
}
