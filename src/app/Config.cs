using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace OffTun
{
    public class OffTunConfig
    {
        public bool Enabled { get; set; }
        public bool HookDnsFakeIp { get; set; }
        public bool BlockQuicUdp443 { get; set; }
        public bool HookChildProcesses { get; set; }
        public bool FollowSystemProxy { get; set; }
        public string ManualProxy { get; set; }
        public List<string> WatchProcesses { get; set; }
        public List<string> IgnoreProcesses { get; set; }
        public List<string> BypassDomains { get; set; }
        public List<string> BypassCidrs { get; set; }
        public int WatchIntervalMs { get; set; }
        public string AntigravityPath { get; set; }

        public OffTunConfig()
        {
            Enabled = true;
            HookDnsFakeIp = true;
            BlockQuicUdp443 = true;
            HookChildProcesses = true;
            FollowSystemProxy = true;
            ManualProxy = "";
            WatchIntervalMs = 1200;
            AntigravityPath = DetectDefaultAntigravityPath();

            WatchProcesses = new List<string>
            {
                "Antigravity.exe",
                "language_server.exe"
            };
            IgnoreProcesses = new List<string>
            {
                "offtun.exe",
                "offtun-tray.exe",
                "offtun_inject32.exe",
                "conhost.exe",
                "WerFault.exe"
            };
            BypassDomains = new List<string>
            {
                "localhost",
                "*.local",
                "*.lan",
                "*.internal"
            };
            BypassCidrs = new List<string>
            {
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16"
            };
        }

        public static string DetectDefaultAntigravityPath()
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string p = Path.Combine(local, @"Programs\antigravity\Antigravity.exe");
            return File.Exists(p) ? p : "";
        }

        public static string GetDefaultConfigPath()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string p = Path.Combine(baseDir, "offtun.json");
            if (File.Exists(p)) return p;
            string cwd = Path.Combine(Environment.CurrentDirectory, "offtun.json");
            if (File.Exists(cwd)) return cwd;
            return p;
        }

        public static OffTunConfig LoadOrCreate(string path)
        {
            OffTunConfig cfg = new OffTunConfig();
            bool existed = File.Exists(path);
            try
            {
                if (existed)
                {
                    string json = File.ReadAllText(path, Encoding.UTF8);
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    OffTunConfig loaded = ser.Deserialize<OffTunConfig>(json);
                    if (loaded != null)
                    {
                        if (loaded.WatchProcesses == null) loaded.WatchProcesses = cfg.WatchProcesses;
                        if (loaded.IgnoreProcesses == null) loaded.IgnoreProcesses = cfg.IgnoreProcesses;
                        if (loaded.BypassDomains == null) loaded.BypassDomains = cfg.BypassDomains;
                        if (loaded.BypassCidrs == null) loaded.BypassCidrs = cfg.BypassCidrs;
                        if (loaded.ManualProxy == null) loaded.ManualProxy = "";
                        if (loaded.WatchIntervalMs < 400) loaded.WatchIntervalMs = 1200;
                        if (string.IsNullOrEmpty(loaded.AntigravityPath)) loaded.AntigravityPath = DetectDefaultAntigravityPath();
                        return loaded;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("Failed to parse config (" + path + "), keeping backup and using defaults: " + ex.Message);
                // Backup broken user config instead of silently destroying it
                try
                {
                    if (existed)
                    {
                        string bak = path + ".broken";
                        File.Copy(path, bak, true);
                    }
                }
                catch { }
                return cfg;
            }

            if (!existed)
            {
                cfg.Save(path);
            }
            return cfg;
        }

        public void Save(string path)
        {
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                sb.AppendLine("{");
                sb.AppendLine("  \"Enabled\": " + (Enabled ? "true" : "false") + ",");
                sb.AppendLine("  \"HookDnsFakeIp\": " + (HookDnsFakeIp ? "true" : "false") + ",");
                sb.AppendLine("  \"BlockQuicUdp443\": " + (BlockQuicUdp443 ? "true" : "false") + ",");
                sb.AppendLine("  \"HookChildProcesses\": " + (HookChildProcesses ? "true" : "false") + ",");
                sb.AppendLine("  \"FollowSystemProxy\": " + (FollowSystemProxy ? "true" : "false") + ",");
                sb.AppendLine("  \"ManualProxy\": \"" + EscapeJson(ManualProxy) + "\",");
                sb.AppendLine("  \"WatchIntervalMs\": " + WatchIntervalMs + ",");
                sb.AppendLine("  \"AntigravityPath\": \"" + EscapeJson(AntigravityPath) + "\",");
                AppendStringArray(sb, "WatchProcesses", WatchProcesses, true);
                AppendStringArray(sb, "IgnoreProcesses", IgnoreProcesses, true);
                AppendStringArray(sb, "BypassDomains", BypassDomains, true);
                AppendStringArray(sb, "BypassCidrs", BypassCidrs, false);
                sb.AppendLine("}");

                // Atomic-style write via temp file to prevent truncated config on crash
                string tmp = path + ".tmp";
                File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
                if (File.Exists(path)) File.Delete(path);
                File.Move(tmp, path);
            }
            catch (Exception ex)
            {
                Logger.Warn("Failed to save config: " + ex.Message);
            }
        }

        private static void AppendStringArray(StringBuilder sb, string name, List<string> items, bool comma)
        {
            sb.AppendLine("  \"" + name + "\": [");
            if (items != null)
            {
                for (int i = 0; i < items.Count; i++)
                {
                    sb.Append("    \"" + EscapeJson(items[i]) + "\"");
                    if (i + 1 < items.Count) sb.Append(",");
                    sb.AppendLine();
                }
            }
            sb.AppendLine(comma ? "  ]," : "  ]");
        }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length + 8);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    default:
                        if (c < 0x20) sb.AppendFormat("\\u{0:X4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }
    }

    /*
     * Low-overhead asynchronous batched file logger with 2MB rotation:
     * zero synchronous disk I/O on ProxyBridge hot path.
     */
    public static class Logger
    {
        private const int MaxRecentLines = 300;
        private const int MaxQueueSize = 2048;
        private const long MaxLogFileBytes = 2 * 1024 * 1024; // 2MB

        private static readonly object _recentLock = new object();
        private static readonly Queue<string> _recent = new Queue<string>(MaxRecentLines);
        private static readonly ConcurrentQueue<string> _fileQueue = new ConcurrentQueue<string>();
        private static readonly AutoResetEvent _wake = new AutoResetEvent(false);
        private static readonly ManualResetEvent _flushed = new ManualResetEvent(true);
        private static int _queuedCount;
        private static int _writerStarted;
        private static volatile bool _stopping;

        public static bool ConsoleEnabled = true;
        public static string LogFilePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "offtun.log");

        public static event Action<string> OnLogLine;

        public static void Info(string msg) { Write("INFO", msg); }
        public static void Warn(string msg) { Write("WARN", msg); }
        public static void Error(string msg) { Write("ERR ", msg); }

        public static string[] GetRecentLines()
        {
            lock (_recentLock)
            {
                return _recent.ToArray();
            }
        }

        private static void EnsureWriterThread()
        {
            if (Interlocked.CompareExchange(ref _writerStarted, 1, 0) != 0) return;
            Thread t = new Thread(WriterLoop);
            t.IsBackground = true;
            t.Name = "OffTun-LogWriter";
            t.Start();
        }

        private static void WriterLoop()
        {
            StringBuilder batch = new StringBuilder(4096);
            while (true)
            {
                _wake.WaitOne(1000);
                batch.Clear();
                string line;
                int n = 0;
                while (_fileQueue.TryDequeue(out line))
                {
                    Interlocked.Decrement(ref _queuedCount);
                    batch.AppendLine(line);
                    n++;
                    if (n >= 256) break;
                }

                if (n > 0)
                {
                    WriteBatchToFile(batch.ToString());
                }

                if (_fileQueue.IsEmpty)
                {
                    _flushed.Set();
                    if (_stopping) break;
                }
            }
        }

        private static void WriteBatchToFile(string text)
        {
            try
            {
                string path = LogFilePath;
                if (string.IsNullOrEmpty(path)) return;

                FileInfo fi = new FileInfo(path);
                if (fi.Exists && fi.Length >= MaxLogFileBytes)
                {
                    string rotated = path + ".1";
                    try
                    {
                        if (File.Exists(rotated)) File.Delete(rotated);
                        File.Move(path, rotated);
                    }
                    catch { }
                }

                using (FileStream fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 4096))
                using (StreamWriter sw = new StreamWriter(fs, new UTF8Encoding(false)))
                {
                    sw.Write(text);
                }
            }
            catch { }
        }

        public static void Flush()
        {
            if (_writerStarted == 0) return;
            _stopping = true;
            _wake.Set();
            _flushed.WaitOne(1500);
        }

        private static void Write(string level, string msg)
        {
            string line = string.Format("[{0:HH:mm:ss}] [{1}] {2}", DateTime.Now, level, msg);

            lock (_recentLock)
            {
                _recent.Enqueue(line);
                while (_recent.Count > MaxRecentLines) _recent.Dequeue();
                if (ConsoleEnabled)
                {
                    try { Console.WriteLine(line); } catch { }
                }
            }

            if (Interlocked.Increment(ref _queuedCount) <= MaxQueueSize)
            {
                EnsureWriterThread();
                _flushed.Reset();
                _fileQueue.Enqueue(line);
                _wake.Set();
            }
            else
            {
                Interlocked.Decrement(ref _queuedCount);
            }

            Action<string> cb = OnLogLine;
            if (cb != null)
            {
                try { cb(line); } catch { }
            }
        }
    }
}
