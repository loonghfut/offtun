using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace OffTun
{
    public static class Program
    {
        private const string DaemonMutexName = @"Local\OffTunDaemonMutexV1";
        private const string ShowGuiEventName = @"Local\OffTunShowGuiEventV1";

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        public static int Main(string[] args)
        {
            try
            {
                return RunMain(args);
            }
            finally
            {
                Logger.Flush();
            }
        }

        private static int RunMain(string[] args)
        {
            string exeName = Path.GetFileNameWithoutExtension(Process.GetCurrentProcess().MainModule.FileName);
            bool isWinExe = string.Equals(exeName, "offtun-tray", StringComparison.OrdinalIgnoreCase);

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string cfgPath = OffTunConfig.GetDefaultConfigPath();
            bool customConfig = false;
            bool startMinimized = false;
            bool detachRun = false;

            List<string> positional = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if ((a == "--config" || a == "-c") && i + 1 < args.Length && positional.Count <= 1)
                {
                    cfgPath = Path.GetFullPath(args[++i]);
                    customConfig = true;
                }
                else if (positional.Count <= 1 && (string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(a, "-m", StringComparison.OrdinalIgnoreCase)))
                {
                    startMinimized = true;
                }
                else if (positional.Count <= 1 && string.Equals(a, "--detach", StringComparison.OrdinalIgnoreCase))
                {
                    detachRun = true;
                }
                else
                {
                    positional.Add(a);
                }
            }

            string cmd = (positional.Count == 0) ? "gui" : positional[0].ToLowerInvariant();
            if (isWinExe && (cmd == "gui" || cmd == "tray"))
            {
                Logger.ConsoleEnabled = false;
            }

            switch (cmd)
            {
                case "gui":
                case "tray":
                    return RunGuiTray(cfgPath, baseDir, isWinExe, startMinimized);
                case "watch":
                case "daemon":
                    return RunWatchConsole(cfgPath, baseDir);
                case "run":
                    return RunLauncher(positional, cfgPath, customConfig, detachRun, baseDir);
                case "inject":
                    return RunInject(positional, baseDir);
                case "status":
                    return RunStatus(cfgPath);
                case "help":
                case "-h":
                case "--help":
                    PrintHelp();
                    return 0;
                default:
                    if (File.Exists(positional[0]) || positional[0].EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        positional.Insert(0, "run");
                        return RunLauncher(positional, cfgPath, customConfig, detachRun, baseDir);
                    }
                    PrintHelp();
                    return 1;
            }
        }

        private static int RunGuiTray(string cfgPath, string dllDir, bool silentConsole, bool startMinimized)
        {
            try { SetProcessDPIAware(); } catch { }

            bool createdNew;
            using (Mutex mtx = new Mutex(true, DaemonMutexName, out createdNew))
            {
                if (!createdNew)
                {
                    try
                    {
                        using (EventWaitHandle ev = EventWaitHandle.OpenExisting(ShowGuiEventName))
                        {
                            ev.Set();
                        }
                    }
                    catch
                    {
                        if (silentConsole)
                        {
                            MessageBox.Show("OffTun 已在后台运行（请双击系统托盘图标打开控制台）。", "OffTun",
                                MessageBoxButtons.OK, MessageBoxIcon.Information);
                        }
                        else
                        {
                            Console.WriteLine("OffTun daemon is already running.");
                        }
                    }
                    return 0;
                }

                Logger.ConsoleEnabled = !silentConsole;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                using (EventWaitHandle showEv = new EventWaitHandle(false, EventResetMode.AutoReset, ShowGuiEventName))
                using (OffTunRuntime rt = new OffTunRuntime(cfgPath, dllDir, true))
                using (TrayApp tray = new TrayApp(rt, startMinimized, showEv))
                {
                    Application.Run(tray);
                }
                GC.KeepAlive(mtx);
                return 0;
            }
        }

        private static int RunWatchConsole(string cfgPath, string dllDir)
        {
            bool createdNew;
            using (Mutex mtx = new Mutex(true, DaemonMutexName, out createdNew))
            {
                if (!createdNew)
                {
                    Console.WriteLine("OffTun daemon is already running.");
                    return 1;
                }

                ManualResetEvent quit = new ManualResetEvent(false);
                Console.CancelKeyPress += (s, e) =>
                {
                    e.Cancel = true;
                    quit.Set();
                };

                using (OffTunRuntime rt = new OffTunRuntime(cfgPath, dllDir, true))
                {
                    Logger.Info("Running in console watch mode. Press Ctrl+C to exit.");
                    quit.WaitOne();
                    Logger.Info("Shutting down OffTun...");
                }
                GC.KeepAlive(mtx);
                return 0;
            }
        }

        private static string QuoteWindowsArg(string arg)
        {
            if (string.IsNullOrEmpty(arg)) return "\"\"";
            bool needQuote = false;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == ' ' || c == '\t' || c == '"') { needQuote = true; break; }
            }
            if (!needQuote) return arg;

            StringBuilder sb = new StringBuilder(arg.Length + 4);
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1).Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0) { sb.Append('\\', backslashes); backslashes = 0; }
                    sb.Append(c);
                }
            }
            if (backslashes > 0) sb.Append('\\', backslashes * 2);
            sb.Append('"');
            return sb.ToString();
        }

        private static int RunLauncher(List<string> args, string cfgPath, bool customConfig, bool detachRun, string dllDir)
        {
            if (args.Count < 2)
            {
                Console.WriteLine("Usage: offtun run [--detach] [--config <file>] <program.exe> [arguments...]");
                return 1;
            }

            string targetExe = args[1];
            StringBuilder argSb = new StringBuilder();
            for (int i = 2; i < args.Count; i++)
            {
                if (i > 2) argSb.Append(' ');
                argSb.Append(QuoteWindowsArg(args[i]));
            }
            string targetArgs = argSb.ToString();

            bool isolatedEnv = customConfig || !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("OFFTUN_SHM_NAME"));
            bool daemonRunning = false;
            if (!isolatedEnv)
            {
                Mutex existing = null;
                try { daemonRunning = Mutex.TryOpenExisting(DaemonMutexName, out existing); }
                catch { }
                finally { if (existing != null) existing.Dispose(); }
            }

            if (daemonRunning)
            {
                OffTunConfig cfg = OffTunConfig.LoadOrCreate(cfgPath);
                UpstreamProxyInfo proxy = SystemProxy.Resolve(cfg);
                string err;
                if (detachRun)
                {
                    int pid = Injector.LaunchWithHook(targetExe, targetArgs, Environment.CurrentDirectory, dllDir, proxy, out err);
                    if (pid <= 0)
                    {
                        Logger.Error("Failed to launch: " + err);
                        return 1;
                    }
                    Logger.Info(string.Format("Launched {0} (PID {1}) using active OffTun daemon.", targetExe, pid));
                    return 0;
                }
                int exitCode;
                int wpid = Injector.LaunchWithHookAndWait(targetExe, targetArgs, Environment.CurrentDirectory, dllDir, proxy, out exitCode, out err);
                if (wpid <= 0)
                {
                    Logger.Error("Failed to launch: " + err);
                    return 1;
                }
                return exitCode;
            }

            using (OffTunRuntime rt = new OffTunRuntime(cfgPath, dllDir, false))
            {
                string err;
                int exitCode;
                int pid = Injector.LaunchWithHookAndWait(targetExe, targetArgs, Environment.CurrentDirectory, dllDir, rt.CurrentProxy, out exitCode, out err);
                if (pid <= 0)
                {
                    Logger.Error("Failed to launch: " + err);
                    return 1;
                }
                return exitCode;
            }
        }

        private static int RunInject(List<string> args, string dllDir)
        {
            if (args.Count < 2)
            {
                Console.WriteLine("Usage: offtun inject <PID | ProcessName>");
                return 1;
            }

            int pid;
            if (int.TryParse(args[1], out pid))
            {
                string err;
                if (Injector.InjectProcess(pid, dllDir, out err))
                {
                    Console.WriteLine("Successfully injected PID " + pid);
                    return 0;
                }
                Console.WriteLine("Inject failed: " + err);
                return 1;
            }

            string targetName = args[1];
            if (!targetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                targetName += ".exe";
            }

            List<int> matchedPids = new List<int>();
            int selfPid = Process.GetCurrentProcess().Id;
            Injector.EnumerateProcesses((p, exe) =>
            {
                if (p > 4 && p != selfPid && string.Equals(exe, targetName, StringComparison.OrdinalIgnoreCase))
                {
                    matchedPids.Add(p);
                }
            });

            if (matchedPids.Count == 0)
            {
                Console.WriteLine("No running process found matching: " + args[1]);
                return 1;
            }

            int okCount = 0;
            foreach (int p in matchedPids)
            {
                string err;
                if (Injector.InjectProcess(p, dllDir, out err))
                {
                    Console.WriteLine(string.Format("Injected {0} (PID {1})", targetName, p));
                    okCount++;
                }
                else
                {
                    Console.WriteLine(string.Format("Failed {0} (PID {1}): {2}", targetName, p, err));
                }
            }
            return okCount > 0 ? 0 : 1;
        }

        private static int RunStatus(string cfgPath)
        {
            OffTunConfig cfg = OffTunConfig.LoadOrCreate(cfgPath);
            UpstreamProxyInfo proxy = SystemProxy.Resolve(cfg);

            bool daemonRunning = false;
            Mutex m = null;
            try { daemonRunning = Mutex.TryOpenExisting(DaemonMutexName, out m); }
            catch { }
            finally { if (m != null) m.Dispose(); }

            Console.WriteLine("OffTun Status");
            Console.WriteLine("  Daemon Running : " + (daemonRunning ? "YES" : "NO"));
            Console.WriteLine("  Config Path    : " + cfgPath);
            Console.WriteLine("  Follow SysProxy: " + cfg.FollowSystemProxy);
            Console.WriteLine("  Upstream Proxy : " + proxy.DisplayString());
            Console.WriteLine("  Fake-IP DNS    : " + cfg.HookDnsFakeIp);
            Console.WriteLine("  Block QUIC 443 : " + cfg.BlockQuicUdp443);
            Console.WriteLine("  Watch List     : " + string.Join(", ", cfg.WatchProcesses.ToArray()));
            return 0;
        }

        private static void PrintHelp()
        {
            Console.WriteLine("OffTun - Windows No-TUN Process-Level Transparent Proxy Tool");
            Console.WriteLine();
            Console.WriteLine("Commands:");
            Console.WriteLine("  offtun [gui]                          Open visual panel + system tray (default)");
            Console.WriteLine("  offtun tray --minimized               Start minimized in system tray");
            Console.WriteLine("  offtun watch [--config <file>]        Run bridge + process watcher in console");
            Console.WriteLine("  offtun run [--detach] <exe> [args...] Launch a program through proxy (Winsock hook + env)");
            Console.WriteLine("  offtun inject <pid|name>              Inject hook into an already running process");
            Console.WriteLine("  offtun status                         Show current system proxy & OffTun daemon status");
        }
    }
}
