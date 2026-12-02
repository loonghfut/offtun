using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace OffTun
{
    public enum UpstreamProxyType
    {
        None = 0,
        HttpConnect = 1,
        Socks5 = 2
    }

    public class UpstreamProxyInfo
    {
        public bool Enabled { get; set; }
        public UpstreamProxyType Type { get; set; }
        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public string RawProxyServer { get; set; }
        public string RawProxyOverride { get; set; }
        public string AutoConfigUrl { get; set; }
        public List<string> OverrideDomains { get; set; }
        public List<string> OverrideCidrs { get; set; }

        public UpstreamProxyInfo()
        {
            Host = "";
            Username = "";
            Password = "";
            RawProxyServer = "";
            RawProxyOverride = "";
            AutoConfigUrl = "";
            OverrideDomains = new List<string>();
            OverrideCidrs = new List<string>();
        }

        public bool HasAuth
        {
            get { return !string.IsNullOrEmpty(Username); }
        }

        public string Signature()
        {
            return string.Format("{0}|{1}|{2}:{3}|{4}|{5}|{6}",
                Enabled, Type, Host, Port, Username ?? "", RawProxyOverride ?? "", AutoConfigUrl ?? "");
        }

        public string ToUriString()
        {
            if (!Enabled || string.IsNullOrEmpty(Host) || Port <= 0) return "";
            string scheme = (Type == UpstreamProxyType.Socks5) ? "socks5" : "http";
            string hostPart = Host.Contains(":") && !Host.StartsWith("[") ? ("[" + Host + "]") : Host;
            if (HasAuth)
            {
                string auth = Uri.EscapeDataString(Username) + ":" + Uri.EscapeDataString(Password ?? "");
                return string.Format("{0}://{1}@{2}:{3}", scheme, auth, hostPart, Port);
            }
            return string.Format("{0}://{1}:{2}", scheme, hostPart, Port);
        }

        public string DisplayString()
        {
            if (!Enabled || string.IsNullOrEmpty(Host) || Port <= 0)
            {
                if (!string.IsNullOrEmpty(AutoConfigUrl))
                {
                    return "未启用固定代理 (检测到 PAC，请改用全局/手动代理)";
                }
                return "未开启 / 无代理 (直连)";
            }
            string scheme = (Type == UpstreamProxyType.Socks5) ? "socks5" : "http";
            string hostPart = Host.Contains(":") && !Host.StartsWith("[") ? ("[" + Host + "]") : Host;
            if (HasAuth)
            {
                return string.Format("{0}://{1}:***@{2}:{3}", scheme, Username, hostPart, Port);
            }
            return string.Format("{0}://{1}:{2}", scheme, hostPart, Port);
        }
    }

    public static class SystemProxy
    {
        public const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        public static UpstreamProxyInfo Resolve(OffTunConfig cfg)
        {
            if (cfg != null && !cfg.FollowSystemProxy && !string.IsNullOrEmpty(cfg.ManualProxy))
            {
                UpstreamProxyInfo manual = ParseProxyEndpoint(cfg.ManualProxy.Trim());
                manual.Enabled = (manual.Port > 0 && !string.IsNullOrEmpty(manual.Host));
                return manual;
            }
            return ReadWindowsSystemProxy();
        }

        public static UpstreamProxyInfo ReadWindowsSystemProxy()
        {
            UpstreamProxyInfo info = new UpstreamProxyInfo();
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RegPath, false))
                {
                    if (key == null) return info;

                    object enObj = key.GetValue("ProxyEnable");
                    int en = 0;
                    if (enObj is int) en = (int)enObj;
                    else if (enObj != null) int.TryParse(enObj.ToString(), out en);

                    string server = key.GetValue("ProxyServer") as string ?? "";
                    string over = key.GetValue("ProxyOverride") as string ?? "";
                    string pac = key.GetValue("AutoConfigURL") as string ?? "";

                    info.RawProxyServer = server;
                    info.RawProxyOverride = over;
                    info.AutoConfigUrl = pac.Trim();
                    ParseOverrides(over, info.OverrideDomains, info.OverrideCidrs);

                    if (en != 1 || string.IsNullOrWhiteSpace(server))
                    {
                        info.Enabled = false;
                        return info;
                    }

                    UpstreamProxyInfo parsed = ParseWindowsProxyServerString(server.Trim());
                    info.Host = parsed.Host;
                    info.Port = parsed.Port;
                    info.Type = parsed.Type;
                    info.Username = parsed.Username;
                    info.Password = parsed.Password;
                    info.Enabled = (info.Port > 0 && !string.IsNullOrEmpty(info.Host));
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("Failed to read Windows system proxy: " + ex.Message);
            }
            return info;
        }

        private static UpstreamProxyInfo ParseWindowsProxyServerString(string server)
        {
            if (!server.Contains("="))
            {
                return ParseProxyEndpoint(EnsureScheme(server, "http://"));
            }

            string[] parts = server.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            string httpsVal = null;
            string httpVal = null;
            string socksVal = null;

            foreach (string raw in parts)
            {
                string p = raw.Trim();
                int eq = p.IndexOf('=');
                if (eq <= 0) continue;
                string k = p.Substring(0, eq).Trim().ToLowerInvariant();
                string v = p.Substring(eq + 1).Trim();
                if (k == "https") httpsVal = v;
                else if (k == "http") httpVal = v;
                else if (k == "socks") socksVal = v;
            }

            if (!string.IsNullOrEmpty(httpsVal)) return ParseProxyEndpoint(EnsureScheme(httpsVal, "http://"));
            if (!string.IsNullOrEmpty(httpVal)) return ParseProxyEndpoint(EnsureScheme(httpVal, "http://"));
            if (!string.IsNullOrEmpty(socksVal)) return ParseProxyEndpoint(EnsureScheme(socksVal, "socks5://"));

            return new UpstreamProxyInfo();
        }

        private static string EnsureScheme(string val, string defaultPrefix)
        {
            return val.Contains("://") ? val : (defaultPrefix + val);
        }

        public static UpstreamProxyInfo ParseProxyEndpoint(string spec)
        {
            UpstreamProxyInfo info = new UpstreamProxyInfo();
            if (string.IsNullOrWhiteSpace(spec)) return info;

            string s = spec.Trim();
            UpstreamProxyType ptype = UpstreamProxyType.HttpConnect;

            if (s.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("socks://", StringComparison.OrdinalIgnoreCase))
            {
                ptype = UpstreamProxyType.Socks5;
                s = s.Substring(s.IndexOf("://", StringComparison.Ordinal) + 3);
            }
            else if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                     s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                ptype = UpstreamProxyType.HttpConnect;
                s = s.Substring(s.IndexOf("://", StringComparison.Ordinal) + 3);
            }

            // Strip any trailing path
            int slash = s.IndexOf('/');
            if (slash >= 0) s = s.Substring(0, slash);

            // Optional user:pass@
            int at = s.LastIndexOf('@');
            if (at > 0)
            {
                string userInfo = s.Substring(0, at);
                s = s.Substring(at + 1);
                int sep = userInfo.IndexOf(':');
                if (sep >= 0)
                {
                    info.Username = SafeUnescape(userInfo.Substring(0, sep));
                    info.Password = SafeUnescape(userInfo.Substring(sep + 1));
                }
                else
                {
                    info.Username = SafeUnescape(userInfo);
                }
            }

            string host = "";
            int port = 0;
            if (s.StartsWith("["))
            {
                int close = s.IndexOf(']');
                if (close > 1)
                {
                    host = s.Substring(1, close - 1);
                    if (close + 1 < s.Length && s[close + 1] == ':')
                    {
                        int.TryParse(s.Substring(close + 2), out port);
                    }
                }
            }
            else
            {
                int colon = s.LastIndexOf(':');
                if (colon > 0)
                {
                    host = s.Substring(0, colon).Trim();
                    int.TryParse(s.Substring(colon + 1).Trim(), out port);
                }
            }

            if (port < 1 || port > 65535) port = 0;
            info.Type = ptype;
            info.Host = host;
            info.Port = port;
            return info;
        }

        private static string SafeUnescape(string s)
        {
            try { return Uri.UnescapeDataString(s); }
            catch { return s; }
        }

        private static void ParseOverrides(string raw, List<string> domains, List<string> cidrs)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            string[] tokens = raw.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string tRaw in tokens)
            {
                string t = tRaw.Trim().ToLowerInvariant();
                if (string.IsNullOrEmpty(t) || t == "<local>") continue;

                // Convert Windows ProxyOverride wildcard like 192.168.* or 172.16.*.* to CIDR
                if (t.EndsWith(".*"))
                {
                    string[] octs = t.Split('.');
                    if (octs.Length >= 2 && octs.Length <= 4)
                    {
                        int[] nums = new int[4];
                        int fixedOcts = 0;
                        bool valid = true;
                        bool seenStar = false;
                        for (int i = 0; i < octs.Length; i++)
                        {
                            if (octs[i] == "*")
                            {
                                seenStar = true;
                            }
                            else if (!seenStar && int.TryParse(octs[i], out nums[i]) && nums[i] >= 0 && nums[i] <= 255)
                            {
                                fixedOcts++;
                            }
                            else
                            {
                                valid = false;
                                break;
                            }
                        }
                        if (valid && seenStar && fixedOcts >= 1 && fixedOcts <= 3)
                        {
                            string cidr = string.Format("{0}.{1}.{2}.{3}/{4}",
                                nums[0], nums[1], nums[2], nums[3], fixedOcts * 8);
                            if (!cidrs.Contains(cidr)) cidrs.Add(cidr);
                            continue;
                        }
                    }
                }

                if (t.Contains("/"))
                {
                    if (!cidrs.Contains(t)) cidrs.Add(t);
                    continue;
                }
                IPAddress ip;
                if (IPAddress.TryParse(t, out ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    string cidr = t + "/32";
                    if (!cidrs.Contains(cidr)) cidrs.Add(cidr);
                    continue;
                }

                if (!domains.Contains(t)) domains.Add(t);
            }
        }
    }

    /*
     * Event-driven registry monitor using RegNotifyChangeKeyValue:
     * 0% idle CPU and instant reaction when Windows system proxy changes.
     */
    public sealed class SystemProxyWatcher : IDisposable
    {
        private const uint HKEY_CURRENT_USER = 0x80000001u;
        private const int KEY_NOTIFY = 0x0010;
        private const int REG_NOTIFY_CHANGE_LAST_SET = 0x00000004;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyExW(UIntPtr hKey, string lpSubKey, uint ulOptions, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll")]
        private static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool bWatchSubtree, int dwNotifyFilter, IntPtr hEvent, bool fAsynchronous);

        [DllImport("advapi32.dll")]
        private static extern int RegCloseKey(IntPtr hKey);

        private readonly Action _onChanged;
        private readonly ManualResetEvent _stopEvent = new ManualResetEvent(false);
        private readonly Thread _thread;
        private volatile bool _disposed;

        public SystemProxyWatcher(Action onChanged)
        {
            _onChanged = onChanged;
            _thread = new Thread(WatchLoop);
            _thread.IsBackground = true;
            _thread.Name = "OffTun-RegWatch";
            _thread.Start();
        }

        private void WatchLoop()
        {
            IntPtr hKey = IntPtr.Zero;
            if (RegOpenKeyExW(new UIntPtr(HKEY_CURRENT_USER), SystemProxy.RegPath, 0, KEY_NOTIFY, out hKey) != 0 ||
                hKey == IntPtr.Zero)
            {
                // Fallback slow poll if registry notify unavailable
                while (!_stopEvent.WaitOne(5000))
                {
                    SafeInvoke();
                }
                return;
            }

            try
            {
                using (AutoResetEvent changeEv = new AutoResetEvent(false))
                {
                    WaitHandle[] waits = new WaitHandle[] { _stopEvent, changeEv };
                    while (!_disposed)
                    {
                        int rc = RegNotifyChangeKeyValue(hKey, false, REG_NOTIFY_CHANGE_LAST_SET,
                            changeEv.SafeWaitHandle.DangerousGetHandle(), true);
                        if (rc != 0)
                        {
                            if (_stopEvent.WaitOne(5000)) break;
                            SafeInvoke();
                            continue;
                        }

                        int idx = WaitHandle.WaitAny(waits);
                        if (idx == 0 || _disposed) break;
                        // Brief debounce for multi-value proxy updates (ProxyEnable + ProxyServer + ProxyOverride)
                        if (_stopEvent.WaitOne(120)) break;
                        SafeInvoke();
                    }
                }
            }
            catch { }
            finally
            {
                if (hKey != IntPtr.Zero) RegCloseKey(hKey);
            }
        }

        private void SafeInvoke()
        {
            if (_disposed || _onChanged == null) return;
            try { _onChanged(); } catch { }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _stopEvent.Set(); } catch { }
            try { _stopEvent.Dispose(); } catch { }
        }
    }
}
