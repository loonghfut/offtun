using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace OffTun
{
    public sealed class ProxyBridge : IDisposable
    {
        private const int RelayBufferSize = 32768; // 32KB: fast TCP throughput, well below 85KB LOH threshold
        private const int MaxPooledBuffers = 64;   // Max 2MB pooled under load, 0 bytes when idle
        private const int ConnectTimeoutMs = 8000;
        private const int HandshakeTimeoutMs = 8000;

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        private static readonly ConcurrentBag<byte[]> _bufPool = new ConcurrentBag<byte[]>();
        private static int _pooledCount;

        private readonly SharedMap _shm;
        private readonly TcpListener _listenerV4;
        private readonly TcpListener _listenerV6;
        private volatile bool _running;
        private UpstreamProxyInfo _upstream;
        private readonly object _upstreamLock = new object();
        private readonly ConcurrentDictionary<int, string> _pidNameCache = new ConcurrentDictionary<int, string>();

        private long _activeConns;
        private long _totalConns;
        private long _failedConns;

        public ushort PortV4 { get; private set; }
        public ushort PortV6 { get; private set; }
        public long ActiveConnections { get { return Interlocked.Read(ref _activeConns); } }
        public long TotalConnections { get { return Interlocked.Read(ref _totalConns); } }
        public long FailedConnections { get { return Interlocked.Read(ref _failedConns); } }

        private static byte[] RentBuffer()
        {
            byte[] buf;
            if (_bufPool.TryTake(out buf))
            {
                Interlocked.Decrement(ref _pooledCount);
                return buf;
            }
            return new byte[RelayBufferSize];
        }

        private static void ReturnBuffer(byte[] buf)
        {
            if (buf == null || buf.Length != RelayBufferSize) return;
            if (Interlocked.Increment(ref _pooledCount) <= MaxPooledBuffers)
            {
                _bufPool.Add(buf);
            }
            else
            {
                Interlocked.Decrement(ref _pooledCount);
            }
        }

        public ProxyBridge(SharedMap shm, UpstreamProxyInfo initialUpstream)
        {
            _shm = shm;
            _upstream = initialUpstream ?? new UpstreamProxyInfo();

            _listenerV4 = new TcpListener(IPAddress.Loopback, 0);
            _listenerV4.Start(256);
            PortV4 = (ushort)((IPEndPoint)_listenerV4.LocalEndpoint).Port;

            try
            {
                if (Socket.OSSupportsIPv6)
                {
                    _listenerV6 = new TcpListener(IPAddress.IPv6Loopback, 0);
                    _listenerV6.Start(256);
                    PortV6 = (ushort)((IPEndPoint)_listenerV6.LocalEndpoint).Port;
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("IPv6 loopback listener unavailable: " + ex.Message);
                PortV6 = 0;
            }
        }

        public void UpdateUpstream(UpstreamProxyInfo info)
        {
            lock (_upstreamLock)
            {
                _upstream = info ?? new UpstreamProxyInfo();
            }
        }

        private UpstreamProxyInfo GetUpstream()
        {
            lock (_upstreamLock)
            {
                return _upstream;
            }
        }

        public void Start()
        {
            _running = true;
            Task.Run(() => AcceptLoop(_listenerV4, false));
            if (_listenerV6 != null)
            {
                Task.Run(() => AcceptLoop(_listenerV6, true));
            }
        }

        private async Task AcceptLoop(TcpListener listener, bool isV6)
        {
            while (_running)
            {
                TcpClient client = null;
                try
                {
                    client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    Task unused = HandleClientAsync(client, isV6);
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    if (_running) Logger.Warn("Accept error: " + ex.Message);
                    if (client != null) { try { client.Close(); } catch { } }
                }
            }
        }

        private static async Task<bool> ConnectWithTimeoutAsync(TcpClient tcp, string host, int port, int timeoutMs)
        {
            Task connectTask = tcp.ConnectAsync(host, port);
            Task delayTask = Task.Delay(timeoutMs);
            Task done = await Task.WhenAny(connectTask, delayTask).ConfigureAwait(false);
            if (done != connectTask)
            {
                try { tcp.Close(); } catch { }
                return false;
            }
            await connectTask.ConfigureAwait(false);
            return true;
        }

        private struct HandshakeResult
        {
            public bool Ok;
            public byte[] Leftover;
            public int LeftoverOffset;
            public int LeftoverCount;
        }

        private static async Task<HandshakeResult> HandshakeWithTimeoutAsync(
            TcpClient upstreamTcp, NetworkStream upStream, UpstreamProxyInfo proxy, RouteTarget target, int timeoutMs)
        {
            Task<HandshakeResult> hsTask = (proxy.Type == UpstreamProxyType.Socks5)
                ? HandshakeSocks5Async(upStream, proxy, target)
                : HandshakeHttpConnectAsync(upStream, proxy, target);

            Task delayTask = Task.Delay(timeoutMs);
            Task done = await Task.WhenAny(hsTask, delayTask).ConfigureAwait(false);
            if (done != hsTask)
            {
                try { upstreamTcp.Close(); } catch { }
                return new HandshakeResult { Ok = false };
            }
            return await hsTask.ConfigureAwait(false);
        }

        private async Task HandleClientAsync(TcpClient client, bool isV6)
        {
            Interlocked.Increment(ref _activeConns);
            Interlocked.Increment(ref _totalConns);
            TcpClient upstream = null;

            try
            {
                client.NoDelay = true;
                IPEndPoint remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
                if (remoteEp == null) return;

                ushort srcPort = (ushort)remoteEp.Port;
                RouteTarget target = _shm.ConsumeRoute(srcPort, isV6);
                if (target == null || string.IsNullOrEmpty(target.Host) || target.DstPort == 0)
                {
                    Interlocked.Increment(ref _failedConns);
                    Logger.Warn(string.Format("No route entry found for srcPort={0} v6={1}", srcPort, isV6));
                    return;
                }

                UpstreamProxyInfo proxy = GetUpstream();
                if (proxy == null || !proxy.Enabled || proxy.Port <= 0)
                {
                    Interlocked.Increment(ref _failedConns);
                    return;
                }

                upstream = new TcpClient();
                upstream.NoDelay = true;
                if (!await ConnectWithTimeoutAsync(upstream, proxy.Host, proxy.Port, ConnectTimeoutMs).ConfigureAwait(false))
                {
                    Interlocked.Increment(ref _failedConns);
                    Logger.Warn(string.Format("Upstream proxy connect timeout ({0}:{1}) for {2}:{3}",
                        proxy.Host, proxy.Port, target.Host, target.DstPort));
                    return;
                }

                NetworkStream clientStream = client.GetStream();
                NetworkStream upStream = upstream.GetStream();

                HandshakeResult hs = await HandshakeWithTimeoutAsync(upstream, upStream, proxy, target, HandshakeTimeoutMs).ConfigureAwait(false);
                if (!hs.Ok)
                {
                    if (hs.Leftover != null) ReturnBuffer(hs.Leftover);
                    Interlocked.Increment(ref _failedConns);
                    Logger.Warn(string.Format("Upstream proxy handshake failed for {0}:{1} (pid={2})",
                        target.Host, target.DstPort, target.Pid));
                    return;
                }

                // Forward any pipelined server banner bytes received right after HTTP 200 header
                if (hs.Leftover != null)
                {
                    try
                    {
                        if (hs.LeftoverCount > 0)
                        {
                            await clientStream.WriteAsync(hs.Leftover, hs.LeftoverOffset, hs.LeftoverCount).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        ReturnBuffer(hs.Leftover);
                    }
                }

                string procName = ResolveProcName(target.Pid);
                Logger.Info(string.Format("[PROXY] {0}({1}) -> {2}:{3}",
                    procName, target.Pid, target.Host, target.DstPort));

                Task t1 = RelayHalfAsync(clientStream, upStream, upstream.Client);
                Task t2 = RelayHalfAsync(upStream, clientStream, client.Client);
                await Task.WhenAll(t1, t2).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _failedConns);
                Logger.Warn("Bridge connection error: " + ex.Message);
            }
            finally
            {
                Interlocked.Decrement(ref _activeConns);
                try { if (upstream != null) upstream.Close(); } catch { }
                try { client.Close(); } catch { }
            }
        }

        private string ResolveProcName(int pid)
        {
            if (pid <= 0) return "unknown";
            string cached;
            if (_pidNameCache.TryGetValue(pid, out cached)) return cached;

            string name = QueryProcessFileName(pid) ?? ("pid-" + pid);
            if (_pidNameCache.Count > 256) _pidNameCache.Clear();
            _pidNameCache[pid] = name;
            return name;
        }

        private static string QueryProcessFileName(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(260);
                int size = sb.Capacity;
                if (QueryFullProcessImageNameW(h, 0, sb, ref size) && size > 0)
                {
                    return Path.GetFileName(sb.ToString(0, size));
                }
            }
            catch { }
            finally
            {
                CloseHandle(h);
            }
            return null;
        }

        public static async Task<string> TestUpstreamConnectivityAsync(UpstreamProxyInfo proxy)
        {
            if (proxy == null || !proxy.Enabled || string.IsNullOrEmpty(proxy.Host) || proxy.Port <= 0)
            {
                return "上游代理未启用或地址无效";
            }

            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                using (TcpClient tcp = new TcpClient())
                {
                    if (!await ConnectWithTimeoutAsync(tcp, proxy.Host, proxy.Port, 5000).ConfigureAwait(false))
                    {
                        return string.Format("连接上游代理 {0}:{1} 超时 (5000ms)", proxy.Host, proxy.Port);
                    }

                    RouteTarget probe = new RouteTarget();
                    probe.Host = "www.google.com";
                    probe.DstPort = 443;
                    probe.AddrType = SharedMap.AddrTypeDomain;

                    NetworkStream ns = tcp.GetStream();
                    HandshakeResult hs = await HandshakeWithTimeoutAsync(tcp, ns, proxy, probe, 5000).ConfigureAwait(false);
                    if (hs.Leftover != null) ReturnBuffer(hs.Leftover);

                    sw.Stop();
                    if (hs.Ok)
                    {
                        return string.Format("连通成功！通过 {0} 隧道连接 www.google.com:443 耗时 {1} ms",
                            proxy.DisplayString(), sw.ElapsedMilliseconds);
                    }
                    return string.Format("代理端口可连通，但握手超时或失败（请检查协议/鉴权是否为 {0}）",
                        proxy.Type == UpstreamProxyType.Socks5 ? "SOCKS5" : "HTTP");
                }
            }
            catch (Exception ex)
            {
                return "连接失败: " + ex.Message;
            }
        }

        private static async Task<HandshakeResult> HandshakeHttpConnectAsync(
            NetworkStream upStream, UpstreamProxyInfo proxy, RouteTarget target)
        {
            string hostHeader = target.Host;
            if (hostHeader.Contains(":") && !hostHeader.StartsWith("["))
            {
                hostHeader = "[" + hostHeader + "]";
            }
            string authority = string.Format("{0}:{1}", hostHeader, target.DstPort);
            StringBuilder reqSb = new StringBuilder(160);
            reqSb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
            reqSb.Append("Host: ").Append(authority).Append("\r\n");
            reqSb.Append("Proxy-Connection: Keep-Alive\r\n");
            if (proxy != null && proxy.HasAuth)
            {
                string creds = Convert.ToBase64String(Encoding.UTF8.GetBytes(proxy.Username + ":" + (proxy.Password ?? "")));
                reqSb.Append("Proxy-Authorization: Basic ").Append(creds).Append("\r\n");
            }
            reqSb.Append("\r\n");

            byte[] reqBytes = Encoding.ASCII.GetBytes(reqSb.ToString());
            await upStream.WriteAsync(reqBytes, 0, reqBytes.Length).ConfigureAwait(false);
            await upStream.FlushAsync().ConfigureAwait(false);

            // Read chunked into a pooled buffer until \r\n\r\n, preserving any pipelined payload bytes
            byte[] buf = RentBuffer();
            int filled = 0;
            int headerEnd = -1;
            int maxHeader = Math.Min(buf.Length, 8192);

            while (filled < maxHeader)
            {
                int n = await upStream.ReadAsync(buf, filled, maxHeader - filled).ConfigureAwait(false);
                if (n <= 0)
                {
                    ReturnBuffer(buf);
                    return new HandshakeResult { Ok = false };
                }
                int scanStart = Math.Max(0, filled - 3);
                filled += n;
                for (int i = scanStart; i <= filled - 4; i++)
                {
                    if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n' &&
                        buf[i + 2] == (byte)'\r' && buf[i + 3] == (byte)'\n')
                    {
                        headerEnd = i + 4;
                        break;
                    }
                }
                if (headerEnd > 0) break;
            }

            if (headerEnd <= 0)
            {
                ReturnBuffer(buf);
                return new HandshakeResult { Ok = false };
            }

            // Parse status line: "HTTP/1.x 200 ..."
            int lineEnd = -1;
            for (int i = 0; i < headerEnd - 1; i++)
            {
                if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n') { lineEnd = i; break; }
            }
            string statusLine = Encoding.ASCII.GetString(buf, 0, lineEnd > 0 ? lineEnd : headerEnd);
            bool ok = false;
            if (statusLine.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase))
            {
                int sp1 = statusLine.IndexOf(' ');
                if (sp1 > 0 && sp1 + 4 <= statusLine.Length)
                {
                    int code;
                    if (int.TryParse(statusLine.Substring(sp1 + 1, 3), out code) && code >= 200 && code < 300)
                    {
                        ok = true;
                    }
                }
            }

            if (!ok)
            {
                ReturnBuffer(buf);
                return new HandshakeResult { Ok = false };
            }

            int leftoverCount = filled - headerEnd;
            if (leftoverCount > 0)
            {
                return new HandshakeResult
                {
                    Ok = true,
                    Leftover = buf,
                    LeftoverOffset = headerEnd,
                    LeftoverCount = leftoverCount
                };
            }

            ReturnBuffer(buf);
            return new HandshakeResult { Ok = true };
        }

        private static async Task<HandshakeResult> HandshakeSocks5Async(
            NetworkStream upStream, UpstreamProxyInfo proxy, RouteTarget target)
        {
            bool hasAuth = proxy != null && proxy.HasAuth;
            byte[] greet = hasAuth
                ? new byte[] { 0x05, 0x02, 0x00, 0x02 } // NOAUTH + USER/PASS
                : new byte[] { 0x05, 0x01, 0x00 };      // NOAUTH only
            await upStream.WriteAsync(greet, 0, greet.Length).ConfigureAwait(false);

            byte[] gResp = new byte[2];
            if (!await ReadExactAsync(upStream, gResp, 0, 2).ConfigureAwait(false))
                return new HandshakeResult { Ok = false };
            if (gResp[0] != 0x05) return new HandshakeResult { Ok = false };

            if (gResp[1] == 0x02)
            {
                if (!hasAuth) return new HandshakeResult { Ok = false };
                byte[] uBytes = Encoding.UTF8.GetBytes(proxy.Username);
                byte[] pBytes = Encoding.UTF8.GetBytes(proxy.Password ?? "");
                if (uBytes.Length > 255 || pBytes.Length > 255) return new HandshakeResult { Ok = false };

                byte[] authReq = new byte[3 + uBytes.Length + pBytes.Length];
                authReq[0] = 0x01; // RFC 1929 subnegotiation version
                authReq[1] = (byte)uBytes.Length;
                Array.Copy(uBytes, 0, authReq, 2, uBytes.Length);
                authReq[2 + uBytes.Length] = (byte)pBytes.Length;
                Array.Copy(pBytes, 0, authReq, 3 + uBytes.Length, pBytes.Length);

                await upStream.WriteAsync(authReq, 0, authReq.Length).ConfigureAwait(false);
                byte[] authResp = new byte[2];
                if (!await ReadExactAsync(upStream, authResp, 0, 2).ConfigureAwait(false))
                    return new HandshakeResult { Ok = false };
                if (authResp[1] != 0x00) return new HandshakeResult { Ok = false };
            }
            else if (gResp[1] != 0x00)
            {
                return new HandshakeResult { Ok = false };
            }

            byte[] addrPayload;
            byte atyp;
            if (target.AddrType == SharedMap.AddrTypeIpv4 && target.RawIp != null && target.RawIp.Length >= 4)
            {
                atyp = 0x01;
                addrPayload = new byte[4];
                Array.Copy(target.RawIp, 0, addrPayload, 0, 4);
            }
            else if (target.AddrType == SharedMap.AddrTypeIpv6 && target.RawIp != null && target.RawIp.Length >= 16)
            {
                atyp = 0x04;
                addrPayload = new byte[16];
                Array.Copy(target.RawIp, 0, addrPayload, 0, 16);
            }
            else
            {
                atyp = 0x03;
                byte[] dom = Encoding.UTF8.GetBytes(target.Host);
                int len = Math.Min(dom.Length, 255);
                addrPayload = new byte[1 + len];
                addrPayload[0] = (byte)len;
                Array.Copy(dom, 0, addrPayload, 1, len);
            }

            byte[] req = new byte[4 + addrPayload.Length + 2];
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            req[3] = atyp;
            Array.Copy(addrPayload, 0, req, 4, addrPayload.Length);
            req[4 + addrPayload.Length] = (byte)((target.DstPort >> 8) & 0xFF);
            req[4 + addrPayload.Length + 1] = (byte)(target.DstPort & 0xFF);

            await upStream.WriteAsync(req, 0, req.Length).ConfigureAwait(false);
            await upStream.FlushAsync().ConfigureAwait(false);

            byte[] hdr = new byte[4];
            if (!await ReadExactAsync(upStream, hdr, 0, 4).ConfigureAwait(false))
                return new HandshakeResult { Ok = false };
            if (hdr[0] != 0x05 || hdr[1] != 0x00) return new HandshakeResult { Ok = false };

            int tailLen;
            if (hdr[3] == 0x01) tailLen = 4 + 2;
            else if (hdr[3] == 0x04) tailLen = 16 + 2;
            else if (hdr[3] == 0x03)
            {
                byte[] lenBuf = new byte[1];
                if (!await ReadExactAsync(upStream, lenBuf, 0, 1).ConfigureAwait(false))
                    return new HandshakeResult { Ok = false };
                tailLen = lenBuf[0] + 2;
            }
            else return new HandshakeResult { Ok = false };

            byte[] tail = new byte[tailLen];
            bool ok = await ReadExactAsync(upStream, tail, 0, tailLen).ConfigureAwait(false);
            return new HandshakeResult { Ok = ok };
        }

        private static async Task<bool> ReadExactAsync(Stream s, byte[] buf, int offset, int count)
        {
            int read = 0;
            while (read < count)
            {
                int n = await s.ReadAsync(buf, offset + read, count - read).ConfigureAwait(false);
                if (n <= 0) return false;
                read += n;
            }
            return true;
        }

        private static async Task RelayHalfAsync(NetworkStream src, NetworkStream dst, Socket dstSocket)
        {
            byte[] buf = RentBuffer();
            try
            {
                while (true)
                {
                    int n = await src.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                    if (n <= 0) break;
                    await dst.WriteAsync(buf, 0, n).ConfigureAwait(false);
                }
            }
            catch { }
            finally
            {
                ReturnBuffer(buf);
                try { dstSocket.Shutdown(SocketShutdown.Send); } catch { }
            }
        }

        public void Dispose()
        {
            _running = false;
            try { _listenerV4.Stop(); } catch { }
            try { if (_listenerV6 != null) _listenerV6.Stop(); } catch { }
        }
    }
}
