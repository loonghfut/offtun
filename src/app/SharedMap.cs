using System;
using System.Collections.Generic;
using System.IO.MemoryMappedFiles;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace OffTun
{
    public class RouteTarget
    {
        public int Pid { get; set; }
        public ushort SrcPort { get; set; }
        public ushort DstPort { get; set; }
        public bool IsV6 { get; set; }
        public byte AddrType { get; set; }
        public byte[] RawIp { get; set; }
        public string Host { get; set; }
    }

    public sealed unsafe class SharedMap : IDisposable
    {
        public const string DefaultShmName = @"Local\OffTunSharedV2";
        public const uint Magic = 0x4F46544Eu;
        public const uint Version = 2u;
        public const uint FakeIpNet = 0xC6120000u;
        public const uint FakeIpMask = 0xFFFE0000u;

        public const int MaxBypassCidrs = 64;
        public const int MaxBypassDomains = 128;
        public const int FakeIpCapacity = 4096;
        public const int RouteCapacity = 1024;

        public const byte AddrTypeIpv4 = 1;
        public const byte AddrTypeDomain = 3;
        public const byte AddrTypeIpv6 = 4;

        private const int EntryEmpty = 0;
        private const int EntryReady = 2;
        private const int EntryConsuming = 3;

        // Exact byte offsets matching ipc_proto.h V2 (all 64-bit fields 8-byte aligned)
        private const int OffMagic = 0;
        private const int OffVersion = 4;
        private const int OffActive = 8;
        private const int OffBridgePid = 12;
        private const int OffPortV4 = 16;
        private const int OffPortV6 = 18;
        private const int OffHookDns = 20;
        private const int OffBlockQuic = 24;
        private const int OffHookChildren = 28;
        private const int OffNextFakeIpGen = 32;
        private const int OffFakeIpNet = 36;
        private const int OffFakeIpMask = 40;
        private const int OffBypassCidrCount = 44;
        private const int OffBypassDomainCount = 48;
        private const int OffConfigSeq = 52;
        private const int OffTotalHookedConns = 56;
        private const int OffTotalFakeIpDns = 64;
        private const int OffHookDllDir = 72;           // 520 bytes (260 UTF-16)
        private const int OffBypassCidrs = 592;         // 64 * 8 = 512 bytes
        private const int OffBypassDomains = 1104;      // 128 * 128 = 16384 bytes
        private const int OffFakeIps = 17488;           // 4096 * 256 = 1048576 bytes
        private const int OffRoutes = 1066064;          // 1024 * 280 = 286720 bytes
        private const int TotalSize = 1352784;

        private const int RouteStride = 280;
        private const int RouteOffPid = 4;
        private const int RouteOffSrcPort = 16;
        private const int RouteOffDstPort = 18;
        private const int RouteOffIsV6 = 20;
        private const int RouteOffAddrType = 21;
        private const int RouteOffRawIp = 24;
        private const int RouteOffHost = 40;
        private const int RouteHostCap = 240;

        private readonly MemoryMappedFile _mmf;
        private readonly MemoryMappedViewAccessor _view;
        private byte* _basePtr;
        private bool _disposed;

        public string Name { get; private set; }

        public SharedMap(string shmName = null)
        {
            if (string.IsNullOrEmpty(shmName))
            {
                string envName = Environment.GetEnvironmentVariable("OFFTUN_SHM_NAME");
                shmName = string.IsNullOrWhiteSpace(envName) ? DefaultShmName : envName.Trim();
            }
            Name = shmName;
            _mmf = MemoryMappedFile.CreateOrOpen(shmName, TotalSize, MemoryMappedFileAccess.ReadWrite);
            _view = _mmf.CreateViewAccessor(0, TotalSize, MemoryMappedFileAccess.ReadWrite);
            _view.SafeMemoryMappedViewHandle.AcquirePointer(ref _basePtr);
            _basePtr += _view.PointerOffset;
        }

        public void Initialize(int bridgePid, ushort portV4, ushort portV6, string dllDir, OffTunConfig cfg, UpstreamProxyInfo proxy)
        {
            // Preserve existing Fake-IP table if restarting while hooked processes still hold mapping
            bool preserveFakeIps = (*(uint*)(_basePtr + OffMagic) == Magic &&
                                    *(uint*)(_basePtr + OffVersion) == Version);

            if (!preserveFakeIps)
            {
                ZeroMemory(_basePtr, TotalSize);
                *(uint*)(_basePtr + OffNextFakeIpGen) = 1u;
            }
            else
            {
                // Clear stale route entries and header fields, keep fakeips[] intact
                ZeroMemory(_basePtr + OffRoutes, RouteCapacity * RouteStride);
            }

            *(uint*)(_basePtr + OffFakeIpNet) = FakeIpNet;
            *(uint*)(_basePtr + OffFakeIpMask) = FakeIpMask;
            *(uint*)(_basePtr + OffBridgePid) = (uint)bridgePid;
            *(ushort*)(_basePtr + OffPortV4) = portV4;
            *(ushort*)(_basePtr + OffPortV6) = portV6;

            SetDllDirectory(dllDir);
            ApplyConfig(cfg, proxy);

            Thread.MemoryBarrier();
            *(uint*)(_basePtr + OffVersion) = Version;
            *(uint*)(_basePtr + OffMagic) = Magic;
        }

        private static void ZeroMemory(byte* ptr, int length)
        {
            long* p64 = (long*)ptr;
            int n64 = length >> 3;
            for (int i = 0; i < n64; i++) p64[i] = 0;
            for (int i = n64 << 3; i < length; i++) ptr[i] = 0;
        }

        public void SetDllDirectory(string dllDir)
        {
            byte* dst = _basePtr + OffHookDllDir;
            ZeroMemory(dst, 520);
            if (!string.IsNullOrEmpty(dllDir))
            {
                int maxChars = Math.Min(dllDir.Length, 259);
                char* cDst = (char*)dst;
                for (int i = 0; i < maxChars; i++) cDst[i] = dllDir[i];
            }
        }

        public void ApplyConfig(OffTunConfig cfg, UpstreamProxyInfo proxy)
        {
            bool canIntercept = cfg.Enabled && proxy != null && proxy.Enabled && proxy.Port > 0;
            Thread.VolatileWrite(ref *(int*)(_basePtr + OffActive), canIntercept ? 1 : 0);
            Thread.VolatileWrite(ref *(int*)(_basePtr + OffHookDns), cfg.HookDnsFakeIp ? 1 : 0);
            Thread.VolatileWrite(ref *(int*)(_basePtr + OffBlockQuic), cfg.BlockQuicUdp443 ? 1 : 0);
            Thread.VolatileWrite(ref *(int*)(_basePtr + OffHookChildren), cfg.HookChildProcesses ? 1 : 0);

            // Seqlock begin (odd = writing)
            int seq = Interlocked.Increment(ref *(int*)(_basePtr + OffConfigSeq));
            if ((seq & 1) == 0) Interlocked.Increment(ref *(int*)(_basePtr + OffConfigSeq));
            Thread.MemoryBarrier();

            // Merge BypassCidrs + ProxyOverride CIDRs + upstream proxy IPv4 host (prevents self-loop!)
            List<string> cidrs = new List<string>();
            if (cfg.BypassCidrs != null) cidrs.AddRange(cfg.BypassCidrs);
            if (proxy != null && proxy.OverrideCidrs != null)
            {
                foreach (string c in proxy.OverrideCidrs)
                {
                    if (!cidrs.Contains(c)) cidrs.Add(c);
                }
            }
            if (proxy != null && !string.IsNullOrEmpty(proxy.Host))
            {
                IPAddress proxyIp;
                if (IPAddress.TryParse(proxy.Host, out proxyIp) && proxyIp.AddressFamily == AddressFamily.InterNetwork)
                {
                    string proxyCidr = proxyIp.ToString() + "/32";
                    if (!cidrs.Contains(proxyCidr)) cidrs.Add(proxyCidr);
                }
            }

            uint cidrCount = 0;
            foreach (string c in cidrs)
            {
                if (cidrCount >= MaxBypassCidrs) break;
                uint net, mask;
                if (TryParseCidr(c, out net, out mask))
                {
                    byte* entry = _basePtr + OffBypassCidrs + (int)(cidrCount * 8);
                    *(uint*)entry = net;
                    *(uint*)(entry + 4) = mask;
                    cidrCount++;
                }
            }
            *(uint*)(_basePtr + OffBypassCidrCount) = cidrCount;

            // Merge BypassDomains + ProxyOverride Domains + upstream proxy domain
            List<string> domains = new List<string>();
            if (cfg.BypassDomains != null)
            {
                foreach (string d in cfg.BypassDomains) AddUniqueLower(domains, d);
            }
            if (proxy != null && proxy.OverrideDomains != null)
            {
                foreach (string d in proxy.OverrideDomains) AddUniqueLower(domains, d);
            }
            if (proxy != null && !string.IsNullOrEmpty(proxy.Host))
            {
                IPAddress unused;
                if (!IPAddress.TryParse(proxy.Host, out unused))
                {
                    AddUniqueLower(domains, proxy.Host);
                }
            }

            uint domCount = 0;
            foreach (string d in domains)
            {
                if (domCount >= MaxBypassDomains) break;
                byte* dst = _basePtr + OffBypassDomains + (int)(domCount * 128);
                ZeroMemory(dst, 128);
                int len = Math.Min(d.Length, 127);
                for (int i = 0; i < len; i++)
                {
                    char ch = d[i];
                    dst[i] = (ch < 128) ? (byte)ch : (byte)'?';
                }
                domCount++;
            }
            *(uint*)(_basePtr + OffBypassDomainCount) = domCount;

            // Seqlock end (even = stable)
            Thread.MemoryBarrier();
            Interlocked.Increment(ref *(int*)(_basePtr + OffConfigSeq));
        }

        public void SetActive(bool active)
        {
            if (_disposed) return;
            Thread.VolatileWrite(ref *(int*)(_basePtr + OffActive), active ? 1 : 0);
        }

        public void ClearActiveOnExit()
        {
            if (_disposed || _basePtr == null) return;
            try
            {
                Thread.VolatileWrite(ref *(int*)(_basePtr + OffActive), 0);
                Thread.VolatileWrite(ref *(int*)(_basePtr + OffBridgePid), 0);
            }
            catch { }
        }

        public ulong TotalHookedConns
        {
            get { return _disposed ? 0UL : (ulong)Interlocked.Read(ref *(long*)(_basePtr + OffTotalHookedConns)); }
        }

        public ulong TotalFakeIpDns
        {
            get { return _disposed ? 0UL : (ulong)Interlocked.Read(ref *(long*)(_basePtr + OffTotalFakeIpDns)); }
        }

        public RouteTarget ConsumeRoute(ushort srcPort, bool isV6)
        {
            if (_disposed || _basePtr == null) return null;
            uint v6Flag = isV6 ? 1u : 0u;
            uint start = unchecked(((uint)srcPort * 2654435761u + v6Flag) & (uint)(RouteCapacity - 1));

            for (int retry = 0; retry < 4; retry++)
            {
                for (uint probe = 0; probe < 32; probe++)
                {
                    uint idx = (start + probe) & (uint)(RouteCapacity - 1);
                    byte* entry = _basePtr + OffRoutes + (int)(idx * RouteStride);

                    if (Thread.VolatileRead(ref *(int*)entry) != EntryReady) continue;

                    ushort rSrc = *(ushort*)(entry + RouteOffSrcPort);
                    byte rV6 = *(entry + RouteOffIsV6);
                    if (rSrc != srcPort || rV6 != (byte)v6Flag) continue;

                    // Atomically claim slot: ENTRY_READY -> ENTRY_CONSUMING
                    if (Interlocked.CompareExchange(ref *(int*)entry, EntryConsuming, EntryReady) != EntryReady)
                    {
                        continue;
                    }

                    // Re-verify port/family after claim
                    if (*(ushort*)(entry + RouteOffSrcPort) != srcPort || *(entry + RouteOffIsV6) != (byte)v6Flag)
                    {
                        Thread.MemoryBarrier();
                        Thread.VolatileWrite(ref *(int*)entry, EntryReady);
                        continue;
                    }

                    uint pid = *(uint*)(entry + RouteOffPid);
                    ushort dstPort = *(ushort*)(entry + RouteOffDstPort);
                    byte addrType = *(entry + RouteOffAddrType);

                    byte[] rawIp = null;
                    if (addrType == AddrTypeIpv4)
                    {
                        rawIp = new byte[4];
                        for (int k = 0; k < 4; k++) rawIp[k] = entry[RouteOffRawIp + k];
                    }
                    else if (addrType == AddrTypeIpv6)
                    {
                        rawIp = new byte[16];
                        for (int k = 0; k < 16; k++) rawIp[k] = entry[RouteOffRawIp + k];
                    }

                    byte* hPtr = entry + RouteOffHost;
                    int hLen = 0;
                    while (hLen < RouteHostCap && hPtr[hLen] != 0) hLen++;
                    string host = (hLen > 0) ? new string((sbyte*)hPtr, 0, hLen, Encoding.UTF8) : "";

                    // Release slot back to EMPTY
                    Thread.MemoryBarrier();
                    Thread.VolatileWrite(ref *(int*)entry, EntryEmpty);

                    RouteTarget rt = new RouteTarget();
                    rt.Pid = (int)pid;
                    rt.SrcPort = srcPort;
                    rt.DstPort = dstPort;
                    rt.IsV6 = isV6;
                    rt.AddrType = addrType;
                    rt.RawIp = rawIp;
                    rt.Host = host;
                    return rt;
                }
                Thread.Sleep(1);
            }
            return null;
        }

        private static void AddUniqueLower(List<string> list, string val)
        {
            if (string.IsNullOrWhiteSpace(val)) return;
            string l = val.Trim().ToLowerInvariant();
            if (!list.Contains(l)) list.Add(l);
        }

        private static bool TryParseCidr(string cidr, out uint net, out uint mask)
        {
            net = 0;
            mask = 0;
            if (string.IsNullOrWhiteSpace(cidr)) return false;
            string[] parts = cidr.Trim().Split('/');
            IPAddress ip;
            if (!IPAddress.TryParse(parts[0], out ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                return false;

            int prefix = 32;
            if (parts.Length == 2 && !int.TryParse(parts[1], out prefix)) return false;
            if (prefix < 0 || prefix > 32) return false;

            byte[] b = ip.GetAddressBytes();
            uint ipHost = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
            net = ipHost & mask;
            return true;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_basePtr != null)
            {
                _basePtr = null;
                try { _view.SafeMemoryMappedViewHandle.ReleasePointer(); } catch { }
            }
            if (_view != null) _view.Dispose();
            if (_mmf != null) _mmf.Dispose();
        }
    }
}
