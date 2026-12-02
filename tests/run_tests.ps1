$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Dist = Join-Path $Root "dist"
$TestsDir = Join-Path $Root "tests"

# Find zig (prefer local workspace .tools first)
$zig = $null
$foundLocal = Get-ChildItem (Join-Path $Root ".tools") -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($foundLocal) { $zig = $foundLocal.FullName }
if (-not $zig) { $zig = (Get-Command zig -ErrorAction SilentlyContinue).Source }
if (-not $zig) {
    $found = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Programs\zig") -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $zig = $found.FullName }
}
if (-not $zig) { throw "zig.exe not found" }
$zigGlobal = Join-Path $Root ".tools\zig-global"
$zigLocal = Join-Path $Root ".tools\zig-local"
New-Item -ItemType Directory -Force -Path $zigGlobal, $zigLocal | Out-Null
$env:ZIG_GLOBAL_CACHE_DIR = $zigGlobal
$env:ZIG_LOCAL_CACHE_DIR = $zigLocal

Write-Host "Compiling test_raw_socket64.exe & test_raw_socket32.exe..." -ForegroundColor Cyan
& $zig cc -target x86_64-windows-gnu -Os (Join-Path $TestsDir "test_raw_socket.c") -lws2_32 -o (Join-Path $TestsDir "test_raw_socket64.exe")
if ($LASTEXITCODE -ne 0) { throw "Failed to compile test_raw_socket64.exe" }
& $zig cc -target x86-windows-gnu -Os (Join-Path $TestsDir "test_raw_socket.c") -lws2_32 -o (Join-Path $TestsDir "test_raw_socket32.exe")
if ($LASTEXITCODE -ne 0) { throw "Failed to compile test_raw_socket32.exe" }

# Inline C# Mock HTTP CONNECT (with Basic Auth) + Mock SOCKS5 (with RFC 1929 Auth)
$mockCode = @"
using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

public class MockProxies : IDisposable
{
    private TcpListener _httpListener;
    private TcpListener _socksListener;
    private volatile bool _running;
    public int HttpPort { get; private set; }
    public int SocksPort { get; private set; }
    public ConcurrentQueue<string> HttpTargets = new ConcurrentQueue<string>();
    public ConcurrentQueue<string> SocksTargets = new ConcurrentQueue<string>();

    public MockProxies()
    {
        _httpListener = new TcpListener(IPAddress.Loopback, 0);
        _httpListener.Start();
        HttpPort = ((IPEndPoint)_httpListener.LocalEndpoint).Port;

        _socksListener = new TcpListener(IPAddress.Loopback, 0);
        _socksListener.Start();
        SocksPort = ((IPEndPoint)_socksListener.LocalEndpoint).Port;

        _running = true;
        Task.Run(() => AcceptLoop(_httpListener, true));
        Task.Run(() => AcceptLoop(_socksListener, false));
    }

    private async Task AcceptLoop(TcpListener listener, bool isHttp)
    {
        while (_running)
        {
            try
            {
                TcpClient c = await listener.AcceptTcpClientAsync();
                Task unused = isHttp ? HandleHttp(c) : HandleSocks(c);
            }
            catch { break; }
        }
    }

    private async Task HandleHttp(TcpClient c)
    {
        using (c)
        {
            try
            {
                NetworkStream ns = c.GetStream();
                byte[] buf = new byte[4096];
                int n = await ns.ReadAsync(buf, 0, buf.Length);
                if (n <= 0) return;
                string req = Encoding.ASCII.GetString(buf, 0, n);
                // Verify Basic Auth header ("testuser:testpass")
                string expectedAuth = Convert.ToBase64String(Encoding.UTF8.GetBytes("testuser:testpass"));
                if (!req.Contains("Proxy-Authorization: Basic " + expectedAuth))
                {
                    byte[] deny = Encoding.ASCII.GetBytes("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                    await ns.WriteAsync(deny, 0, deny.Length);
                    return;
                }
                int eol = req.IndexOf("\r\n");
                HttpTargets.Enqueue(eol > 0 ? req.Substring(0, eol) : req);

                byte[] est = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await ns.WriteAsync(est, 0, est.Length);
                await ns.FlushAsync();

                int n2 = await ns.ReadAsync(buf, 0, buf.Length);
                if (n2 > 0)
                {
                    byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nOFFTUN_PROXIED");
                    await ns.WriteAsync(resp, 0, resp.Length);
                    await ns.FlushAsync();
                }
            }
            catch { }
        }
    }

    private async Task HandleSocks(TcpClient c)
    {
        using (c)
        {
            try
            {
                NetworkStream ns = c.GetStream();
                byte[] b = new byte[512];
                int n = await ns.ReadAsync(b, 0, b.Length);
                if (n < 3 || b[0] != 0x05) return;
                // Select method 0x02 (username/password)
                await ns.WriteAsync(new byte[] { 0x05, 0x02 }, 0, 2);

                int an = await ns.ReadAsync(b, 0, b.Length);
                if (an < 5 || b[0] != 0x01) return;
                int ulen = b[1];
                string user = Encoding.UTF8.GetString(b, 2, ulen);
                int plen = b[2 + ulen];
                string pass = Encoding.UTF8.GetString(b, 3 + ulen, plen);
                if (user != "suser" || pass != "spass")
                {
                    await ns.WriteAsync(new byte[] { 0x01, 0x01 }, 0, 2);
                    return;
                }
                await ns.WriteAsync(new byte[] { 0x01, 0x00 }, 0, 2);

                int rn = await ns.ReadAsync(b, 0, b.Length);
                if (rn < 7 || b[0] != 0x05 || b[1] != 0x01) return;
                string target = "";
                int portOff = 0;
                if (b[3] == 0x01) { target = new IPAddress(new byte[] { b[4], b[5], b[6], b[7] }).ToString(); portOff = 8; }
                else if (b[3] == 0x03) { int dlen = b[4]; target = Encoding.UTF8.GetString(b, 5, dlen); portOff = 5 + dlen; }
                int port = (b[portOff] << 8) | b[portOff + 1];
                SocksTargets.Enqueue("SOCKS5 " + target + ":" + port);

                byte[] ok = new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 };
                await ns.WriteAsync(ok, 0, ok.Length);

                int n2 = await ns.ReadAsync(b, 0, b.Length);
                if (n2 > 0)
                {
                    byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nOFFTUN_PROXIED");
                    await ns.WriteAsync(resp, 0, resp.Length);
                }
            }
            catch { }
        }
    }

    public void Dispose()
    {
        _running = false;
        try { _httpListener.Stop(); } catch { }
        try { _socksListener.Stop(); } catch { }
    }
}
"@

Add-Type -TypeDefinition $mockCode -Language CSharp
$mock = New-Object MockProxies
Write-Host "Mock HTTP CONNECT (Basic Auth) on 127.0.0.1:$($mock.HttpPort)" -ForegroundColor Yellow
Write-Host "Mock SOCKS5 (RFC 1929 Auth)    on 127.0.0.1:$($mock.SocksPort)" -ForegroundColor Yellow

# Use isolated shared memory name & temporary config so live user OffTun daemon is untouched!
$testShm = "Local\OffTunTest_" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
$env:OFFTUN_SHM_NAME = $testShm
$httpCfgPath = Join-Path $TestsDir "test_http_cfg.json"
$socksCfgPath = Join-Path $TestsDir "test_socks_cfg.json"

try {
    @"
{
  "Enabled": true,
  "HookDnsFakeIp": true,
  "BlockQuicUdp443": true,
  "HookChildProcesses": true,
  "FollowSystemProxy": false,
  "ManualProxy": "http://testuser:testpass@127.0.0.1:$($mock.HttpPort)",
  "WatchIntervalMs": 1200,
  "AntigravityPath": "",
  "WatchProcesses": [],
  "IgnoreProcesses": ["offtun.exe", "offtun-tray.exe"],
  "BypassDomains": ["localhost", "*.local"],
  "BypassCidrs": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"]
}
"@ | Set-Content -Path $httpCfgPath -Encoding UTF8

    @"
{
  "Enabled": true,
  "HookDnsFakeIp": true,
  "BlockQuicUdp443": true,
  "HookChildProcesses": true,
  "FollowSystemProxy": false,
  "ManualProxy": "socks5://suser:spass@127.0.0.1:$($mock.SocksPort)",
  "WatchIntervalMs": 1200,
  "AntigravityPath": "",
  "WatchProcesses": [],
  "IgnoreProcesses": ["offtun.exe", "offtun-tray.exe"],
  "BypassDomains": ["localhost", "*.local"],
  "BypassCidrs": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"]
}
"@ | Set-Content -Path $socksCfgPath -Encoding UTF8

    Write-Host "`n=== [1/3] x64 HTTP CONNECT (with Auth) + QUIC + Stress + Child ===" -ForegroundColor Cyan
    & (Join-Path $Dist "offtun.exe") --config $httpCfgPath run (Join-Path $TestsDir "test_raw_socket64.exe")
    $rc64Http = $LASTEXITCODE
    Write-Host "x64 HTTP exit code: $rc64Http"

    Write-Host "`n=== [2/3] x86 (WoW64) HTTP CONNECT (with Auth) + QUIC + Stress + Child ===" -ForegroundColor Cyan
    & (Join-Path $Dist "offtun.exe") --config $httpCfgPath run (Join-Path $TestsDir "test_raw_socket32.exe")
    $rc32Http = $LASTEXITCODE
    Write-Host "x86 HTTP exit code: $rc32Http"

    Write-Host "`n=== [3/3] x64 SOCKS5 (with Auth) + QUIC + Stress + Child ===" -ForegroundColor Cyan
    & (Join-Path $Dist "offtun.exe") --config $socksCfgPath run (Join-Path $TestsDir "test_raw_socket64.exe")
    $rc64Socks = $LASTEXITCODE
    Write-Host "x64 SOCKS5 exit code: $rc64Socks"

    Write-Host "`n=== Requests received by Mock HTTP Proxy ===" -ForegroundColor Green
    $httpCount = 0
    $t = $null
    while ($mock.HttpTargets.TryDequeue([ref]$t)) { Write-Host "  -> $t"; $httpCount++ }

    Write-Host "`n=== Requests received by Mock SOCKS5 Proxy ===" -ForegroundColor Green
    $socksCount = 0
    while ($mock.SocksTargets.TryDequeue([ref]$t)) { Write-Host "  -> $t"; $socksCount++ }

    if ($rc64Http -ne 0 -or $rc32Http -ne 0 -or $rc64Socks -ne 0) {
        throw "Test failed! rc64Http=$rc64Http rc32Http=$rc32Http rc64Socks=$rc64Socks"
    }
    if ($httpCount -lt 8 -or $socksCount -lt 4) {
        throw "Unexpected proxied request count! httpCount=$httpCount (expected >=8) socksCount=$socksCount (expected >=4)"
    }
    Write-Host "`nALL OFFTUN HOOK TESTS PASSED! (HTTP=$httpCount, SOCKS5=$socksCount)" -ForegroundColor Green
}
finally {
    $env:OFFTUN_SHM_NAME = $null
    $mock.Dispose()
    Remove-Item $httpCfgPath, $socksCfgPath -ErrorAction SilentlyContinue
}
