using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

internal sealed class DallasRouting : ServiceBase
{
    internal const string Name = "DallasRouting";
    private const string Zapret = "EgoistGate.Zapret";
    private const string Telegram = "EgoistGate.Telegram";
    private const string Legacy = "DallasWindowsTunnel";
    private const string RegistryPath = @"SYSTEM\CurrentControlSet\Services\" + Name + @"\Parameters";
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private static readonly string SystemDir = Environment.SystemDirectory;
    private static readonly string AppDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Name);
    private static readonly string DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), Name);
    private static readonly string Engine = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "EgoistGate", "engines", "vpn", "sing-box.exe");
    private static readonly string Gate = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "EgoistGate", "gatectl.exe");
    private static readonly string ProfileFile = Path.Combine(DataDir, "profile.json");
    private static readonly string Sc = Path.Combine(SystemDir, "sc.exe");
    private static readonly string Curl = Path.Combine(SystemDir, "curl.exe");
    private static readonly string TaskScheduler = Path.Combine(SystemDir, "schtasks.exe");
    private const string RecoveryTask = "Dallas Routing DNS recovery";
    private const string UpdateTask = "Dallas Routing signed updates";
    private static readonly string Executable = Path.Combine(AppDir, "DallasRouting.exe");
    private static readonly string ScopeSnapshot = Path.Combine(DataDir, "scoped-dns-before.json");
    private const string PolicyLock = @"Global\DallasRoutingDns";
    private const string DnsApplyFailure = "Не удалось применить правила DNS Dallas";
    private static readonly TimeSpan FailureGrace = TimeSpan.FromMinutes(5);
    private static readonly Encoding Utf8 = new UTF8Encoding(false);
    private readonly ManualResetEvent stopping = new ManualResetEvent(false);
    private readonly object jobLock = new object();
    private ProcessJob job;
    private Thread worker;

    private DallasRouting()
    {
        ServiceName = Name;
        CanStop = CanShutdown = true;
    }

    protected override void OnStart(string[] args)
    {
        stopping.Reset();
        SetStatus("Проверка Dallas перед включением");
        worker = new Thread(RunRouting) { IsBackground = true, Name = "Dallas routing" };
        worker.Start();
    }

    protected override void OnShutdown() { StopWorker(); }

    protected override void OnStop()
    {
        RequestAdditionalTime(28000);
        StopWorker();
    }

    private void StopWorker()
    {
        stopping.Set();
        if (worker == null || worker.Join(25000)) return;
        CloseJob();
        SetStatus("Dallas отключён принудительно. Правила DNS проверит восстановление.");
    }

    private void RunRouting()
    {
        Process engine = null;
        string status = "Выключено";
        try
        {
            ApplyDnsPolicy("Restore");
            if (ServiceStatus(Legacy) != ServiceControllerStatus.Stopped)
                throw new InvalidOperationException("Сначала штатно остановите старую службу Dallas.");
            if (IsAdapterUp())
                throw new InvalidOperationException("Адаптер Dallas уже используется другим процессом.");

            var profile = RoutingProfile.FromFile(ProfileFile);
            if (stopping.WaitOne(0)) return;

            engine = StartEngine();
            if (stopping.WaitOne(0)) return;

            if (!WaitForAdapter(engine)) return;
            var checks = CheckRoutes(profile, stopping);
            if (checks == null) return;
            WriteLog(checks.Description);
            if (stopping.WaitOne(0)) return;
            if (!checks.All)
                throw new InvalidOperationException("Возврат к прежней сети. " + checks.Description + ".");

            var dnsConflicts = ApplyDnsPolicy("Apply", false, profile.WindowsNamespaces);
            if (stopping.WaitOne(0)) return;
            if (!HasDallasExit() ||
                !DirectAvailable())
                throw new InvalidOperationException("Повторная проверка не прошла. Восстановлены прежние правила.");
            SetStatus(StatusWithDoH(checks.Smart), dnsConflicts);

            int intervals = 0;
            var outage = new Stopwatch();
            while (!stopping.WaitOne(5000))
            {
                if (engine.HasExited || !IsAdapterUp())
                    throw new InvalidOperationException("Туннель Dallas остановился. Восстановлены прежние правила.");
                if (++intervals < 6) continue;
                intervals = 0;
                int doh = ProbeDoh(profile);
                bool healthy = HasDallasExit() || (!stopping.WaitOne(750) && HasDallasExit());
                if (healthy)
                {
                    SetStatus(StatusWithDoH(doh), dnsConflicts);
                    outage.Reset();
                    continue;
                }
                if (!outage.IsRunning) outage.Start();
                if (outage.Elapsed >= FailureGrace)
                    throw new InvalidOperationException("Сбой Dallas длится пять минут. DoH и туннель отключены.");
                SetStatus(String.Format("Выход VLESS Dallas не подтверждён. Сбой: {0:mm\\:ss}.", outage.Elapsed), dnsConflicts);
            }
        }
        catch (Exception ex)
        {
            status = ex is InvalidOperationException ? ex.Message : "Сбой Dallas. Системный DNS сохранён.";
            WriteLog(status + " [" + ex.GetType().Name + "]");
        }
        finally
        {
            try { ApplyDnsPolicy("Restore"); }
            catch (Exception ex) { status += " Откат DNS ожидается. " + ex.GetType().Name; }
            if (engine != null)
            {
                try { ProcessJob.RequestStop(engine); }
                catch (InvalidOperationException) { }
            }
            CloseJob();
            if (engine != null) engine.Dispose();
            if (engine != null && IsAdapterUp()) status += " Адаптер Dallas ещё активен.";
            SetStatus(status);
            if (!stopping.WaitOne(0)) ThreadPool.QueueUserWorkItem(delegate { Stop(); });
        }
    }

    private Process StartEngine()
    {
        lock (jobLock)
        {
            job = new ProcessJob();
            return job.Start(Engine, "run -c " + Quote(ProfileFile), DataDir);
        }
    }

    private void CloseJob()
    {
        lock (jobLock)
        {
            if (job != null) job.Dispose();
            job = null;
        }
    }

    private bool WaitForAdapter(Process engine)
    {
        for (int attempt = 0; attempt < 30; attempt++)
        {
            if (stopping.WaitOne(250)) return false;
            if (engine.HasExited) throw new InvalidOperationException("sing-box не запустился.");
            if (IsAdapterUp() && System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveTcpListeners().Any(endpoint => endpoint.Address.Equals(System.Net.IPAddress.Loopback) &&
                endpoint.Port == RoutingProfile.TestProxyPort)) return true;
        }
        throw new InvalidOperationException("Адаптер Dallas не поднялся.");
    }

    private static bool IsAdapterUp()
    {
        return System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().Any(adapter =>
            adapter.Name.Equals("Dallas Tunnel", StringComparison.OrdinalIgnoreCase) &&
            adapter.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up);
    }

    private static string[] ApplyDnsPolicy(string action, bool onlyIfStopped = false, string[] namespaces = null)
    {
        if (action == "Restore" && !File.Exists(ScopeSnapshot)) return new string[0];
        using (var mutex = new Mutex(false, PolicyLock))
        {
            bool owns;
            try { owns = mutex.WaitOne(5000); }
            catch (AbandonedMutexException) { owns = true; }
            if (!owns) throw new InvalidOperationException("DNS Dallas уже обрабатывается.");
            try
            {
                if (onlyIfStopped && ServiceStatus(Name) != ServiceControllerStatus.Stopped) return new string[0];
                string script;
                using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream("ScopedDns"))
                using (var reader = new StreamReader(resource)) script = reader.ReadToEnd();
                string command = "$ProgressPreference = 'SilentlyContinue'; " +
                    "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding; try { & {" +
                    script + "} -Action " + action +
                    " -DataDirectory '" + DataDir.Replace("'", "''") + "'";
                if (action == "Apply" && namespaces != null && namespaces.Length > 0)
                    command += " -Namespaces @(" + String.Join(",", namespaces.Select(name => "'" + name + "'")) + ")";
                command += "; exit 0 } catch { [Console]::Error.WriteLine(" +
                    "$_.FullyQualifiedErrorId + ': ' + $_.Exception.Message); exit 1 }";
                string payload = Convert.ToBase64String(Encoding.Unicode.GetBytes(command));
                var result = Command(Path.Combine(SystemDir, @"WindowsPowerShell\v1.0\powershell.exe"),
                    "-NoProfile -NonInteractive -EncodedCommand " + payload, 13000, null, Encoding.UTF8);
                if (result.ExitCode != 0)
                {
                    string detail = Regex.Replace(result.Error ?? "", @"\s+", " ").Trim();
                    if (detail.Length > 650) detail = detail.Substring(0, 650);
                    WriteLog("DNS " + action + " [" + result.ExitCode + "] " + detail);
                    string preview = detail.Length > 200 ? detail.Substring(0, 200) + "…" : detail;
                    throw new InvalidOperationException(
                        (action == "Apply" ? DnsApplyFailure : "Не удалось восстановить правила DNS Dallas") +
                        ". Код PowerShell: " + result.ExitCode + "." +
                        (preview.Length == 0 ? "" : " " + preview));
                }
                var conflicts = Regex.Matches(result.Output, @"(?m)^DallasDnsConflict=(\.?[A-Za-z0-9][-A-Za-z0-9.]+)\r?$")
                    .Cast<Match>().Select(match => match.Groups[1].Value).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                if (conflicts.Length > 0) WriteLog("Сторонние правила DNS: " + String.Join(", ", conflicts));
                return conflicts;
            }
            finally { mutex.ReleaseMutex(); }
        }
    }

    private static int ProbeDoh(RoutingProfile profile)
    {
        if (!profile.UsesSmartRelay) return Int32.MinValue;
        var wire = new byte[] { 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 97, 112, 105, 1, 120, 3, 99, 111, 109, 0, 0, 1, 0, 1 };
        string query = Convert.ToBase64String(wire).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string reply = Path.GetTempFileName();
        try
        {
            string config = "url = \"" + profile.DohUrl(query) + "\"\n"
                + "header = \"accept: application/dns-message\"\noutput = \"" + reply.Replace('\u005c','/') + "\"\n"
                + "write-out = \"%{http_code} %{content_type}\"\n";
            var result = Command(Curl, "--noproxy \"*\" -s --max-filesize 65535 --connect-timeout 4 --max-time 6 --config -", 8000, config);
            var fields = result.Output.Trim().Split(' ');
            int status;
            if (result.ExitCode != 0 || !Int32.TryParse(fields[0], out status)) return 0;
            if (status != 200) return status;
            byte[] answer = File.ReadAllBytes(reply);
            if (fields.Length != 2 || fields[1] != "application/dns-message" || answer.Length < 12 ||
                (answer[2] & 128) == 0) return 0;
            int rcode = answer[3] & 15;
            if (rcode != 0) return -rcode;
            if (answer[6] == 0 && answer[7] == 0) return -16;
            return HasRelayARecord(answer) ? 200 : -17;
        }
        finally { File.Delete(reply); }
    }

    private static bool HasRelayARecord(byte[] answer)
    {
        var expected = System.Net.IPAddress.Parse(RoutingProfile.DallasIpv4).GetAddressBytes();
        int offset = 12;
        int qd = answer[4] * 256 + answer[5];
        for (int i = 0; i < qd; i++)
        {
            offset = SkipDnsName(answer, offset);
            if (offset < 0 || offset + 4 > answer.Length) return false;
            offset += 4;
        }
        int count = answer[6] * 256 + answer[7];
        for (int i = 0; i < count; i++)
        {
            offset = SkipDnsName(answer, offset);
            if (offset < 0 || offset + 10 > answer.Length) return false;
            int kind = answer[offset] * 256 + answer[offset + 1];
            int length = answer[offset + 8] * 256 + answer[offset + 9];
            offset += 10;
            if (offset + length > answer.Length) return false;
            if (kind == 1 && length == 4 && expected.SequenceEqual(answer.Skip(offset).Take(length))) return true;
            offset += length;
        }
        return false;
    }

    private static int SkipDnsName(byte[] answer, int offset)
    {
        while (offset < answer.Length)
        {
            int size = answer[offset++];
            if (size == 0) return offset;
            if ((size & 192) == 192) return offset < answer.Length ? offset + 1 : -1;
            if (size > 63) return -1;
            offset += size;
        }
        return -1;
    }

    private static string DnsResult(int result)
    {
        if (result == Int32.MinValue) return "выключен";
        if (result == 200) return "работает";
        if (result == -2) return "SERVFAIL";
        if (result == -16) return "нет DNS-записей";
        if (result == -17) return "не получен адрес SmartRelay";
        if (result < 0) return "DNS RCODE " + (-result);
        return result == 0 ? "нет ответа" : "HTTP " + result;
    }

    private sealed class RouteChecks
    {
        internal bool All;
        internal int Smart;
        internal string Description;
    }

    private static RouteChecks CheckRoutes(RoutingProfile profile, WaitHandle stop)
    {
        var direct = Task.Run(() => DirectAvailable());
        var zapret = Task.Run(() => DiscordWebSocket());
        var smartCode = 0;
        var doh = Task.Run(() => (smartCode = ProbeDoh(profile)) == 200);
        var vless = Task.Run(() => HasDallasExit() || HasDallasExit());
        var tests = new[] { direct, zapret, doh, vless };
        var completion = Task.WhenAll(tests);
        if (WaitHandle.WaitAny(new[] { stop, ((IAsyncResult)completion).AsyncWaitHandle }, 24500) == 0) return null;
        if (completion.IsFaulted) WriteLog("Проба маршрутов: " + completion.Exception.InnerException.GetType().Name);
        var ok = tests.Select(test => test.Status == TaskStatus.RanToCompletion && test.Result).ToArray();
        return new RouteChecks {
            All = ok[0] && ok[3] && (!profile.UsesSmartRelay || ok[1]),
            Smart = smartCode,
            Description = String.Format("Прямой: {0}, Zapret: {1}, DoH для api.x.com: {2}, VLESS: {3}", ok[0], ok[1], DnsResult(smartCode), ok[3])
        };
    }

    private static bool DirectAvailable()
    {
        return Http("https://www.gosuslugi.ru/", null) || Http("https://ya.ru/", null);
    }

    private static string StatusWithDoH(int smart)
    {
        if (smart == Int32.MinValue) return "Включено. Выход VLESS Dallas подтверждён.";
        return smart == 200 ? "Включено. Выход VLESS Dallas подтверждён, DoH ответил для api.x.com."
            : "Включено. VLESS Dallas работает. DoH для api.x.com: " + DnsResult(smart) + ". Применяется резерв VLESS.";
    }

    private static bool HasDallasExit()
    {
        var result = Command(Curl, "-q " + ProxyFlag(true) + " -fsS --connect-timeout 4 --max-time 7 \"https://www.cloudflare.com/cdn-cgi/trace\"", 9000, null);
        if (result.ExitCode != 0) return false;
        var lines = result.Output.Split('\n').Select(x => x.Trim()).ToArray();
        return lines.Contains("loc=US") && (lines.Contains("ip=" + RoutingProfile.DallasIpv4) || lines.Contains("ip=" + RoutingProfile.DallasIpv6));
    }

    private static bool DiscordWebSocket()
    {
        const string flags = "--noproxy \"*\" -s --http1.1 -D - -o NUL --connect-timeout 4 --max-time 5 "
            + "-H \"Connection: Upgrade\" -H \"Upgrade: websocket\" -H \"Sec-WebSocket-Version: 13\" "
            + "-H \"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\" ";
        var result = Command(Curl, flags + Quote("https://gateway.discord.gg/?v=10&encoding=json"), 6500, null);
        return result.Output.Split('\n').Any(line => line.StartsWith("HTTP/1.1 101 ", StringComparison.Ordinal));
    }

    private static string HttpProxyTrace(string url)
    {
        var result = Command(Curl, ProxyFlag(true) + " -fsS --connect-timeout 3 --max-time 5 " + Quote(url), 6500, null);
        if (result.ExitCode != 0) return "";
        var record = result.Output.Split('\n').Select(x => x.Trim()).FirstOrDefault(x => x.StartsWith("loc="));
        return record == null ? "" : record.Substring(4);
    }

    private static string ProxyFlag(bool throughDallas)
    {
        return throughDallas ? "--noproxy none.invalid --proxy http://127.0.0.1:" + RoutingProfile.TestProxyPort : "--noproxy \"*\"";
    }

    private static bool Http(string url, string expectedLine, bool throughDallas = false)
    {
        string output = expectedLine == null ? "-o NUL " : "";
        var result = Command(Curl, ProxyFlag(throughDallas) + " -fsSL --max-redirs 3 --connect-timeout 3 --max-time 5 "
            + output + Quote(url), 6500, null);
        if (result.ExitCode != 0) return false;
        return expectedLine == null || result.Output.Split('\n').Any(line => line.Trim() == expectedLine);
    }

    private static void SetStatus(string status, string[] dnsConflicts = null)
    {
        dnsConflicts = dnsConflicts ?? new string[0];
        if (dnsConflicts.Length > 0)
        {
            var domains = dnsConflicts.Select(domain => domain.TrimStart('.')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            status += " Стороннее правило DNS для " + String.Join(", ", domains.Take(2)) +
                (domains.Length > 2 ? " и ещё " + (domains.Length - 2) : "") + ".";
        }
        using (var key = Registry.LocalMachine.CreateSubKey(RegistryPath))
        {
            key.SetValue("DnsConflicts", dnsConflicts, RegistryValueKind.MultiString);
            key.SetValue("Status", status);
        }
    }

    private static string CurrentStatus()
    {
        using (var key = Registry.LocalMachine.OpenSubKey(RegistryPath))
            return key == null ? "Служба не установлена" : (string)key.GetValue("Status", "Выключено");
    }

    private static void WriteLog(string line)
    {
        try { File.AppendAllText(Path.Combine(DataDir, "routing.log"), DateTimeOffset.Now.ToString("o") + " " + line + Environment.NewLine, Encoding.UTF8); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    internal static ServiceControllerStatus ServiceStatus(string name)
    {
        if (!Installed(name)) return ServiceControllerStatus.Stopped;
        using (var controller = new ServiceController(name)) return controller.Status;
    }

    private static bool Installed(string name)
    {
        using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name)) return key != null;
    }

    private static void CreatePrivateDirectory()
    {
        if (Directory.Exists(DataDir))
        {
            EnsureRealDirectory(DataDir);
            var accessRules = Directory.GetAccessControl(DataDir);
            var owner = (SecurityIdentifier)accessRules.GetOwner(typeof(SecurityIdentifier));
            if (!accessRules.AreAccessRulesProtected || !(owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
                || owner.IsWellKnown(WellKnownSidType.LocalSystemSid)))
                throw new InvalidOperationException("Каталог профиля Dallas имеет неожиданные разрешения.");
            return;
        }
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(true, false);
        access.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var owner in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            access.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(owner, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(DataDir, access);
    }

    private static void EnsureRealDirectory(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Каталог Dallas перенаправлен.");
    }

    private static void CheckInstallPrerequisites()
    {
        if (!Environment.Is64BitOperatingSystem || Environment.OSVersion.Version.Major < 10)
            throw new InvalidOperationException("Для установки требуется Windows 10 или Windows 11 x64.");
        if (!File.Exists(Curl) || !File.Exists(Path.Combine(SystemDir, @"WindowsPowerShell\v1.0\powershell.exe")))
            throw new InvalidOperationException("Для Dallas нужны системный curl.exe и Windows PowerShell. Обновите Windows.");
        if (!File.Exists(Engine) || !File.Exists(Gate) || !Installed(Zapret) || !Installed(Telegram))
            throw new InvalidOperationException("Сначала установите Egoist Gate с модулями Zapret, Telegram и VPN, затем запустите Dallas.");
    }

    private static string NetworkPreflight()
    {
        var listeners = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
        bool dallasRunning = ServiceStatus(Name) == ServiceControllerStatus.Running;
        bool dnsBusy = listeners.GetActiveUdpListeners().Any(item => item.Port == 53 &&
            (item.Address.Equals(System.Net.IPAddress.Any) || item.Address.ToString() == "127.0.0.2"));
        bool checkPortBusy = listeners.GetActiveTcpListeners().Any(item => item.Port == RoutingProfile.TestProxyPort &&
            (item.Address.Equals(System.Net.IPAddress.Any) || item.Address.Equals(System.Net.IPAddress.Loopback)));
        var findings = new System.Collections.Generic.List<string>();
        if (!dallasRunning && (dnsBusy || checkPortBusy))
            findings.Add("Занят локальный порт Dallas (127.0.0.2:53 или 127.0.0.1:" + RoutingProfile.TestProxyPort + ").");
        var competitors = Process.GetProcesses().Where(process =>
            Regex.IsMatch(process.ProcessName, @"^(DagamiAgentProxy|DagamiRelay|Clash.*|mihomo|v2rayN|Nekoray|wireguard|Proxifier)$",
                RegexOptions.IgnoreCase)).ToArray();
        if (competitors.Length != 0)
            findings.Add("Работают сетевые приложения: " + String.Join(", ", competitors.Select(process => process.ProcessName).Distinct()) + ".");
        foreach (var process in competitors) process.Dispose();
        using (var proxy = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
        {
            if (proxy != null && (Convert.ToInt32(proxy.GetValue("ProxyEnable", 0)) != 0 ||
                !String.IsNullOrWhiteSpace(proxy.GetValue("AutoConfigURL", "") as string)))
                findings.Add("У этого пользователя включён системный прокси или PAC.");
        }
        if (findings.Count == 0) return "Явных конфликтов локальных портов и прокси не найдено.";
        return String.Join(Environment.NewLine, findings);
    }

    private static string PsLiteral(string value)
    {
        return "'" + value.Replace("'", "''") + "'";
    }

    private static void RunUpdateScript(string arguments, int timeout)
    {
        string script;
        using (var reader = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("ReleaseUpdate")))
            script = reader.ReadToEnd();
        string command = "& {" + script + "} " + arguments;
        var result = Command(Path.Combine(SystemDir, @"WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(command)), timeout, null);
        if (result.ExitCode != 0)
        {
            string detail = Regex.Replace(result.Error ?? "", @"\s+", " ").Trim();
            if (detail.Length > 500) detail = detail.Substring(0, 500);
            WriteLog("Проверка обновления [" + result.ExitCode + "] " + detail);
            throw new InvalidOperationException("Проверка обновления Dallas не прошла. Подробности в routing.log.");
        }
    }

    private static string[] ReadReleaseChannel()
    {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("ReleaseChannel"))
        {
            if (stream == null) return null;
            using (var reader = new StreamReader(stream))
                return reader.ReadToEnd().Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        }
    }

    private static string[] ConfiguredUpdateChannel()
    {
        using (var settings = Registry.LocalMachine.OpenSubKey(RegistryPath))
        {
            if (settings == null) return null;
            var repository = settings.GetValue("UpdateRepository") as string;
            var publisher = settings.GetValue("UpdatePublisherSha256") as string;
            return repository == null || publisher == null ? null : new[] { repository, publisher };
        }
    }

    private static void VerifyUpdatePublisher(string pin)
    {
        RunUpdateScript("-Mode Verify -PublisherSha256 " + PsLiteral(pin) +
            " -Image " + PsLiteral(Application.ExecutablePath), 20000);
    }

    private static void ConfigureUpdateTask(string[] channel)
    {
        if (channel == null) return;
        if (channel.Length != 2 || !Regex.IsMatch(channel[0], @"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$") ||
            !Regex.IsMatch(channel[1], @"^[A-Fa-f0-9]{64}$"))
            throw new InvalidOperationException("Некорректный канал обновлений Dallas.");
        VerifyUpdatePublisher(channel[1]);
        using (var settings = Registry.LocalMachine.CreateSubKey(RegistryPath))
        {
            settings.SetValue("UpdateRepository", channel[0]);
            settings.SetValue("UpdatePublisherSha256", channel[1]);
        }
        RunRequired(TaskScheduler, "/Create /SC HOURLY /MO 3 /TN " + Quote(UpdateTask)
            + " /TR " + Quote(Quote(Executable) + " --check-updates") + " /RU SYSTEM /F", 8000);
    }

    private static void CheckReleaseUpdates()
    {
        var channel = ConfiguredUpdateChannel();
        if (channel == null || !Installed(Name) || !File.Exists(ProfileFile)) return;
        CreatePrivateDirectory();
        RunUpdateScript("-Mode Check -Repository " + PsLiteral(channel[0]) + " -PublisherSha256 " + PsLiteral(channel[1]) +
            " -CurrentVersion " + PsLiteral(Assembly.GetExecutingAssembly().GetName().Version.ToString()) +
            " -DataDirectory " + PsLiteral(DataDir), 150000);
    }

    private static void SetServiceRunning(bool run)
    {
        var target = run ? ServiceControllerStatus.Running : ServiceControllerStatus.Stopped;
        using (var service = new ServiceController(Name))
        {
            if (service.Status == ServiceControllerStatus.StartPending)
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            if (service.Status == ServiceControllerStatus.StopPending)
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(35));
            if (service.Status == target) return;
            if (run) service.Start();
            else service.Stop();
            service.WaitForStatus(target, TimeSpan.FromSeconds(35));
        }
    }

    private static void CreateRecoveryTask()
    {
        RunRequired(TaskScheduler, "/Create /SC MINUTE /MO 1 /TN " + Quote(RecoveryTask)
            + " /TR " + Quote(Quote(Executable) + " --recover-dns") + " /RU SYSTEM /F", 8000);
    }

    private static void EndTrayForUpdate(SecurityIdentifier user)
    {
        if (user == null) return;
        int session = Process.GetCurrentProcess().SessionId;
        foreach (var process in Process.GetProcessesByName(Name))
        {
            using (process)
            {
                if (process.SessionId != session || process.HasExited) continue;
                if (!String.Equals(process.MainModule.FileName, Executable, StringComparison.OrdinalIgnoreCase)) continue;
                process.Kill();
                process.WaitForExit(5000);
            }
        }
    }

    private static bool Install(string path, RoutingProfile bundledProfile = null, SecurityIdentifier trayUser = null,
        bool allowRestart = false)
    {
        CheckInstallPrerequisites();
        if (path == null && bundledProfile == null)
        {
            bundledProfile = ChooseProfile();
            if (bundledProfile == null) return false;
        }
        var profile = bundledProfile ?? RoutingProfile.FromFile(path);
        var config = profile.ToJson();
        if (Command(Engine, "check -c stdin", 8000, config).ExitCode != 0)
            throw new InvalidOperationException("sing-box отклонил профиль Dallas. Обновите Egoist Gate и повторите установку.");

        using (var mutex = new Mutex(false, @"Global\DallasRoutingSetup"))
        {
            bool owns;
            try { owns = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { owns = true; }
            if (!owns) throw new InvalidOperationException("Установка Dallas уже запущена.");
            try { InstallValidated(config, trayUser, allowRestart); }
            finally { mutex.ReleaseMutex(); }
        }
        return true;
    }

    private static RoutingProfile ChooseProfile()
    {
        using (var dialog = new Form {
            Text = "Персональный профиль Dallas", ClientSize = new Size(535, 137),
            FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterScreen,
            MinimizeBox = false, MaximizeBox = false
        })
        {
            var label = new Label { Text = "Вставьте ссылку Dallas Clash (clash.yaml) или VLESS Reality (vless://…).", AutoSize = true, Location = new Point(14, 15) };
            var link = new TextBox { Location = new Point(16, 49), Width = 499, UseSystemPasswordChar = true };
            var use = new Button { Text = "Использовать ссылку", Location = new Point(16, 87), Width = 160, Height = 28 };
            var import = new Button { Text = "Выбрать файл…", Location = new Point(190, 87), Width = 140, Height = 28 };
            var cancel = new Button { Text = "Отмена", Location = new Point(420, 87), Width = 95, Height = 28, DialogResult = DialogResult.Cancel };
            RoutingProfile choice = null;
            use.Click += async delegate {
                use.Enabled = import.Enabled = false;
                string value = link.Text;
                try
                {
                    choice = await Task.Run(() => RoutingProfile.FromLink(value));
                    if (!dialog.IsDisposed) dialog.DialogResult = DialogResult.OK;
                }
                catch (InvalidDataException ex) { if (!dialog.IsDisposed) MessageBox.Show(dialog, ex.Message, "Профиль Dallas"); }
                finally { if (!dialog.IsDisposed) use.Enabled = import.Enabled = true; }
            };
            import.Click += delegate {
                using (var picker = new OpenFileDialog {
                    Title = "Выберите персональный профиль Dallas",
                    Filter = "Профиль Dallas (*.json;*.exe)|*.json;*.exe", CheckFileExists = true
                })
                {
                    if (picker.ShowDialog(dialog) != DialogResult.OK) return;
                    try { choice = RoutingProfile.FromFile(picker.FileName); dialog.DialogResult = DialogResult.OK; }
                    catch (Exception) { MessageBox.Show(dialog, "Не удалось прочитать файл профиля Dallas.", "Профиль Dallas"); }
                }
            };
            dialog.Controls.AddRange(new Control[] { label, link, use, import, cancel });
            dialog.AcceptButton = use;
            dialog.CancelButton = cancel;
            return dialog.ShowDialog() == DialogResult.OK ? choice : null;
        }
    }

    private static void InstallValidated(string config, SecurityIdentifier trayUser, bool allowRestart)
    {
        if (allowRestart && Assembly.GetExecutingAssembly().GetName().Version <= AssemblyName.GetAssemblyName(Executable).Version)
            throw new InvalidOperationException("Эта версия Dallas уже установлена или устарела.");
        bool existed = Installed(Name);
        bool wasRunning = existed && ServiceStatus(Name) != ServiceControllerStatus.Stopped;
        if (wasRunning && trayUser == null && !allowRestart)
            throw new InvalidOperationException("Сначала выключите Dallas из трея.");

        bool fromSetupFile = !String.Equals(Application.ExecutablePath, Executable, StringComparison.OrdinalIgnoreCase);
        bool restartAfterDnsFailure = existed && !wasRunning && fromSetupFile && trayUser != null &&
            CurrentStatus().StartsWith(DnsApplyFailure, StringComparison.Ordinal);
        CreatePrivateDirectory();
        if (Directory.Exists(AppDir)) EnsureRealDirectory(AppDir);
        if (File.Exists(Executable)) EnsureRealDirectory(Executable);

        string id = Guid.NewGuid().ToString("N");
        string staged = Path.Combine(DataDir, "profile-" + id + ".pending");
        string previous = Path.Combine(DataDir, "profile-" + id + ".rollback");
        string stagedApp = Path.Combine(AppDir, "DallasRouting-" + id + ".pending");
        string previousApp = Path.Combine(AppDir, "DallasRouting-" + id + ".rollback");
        bool executableChanged = false, profileChanged = false, taskCreated = false, serviceStopped = false;
        try
        {
            using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(file, Utf8)) writer.Write(config);

            if (existed) CreateRecoveryTask();
            if (wasRunning)
            {
                SetServiceRunning(false);
                serviceStopped = true;
            }

            ApplyDnsPolicy("Restore");
            if (fromSetupFile)
            {
                Directory.CreateDirectory(AppDir);
                File.Copy(Application.ExecutablePath, stagedApp);
                EndTrayForUpdate(trayUser);
                CommitFile(stagedApp, Executable, previousApp);
                executableChanged = true;
            }
            CommitFile(staged, ProfileFile, previous);
            profileChanged = true;

            if (!existed)
            {
                RunRequired(Sc, "create " + Name + " binPath= " + Quote(Quote(Executable) + " --service")
                    + " start= demand DisplayName= \"Dallas Routing\"", 5000);
                CreateRecoveryTask();
                taskCreated = true;
            }

            GrantTrayAccess(trayUser);
            SetStatus("Выключено. Служба установлена.");
            RecordLegacySetup();
            if (trayUser == null && !allowRestart) RegisterTray();
            if (wasRunning || restartAfterDnsFailure) SetServiceRunning(true);
        }
        catch
        {
            if (existed && (serviceStopped || restartAfterDnsFailure) && ServiceStatus(Name) != ServiceControllerStatus.Stopped)
                SetServiceRunning(false);
            if (!existed && Installed(Name))
            {
                if (taskCreated) Command(TaskScheduler, "/Delete /TN " + Quote(RecoveryTask) + " /F", 5000, null);
                RunRequired(Sc, "delete " + Name, 5000);
            }
            if (profileChanged) RestoreFile(ProfileFile, previous);
            if (executableChanged) RestoreFile(Executable, previousApp);
            if (serviceStopped) SetServiceRunning(true);
            throw;
        }
        finally
        {
            File.Delete(staged);
            if (File.Exists(stagedApp)) File.Delete(stagedApp);
        }
        File.Delete(previous);
        if (File.Exists(previousApp)) File.Delete(previousApp);
    }

    private static void CommitFile(string staged, string target, string backup)
    {
        if (File.Exists(target))
        {
            EnsureRealDirectory(target);
            File.Replace(staged, target, backup);
        }
        else File.Move(staged, target);
    }

    private static void RestoreFile(string target, string backup)
    {
        if (File.Exists(backup)) File.Replace(backup, target, null);
        else File.Delete(target);
    }

    private static void RegisterTray()
    {
        using (var run = Registry.CurrentUser.CreateSubKey(RunKey)) run.SetValue(Name, Quote(Executable));
    }

    private static int RunInstaller(bool hasBundledProfile)
    {
        CheckInstallPrerequisites();
        var user = WindowsIdentity.GetCurrent().User;
        string diagnostics = NetworkPreflight();
        if (diagnostics.IndexOf(Environment.NewLine, StringComparison.Ordinal) >= 0 ||
            !diagnostics.StartsWith("Явных конфликтов", StringComparison.Ordinal))
            MessageBox.Show(diagnostics, "Проверка сети Dallas", MessageBoxButtons.OK, MessageBoxIcon.Information);
        string mode = hasBundledProfile ? "--install-bundled" : "--install-distribution";
        string arguments = mode + " " + Quote(user.Value);
        using (var setup = Process.Start(new ProcessStartInfo(Application.ExecutablePath,
            arguments) { Verb = "runas", UseShellExecute = true }))
        {
            setup.WaitForExit();
            if (setup.ExitCode != 0)
            {
                if (File.Exists(Executable) && Installed(Name)) Process.Start(new ProcessStartInfo(Executable) { UseShellExecute = true });
                return setup.ExitCode;
            }
        }
        RegisterTray();
        Process.Start(new ProcessStartInfo(Executable) { UseShellExecute = true });
        MessageBox.Show("Dallas установлен. Включите службу через значок Dallas Routing в трее. " +
            "Zapret и Telegram управляются отдельно через Egoist Gate.", "Dallas Routing");
        return 0;
    }

    private static void RecordLegacySetup()
    {
        string old = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), Legacy, "setup.log");
        try
        {
            if (!File.Exists(old)) return;
            string[] lines = File.ReadLines(old).Where(line => Regex.IsMatch(line, @"Failed:|System HTTPS:|rollback|Tunnel DNS",
                RegexOptions.IgnoreCase)).Reverse().Take(8).Reverse().Select(line =>
                    Regex.Replace(line, @"https?://\S+|[\w-]{25,}", "[скрыто]", RegexOptions.IgnoreCase)).ToArray();
            using (var settings = Registry.LocalMachine.CreateSubKey(RegistryPath))
                settings.SetValue("LegacySetup", lines, RegistryValueKind.MultiString);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void ConfigureTelegramWeb(bool restore)
    {
        string script;
        using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream("TelegramWebRoute"))
        using (var reader = new StreamReader(resource)) script = reader.ReadToEnd();
        string command = "& {" + script + "} -Action " + (restore ? "Restore" : "Apply");
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(command));
        var result = Command(Path.Combine(SystemDir, @"WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile -NonInteractive -EncodedCommand " + encoded, 14000, null);
        if (result.ExitCode != 0)
            throw new InvalidOperationException("Маршрут Telegram не применён. Проверьте права администратора и доступность узла.");
        if (!restore && Installed(Telegram) && File.Exists(Gate))
            RunRequired(Gate, "mode telegram service", 8000);
    }

    private static void GrantTrayAccess(SecurityIdentifier user = null)
    {
        var result = Command(Sc, "sdshow " + Name, 5000, null);
        string descriptor = result.Output.Split('\n').Select(x => x.Trim()).Single(x => x.StartsWith("D:"));
        var security = new RawSecurityDescriptor(descriptor);
        user = user ?? WindowsIdentity.GetCurrent().User;
        var acl = security.DiscretionaryAcl;
        const int rights = 0x34; // SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP.
        if (acl.Cast<GenericAce>().OfType<CommonAce>().Any(ace => ace.SecurityIdentifier.Equals(user) &&
            ace.AceQualifier == AceQualifier.AccessAllowed && (ace.AccessMask & rights) == rights)) return;
        acl.InsertAce(acl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, rights, user, false, null));
        RunRequired(Sc, "sdset " + Name + " " + Quote(security.GetSddlForm(AccessControlSections.Access)), 5000);
    }

    private static void Unregister()
    {
        if (!Installed(Name)) return;
        using (var controller = new ServiceController(Name))
        {
            if (controller.Status == ServiceControllerStatus.Running) controller.Stop();
            controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(32));
        }
        using (var settings = Registry.LocalMachine.OpenSubKey(RegistryPath))
        using (var zapret = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Zapret))
        {
            if (settings != null && zapret != null && (int)settings.GetValue("ZapretPreviousStart", 0) == 2 &&
                (int)zapret.GetValue("Start", 0) == 3)
            {
                string mode = (int)settings.GetValue("ZapretPreviousDelayed", 0) == 0 ? "auto" : "delayed-auto";
                RunRequired(Sc, "config " + Zapret + " start= " + mode, 5000);
            }
        }
        using (var run = Registry.CurrentUser.CreateSubKey(RunKey)) run.DeleteValue(Name, false);
        ApplyDnsPolicy("Restore");
        Command(TaskScheduler, "/Delete /TN " + Quote(RecoveryTask) + " /F", 5000, null);
        Command(TaskScheduler, "/Delete /TN " + Quote(UpdateTask) + " /F", 5000, null);
        RunRequired(Sc, "delete " + Name, 5000);
    }

    private static readonly string[][] MonitoredSites = {
        new[] {"Госуслуги", "https://www.gosuslugi.ru/"},
        new[] {"Яндекс", "https://ya.ru/"},
        new[] {"Wildberries", "https://www.wildberries.ru/"},
        new[] {"Discord", "https://discord.com/"},
        new[] {"YouTube", "https://www.youtube.com/generate_204"},
        new[] {"Telegram Web", "https://web.telegram.org/k/"},
        new[] {"Antigravity", "https://antigravity.google/"},
        new[] {"ChatGPT", "https://chatgpt.com/"},
        new[] {"Gemini", "https://gemini.google.com/"},
        new[] {"Claude", "https://claude.ai/"},
        new[] {"X", "https://x.com/"},
        new[] {"Grok", "https://grok.com/"},
        new[] {"Instagram", "https://www.instagram.com/"},
        new[] {"Reddit", "https://www.reddit.com/"},
        new[] {"GitHub", "https://github.com/"}
    };

    private static string[] SiteStatuses(bool dallasActive, IProgress<Tuple<int, string>> updates = null)
    {
        var readings = new string[MonitoredSites.Length];
        string[] dnsConflicts = new string[0];
        if (dallasActive)
        {
            using (var key = Registry.LocalMachine.OpenSubKey(RegistryPath))
                if (key != null) dnsConflicts = (string[])key.GetValue("DnsConflicts", dnsConflicts);
        }
        Action<int> check = i =>
        {
            string[] site = MonitoredSites[i];
            bool throughDallas = RequiresDallas(site[0]);
            string host = new Uri(site[1]).Host;
            bool retainedDns = throughDallas && dnsConflicts.Any(domain => domain.StartsWith(".", StringComparison.Ordinal)
                ? host.EndsWith(domain, StringComparison.OrdinalIgnoreCase)
                : String.Equals(host, domain, StringComparison.OrdinalIgnoreCase));
            readings[i] = site[0] + " — " +
                (!dallasActive && throughDallas ? "Dallas выключен" :
                    (retainedDns ? "Стороннее правило DNS · " : "") + ProbeSite(site[1], throughDallas && !retainedDns));
            if (updates != null) updates.Report(Tuple.Create(i, readings[i]));
        };
        var sites = Enumerable.Range(0, MonitoredSites.Length);
        Parallel.Invoke(
            () => Parallel.ForEach(sites.Where(i => !RequiresDallas(MonitoredSites[i][0])),
                new ParallelOptions { MaxDegreeOfParallelism = 3 }, check),
            () =>
            {
                foreach (int i in sites.Where(index => RequiresDallas(MonitoredSites[index][0])))
                    check(i);
            });
        return readings;
    }

    private static string ProbeSite(string url, bool throughDallas)
    {
        var args = ProxyFlag(throughDallas) +
            " -s -L --max-redirs 4 -D - -o NUL --connect-timeout 5 --max-time 8 -w \"\\nDallasHttp=%{http_code}\\n\" " +
            Quote(url);
        string get = "-q --max-filesize 98304 " + args;
        string first = throughDallas ? "-q -I " + args : get;
        var probe = Command(Curl, first, 9500, null);
        int code = ReadSiteCode(probe.Output);
        if (code == 0 && throughDallas && (probe.ExitCode == 7 || probe.ExitCode == 28 || probe.ExitCode == 35 ||
            probe.ExitCode == 52 || probe.ExitCode == 56 || probe.ExitCode == 124))
        {
            Thread.Sleep(500);
            probe = Command(Curl, first, 9500, null);
            code = ReadSiteCode(probe.Output);
        }
        if (throughDallas && (code == 405 || code == 501))
        {
            probe = Command(Curl, get, 9500, null);
            code = ReadSiteCode(probe.Output);
        }
        if (code >= 200 && code <= 299) return "Работает · HTTP " + code;
        if (code >= 300 && code <= 399) return "Переадресация · HTTP " + code;
        if (code == 403 && probe.Output.IndexOf("cf-mitigated: challenge", StringComparison.OrdinalIgnoreCase) >= 0)
            return "Проверка браузера · HTTP 403";
        if (code == 429) return "Лимит запросов · HTTP 429";
        if (code == 498) return "Сайт отклонил проверку · HTTP 498";
        if (code > 0) return "HTTP " + code;
        if (probe.ExitCode == 28 || probe.ExitCode == 124) return "Таймаут";
        if (probe.ExitCode == 35 || probe.ExitCode == 60) return "Сбой TLS";
        if (probe.ExitCode == 125) return "Сбой чтения результата проверки";
        return "Нет ответа";
    }

    private static int ReadSiteCode(string output)
    {
        var match = Regex.Match(output, @"(?m)^DallasHttp=(\d{3})\r?$");
        return match.Success ? Int32.Parse(match.Groups[1].Value) : 0;
    }

    private static bool RequiresDallas(string site)
    {
        return site == "ChatGPT" || site == "Gemini" || site == "Claude" || site == "X" ||
            site == "Antigravity" || site == "Instagram" || site == "Grok";
    }

    private sealed class Tray : ApplicationContext
    {
        private readonly NotifyIcon icon = new NotifyIcon();
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 1200 };
        private readonly ToolStripMenuItem toggle = new ToolStripMenuItem();
        private readonly ToolStripMenuItem status = new ToolStripMenuItem { Enabled = false };
        private readonly ToolStripMenuItem dashboard = new ToolStripMenuItem("Состояние сайтов");
        private readonly ToolStripMenuItem[] readings = MonitoredSites.Select(site =>
            new ToolStripMenuItem(site[0] + " — проверка") { Enabled = false }).ToArray();
        private bool busy;
        private bool sampling;
        private DateTime nextSample = DateTime.MinValue;
        private string previousMessage;

        internal Tray()
        {
            var menu = new ContextMenuStrip();
            var install = new ToolStripMenuItem("Установить / заменить профиль");
            var telegram = new ToolStripMenuItem("Настроить независимый маршрут Telegram");
            var restoreTelegram = new ToolStripMenuItem("Убрать правило Telegram Web");
            var exit = new ToolStripMenuItem("Скрыть значок");
            dashboard.DropDownItems.AddRange(readings);
            menu.Items.AddRange(new ToolStripItem[] { status, toggle, dashboard, install, telegram, restoreTelegram, exit });
            toggle.Click += delegate { Toggle(); };
            exit.Click += delegate { ExitThread(); };
            install.Click += delegate { RunElevated("--replace-profile " + Quote(WindowsIdentity.GetCurrent().User.Value)); };
            telegram.Click += delegate { RunElevated("--telegram-web"); };
            restoreTelegram.Click += delegate { RunElevated("--telegram-web-restore"); };
            icon.ContextMenuStrip = menu;
            icon.MouseClick += delegate(object sender, MouseEventArgs click) { if (click.Button == MouseButtons.Left) Toggle(); };
            icon.Visible = true;
            timer.Tick += delegate { Refresh(); if (menu.Visible) Sample(); };
            menu.Opening += delegate { Sample(); };
            timer.Start();
            Refresh();
            Sample();
        }

        private void RunElevated(string command)
        {
            try { Process.Start(new ProcessStartInfo(Application.ExecutablePath, command) { Verb = "runas", UseShellExecute = true }); }
            catch (System.ComponentModel.Win32Exception ex)
            {
                Notify(ex.NativeErrorCode == 1223 ? "Действие отменено." : "Не удалось выполнить действие.");
            }
        }

        private async void Sample()
        {
            if (sampling || DateTime.UtcNow < nextSample) return;
            sampling = true;
            try
            {
                bool active = ServiceStatus(Name) == ServiceControllerStatus.Running;
                dashboard.Text = "Состояние сайтов · проверка";
                var updates = new Progress<Tuple<int, string>>(item => readings[item.Item1].Text = item.Item2);
                string[] checks = await Task.Run(() => SiteStatuses(active, updates));
                for (int i = 0; i < readings.Length; i++) readings[i].Text = checks[i];
                dashboard.Text = "Состояние сайтов · " + DateTime.Now.ToString("HH:mm:ss");
                WriteDiagnosticCache(checks);
            }
            catch (Exception) { dashboard.Text = "Состояние сайтов · ошибка проверки"; }
            finally
            {
                sampling = false;
                nextSample = DateTime.UtcNow.AddSeconds(45);
            }
        }

        private static void WriteDiagnosticCache(string[] checks)
        {
            using (var settings = Registry.CurrentUser.CreateSubKey(@"Software\DallasRouting"))
            {
                settings.SetValue("Sites", checks, RegistryValueKind.MultiString);
                settings.SetValue("CheckedAt", DateTimeOffset.Now.ToString("o"));
            }
        }

        private void Refresh()
        {
            bool installed = Installed(Name);
            var state = ServiceStatus(Name);
            string message = CurrentStatus();
            bool online = state == ServiceControllerStatus.Running && message.StartsWith("Включено");
            icon.Icon = online ? SystemIcons.Information : state == ServiceControllerStatus.Stopped ? SystemIcons.Application : SystemIcons.Warning;
            icon.Text = "Dallas Routing: " + (online ? "включён" : state == ServiceControllerStatus.Stopped ? "выключен" : "проверка");
            status.Text = message;
            if (previousMessage != null && previousMessage != message &&
                state == ServiceControllerStatus.Stopped && !message.StartsWith("Выключено")) Notify(message);
            previousMessage = message;
            toggle.Text = state == ServiceControllerStatus.Stopped ? "Включить Dallas" : "Выключить Dallas";
            toggle.Enabled = installed && !busy && (state == ServiceControllerStatus.Running || state == ServiceControllerStatus.Stopped);
        }

        private async void Toggle()
        {
            if (!toggle.Enabled) { if (!Installed(Name)) Notify("Сначала установите Dallas через меню значка."); return; }
            busy = true;
            try
            {
                Refresh();
                await Task.Run(delegate
                {
                    using (var controller = new ServiceController(Name))
                    {
                        if (controller.Status == ServiceControllerStatus.Stopped) controller.Start();
                        else if (controller.Status == ServiceControllerStatus.Running)
                        {
                            controller.Stop();
                            controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(32));
                        }
                    }
                });
            }
            catch (Exception) { Notify("Windows не выполнила команду. Проверьте состояние службы."); }
            finally { busy = false; Refresh(); }
        }

        private void Notify(string message)
        {
            icon.ShowBalloonTip(4500, "Dallas Routing", message, ToolTipIcon.Info);
        }

        protected override void ExitThreadCore()
        {
            timer.Dispose();
            icon.Dispose();
            base.ExitThreadCore();
        }
    }

    internal static string Quote(string text)
    {
        return "\"" + text.Replace("\"", "\\\"") + "\"";
    }

    private sealed class CommandResult
    {
        internal int ExitCode;
        internal string Output;
        internal string Error;
    }

    private static CommandResult Command(string executable, string args, int timeout, string input, Encoding encoding = null)
    {
        using (var process = Process.Start(new ProcessStartInfo(executable, args) {
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true,
            RedirectStandardError = true, RedirectStandardInput = input != null,
            StandardOutputEncoding = encoding, StandardErrorEncoding = encoding
        }))
        {
            // Network probes wait on pool threads, so pipe readers must run independently.
            var output = Task.Factory.StartNew(() => process.StandardOutput.ReadToEnd(), CancellationToken.None,
                TaskCreationOptions.LongRunning, System.Threading.Tasks.TaskScheduler.Default);
            var errors = Task.Factory.StartNew(() => process.StandardError.ReadToEnd(), CancellationToken.None,
                TaskCreationOptions.LongRunning, System.Threading.Tasks.TaskScheduler.Default);
            if (input != null)
            {
                process.StandardInput.WriteLine(input);
                process.StandardInput.Close();
            }
            if (!process.WaitForExit(timeout))
            {
                process.Kill();
                return new CommandResult { ExitCode = 124, Output = "" };
            }
            if (!Task.WaitAll(new Task[] { output, errors }, 1000))
                return new CommandResult { ExitCode = 125, Output = "",
                    Error = "Diagnostic command output was not drained." };
            return new CommandResult { ExitCode = process.ExitCode, Output = output.Result, Error = errors.Result };
        }
    }

    private static void RunRequired(string executable, string args, int timeout)
    {
        if (Command(executable, args, timeout, null).ExitCode != 0)
            throw new InvalidOperationException(Path.GetFileName(executable) + " не выполнил команду.");
    }

#if SELF_TEST
    private static int TestInstallFileTransaction()
    {
        string folder = Path.Combine(Path.GetTempPath(), "Dallas-setup-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        string staged = Path.Combine(folder, "staged.txt");
        string target = Path.Combine(folder, "target.txt");
        string backup = Path.Combine(folder, "backup.txt");
        try
        {
            File.WriteAllText(staged, "first install");
            CommitFile(staged, target, backup);
            if (File.ReadAllText(target) != "first install") return 3;
            RestoreFile(target, backup);
            if (File.Exists(target)) return 4;
            File.WriteAllText(target, "before update");
            File.WriteAllText(staged, "new version");
            CommitFile(staged, target, backup);
            if (File.ReadAllText(target) != "new version") return 5;
            RestoreFile(target, backup);
            return File.ReadAllText(target) == "before update" ? 0 : 6;
        }
        finally
        {
            File.Delete(staged);
            File.Delete(target);
            File.Delete(backup);
            Directory.Delete(folder);
        }
    }

    private static int TestJobTree()
    {
        string ready = Path.Combine(Path.GetTempPath(), "DallasRouting-test-" + Guid.NewGuid().ToString("N"));
        Process parent = null, child = null;
        try
        {
            using (var job = new ProcessJob())
            {
                parent = job.Start(Application.ExecutablePath, "--test-parent " + Quote(ready), SystemDir);
                for (int attempt = 0; attempt < 30 && !File.Exists(ready); attempt++) Thread.Sleep(100);
                int childId;
                if (!File.Exists(ready) || !Int32.TryParse(File.ReadAllText(ready), out childId)) return 2;
                child = Process.GetProcessById(childId);
                if (parent.HasExited || child.HasExited) return 2;
            }
            return parent.WaitForExit(3000) && child.WaitForExit(3000) ? 0 : 3;
        }
        finally
        {
            if (parent != null) parent.Dispose();
            if (child != null) child.Dispose();
            File.Delete(ready);
            File.Delete(ready + ".pending");
        }
    }

    private static int TestArchivedCarrier(string input)
    {
        string path = Path.Combine(Path.GetTempPath(), "DallasRouting-probe-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            string profile = RoutingProfile.FromFile(input).ToProbeJson();
            if (Command(Engine, "check -c stdin", 8000, profile).ExitCode != 0) return 2;
            using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(file, Utf8)) writer.Write(profile);
            using (var job = new ProcessJob())
            using (var engine = job.Start(Engine, "run -c " + Quote(path), Path.GetTempPath()))
            {
                for (int attempt = 0; attempt < 20; attempt++)
                {
                    if (engine.HasExited) return 3;
                    if (System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
                        .GetActiveTcpListeners().Any(e => e.Address.Equals(System.Net.IPAddress.Loopback) &&
                            e.Port == RoutingProfile.TestProxyPort)) break;
                    Thread.Sleep(100);
                }
                if (engine.HasExited) return 3;
                bool exit = HasDallasExit();
                Console.WriteLine("Выход Dallas: " + (exit ? "155.138.242.27 / US" : "не подтверждён"));
                Console.WriteLine("DoH для api.x.com: " + DnsResult(ProbeDoh(RoutingProfile.FromFile(input))));
                Console.WriteLine(String.Join(Environment.NewLine, SiteStatuses(true)));
                bool gemini = Http("https://gemini.google.com/", null, true);
                return exit && gemini && Http("https://chatgpt.com/", null, true) ? 0 : 4;
            }
        }
        finally { File.Delete(path); }
    }
#endif

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 1 && args[0] == "--service") Run(new DallasRouting());
            else if (args.Length == 1 && args[0] == "--install")
            {
                if (Install(null)) MessageBox.Show("Служба установлена. Нажмите на значок Dallas Routing в трее для проверки маршрутов.", "Dallas Routing");
            }
            else if (args.Length == 2 && args[0] == "--install-profile")
                return Install(args[1]) ? 0 : 1;
            else if (args.Length == 2 && args[0] == "--install-bundled")
                return Install(null, RoutingProfile.FromInstaller(), new SecurityIdentifier(args[1])) ? 0 : 1;
            else if (args.Length == 2 && args[0] == "--replace-profile")
            {
                if (Install(null, null, new SecurityIdentifier(args[1])))
                    MessageBox.Show("Личный профиль Dallas обновлён.", "Dallas Routing");
            }
            else if ((args.Length == 2 || args.Length == 3) && args[0] == "--install-distribution")
            {
                var channel = ReadReleaseChannel();
                if (channel != null && channel.Length == 2) VerifyUpdatePublisher(channel[1]);
                string selected = args.Length == 3 ? args[2] : (File.Exists(ProfileFile) ? ProfileFile : null);
                if (!Install(selected, null, new SecurityIdentifier(args[1]))) return 1;
                ConfigureUpdateTask(channel);
            }
            else if (args.Length == 1 && args[0] == "--check-updates") CheckReleaseUpdates();
            else if (args.Length == 1 && args[0] == "--apply-signed-release")
            {
                var channel = ConfiguredUpdateChannel();
                if (channel == null || !Installed(Name) || !File.Exists(ProfileFile)) return 2;
                var currentVersion = AssemblyName.GetAssemblyName(Executable).Version;
                if (Assembly.GetExecutingAssembly().GetName().Version <= currentVersion) return 2;
                VerifyUpdatePublisher(channel[1]);
                if (!Install(ProfileFile, null, null, true)) return 1;
            }
            else if (args.Length == 1 && args[0] == "--network-check") Console.WriteLine(NetworkPreflight());
            else if (args.Length == 1 && args[0] == "--unregister") Unregister();
            else if (args.Length == 1 && args[0] == "--recover-dns") ApplyDnsPolicy("Restore", true);
            else if (args.Length == 1 && (args[0] == "--telegram-web" || args[0] == "--telegram-web-restore"))
            {
                bool restore = args[0] == "--telegram-web-restore";
                ConfigureTelegramWeb(restore);
                MessageBox.Show(restore ? "Правила Telegram Web удалены." :
                    "Прямой маршрут Telegram Web включён. Модуль Telegram Desktop запускается отдельно от Dallas.", "Dallas Routing");
            }
            else if (args.Length == 2 && args[0] == "--validate")
            {
                var profile = RoutingProfile.FromFile(args[1]);
                return Command(Engine, "check -c stdin", 8000, profile.ToJson()).ExitCode;
            }
            else if (args.Length == 1 && args[0] == "--validate-bundled")
                return Command(Engine, "check -c stdin", 8000, RoutingProfile.FromInstaller().ToJson()).ExitCode;
            else if (args.Length == 2 && args[0] == "--probe-doh")
                return ProbeDoh(RoutingProfile.FromFile(args[1])) == 200 ? 0 : 1;
#if SELF_TEST
            else if (args.Length == 1 && args[0] == "--self-test") return TestJobTree();
            else if (args.Length == 1 && args[0] == "--dashboard-self-test")
            {
                Console.OutputEncoding = Encoding.UTF8;
                Console.WriteLine(String.Join(Environment.NewLine, SiteStatuses(true)));
            }
            else if (args.Length == 1 && args[0] == "--validate-link-stdin")
                return Command(Engine, "check -c stdin", 8000, RoutingProfile.FromLink(Console.ReadLine()).ToJson()).ExitCode;
            else if (args.Length == 1 && args[0] == "--validate-clash-stdin")
                return Command(Engine, "check -c stdin", 8000, RoutingProfile.FromClashYaml(Console.In.ReadToEnd()).ToJson()).ExitCode;
            else if (args.Length == 1 && args[0] == "--setup-self-test") return TestInstallFileTransaction();
            else if (args.Length == 2 && args[0] == "--test-archived-carrier") return TestArchivedCarrier(args[1]);
            else if (args.Length == 1 && args[0] == "--test-wait")
            {
                Thread.Sleep(40000);
            }
            else if (args.Length == 2 && args[0] == "--test-parent")
            {
                using (var child = Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--test-wait") { UseShellExecute = false }))
                {
                    File.WriteAllText(args[1] + ".pending", child.Id.ToString(), Encoding.ASCII);
                    File.Move(args[1] + ".pending", args[1]);
                    child.WaitForExit(45000);
                }
            }
#endif
            else if (args.Length == 0)
            {
                if (!String.Equals(Application.ExecutablePath, Executable, StringComparison.OrdinalIgnoreCase))
                {
                    var assembly = Assembly.GetExecutingAssembly();
                    bool bundled = assembly.GetManifestResourceInfo("LaptopProfile") != null;
                    if (bundled || assembly.GetManifestResourceInfo("DallasRelease") != null) return RunInstaller(bundled);
                }
                bool first;
                using (var mutex = new Mutex(true, @"Local\DallasRoutingTray", out first))
                {
                    if (!first) return 0;
                    Application.EnableVisualStyles();
                    Application.Run(new Tray());
                }
            }
            else return 2;
            return 0;
        }
        catch (Exception ex)
        {
#if SELF_TEST
            if (args.Length == 1 && (args[0] == "--validate-clash-stdin" || args[0] == "--validate-link-stdin"))
            {
                Console.Error.WriteLine(ex is InvalidDataException ? ex.Message : ex.GetType().Name);
                return 1;
            }
#endif
            var native = ex as System.ComponentModel.Win32Exception;
            if (args.Length == 0 && native != null && native.NativeErrorCode == 1223) return 1223;
            if (args.Length == 0 || args[0] == "--install" || args[0] == "--install-bundled" || args[0] == "--install-distribution" ||
                args[0] == "--replace-profile" ||
                args[0].StartsWith("--telegram-web", StringComparison.Ordinal))
                MessageBox.Show(ex is InvalidOperationException ? ex.Message : "Не удалось подготовить Dallas.", "Dallas Routing");
            else Console.Error.WriteLine(ex.GetType().Name);
            return 1;
        }
    }
}
