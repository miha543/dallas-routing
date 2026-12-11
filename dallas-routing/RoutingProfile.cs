using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

internal sealed class RoutingProfile
{
    internal const string DallasIpv4 = "155.138.242.27";
    internal const string DallasIpv6 = "2001:19f0:6400:2391:5400:7ff:fe11:39f9";
    internal const int TestProxyPort = 17876;
    private readonly Dictionary<string, object> document;
    internal string DohHost { get; private set; }
    internal string DohPath { get; private set; }
    internal bool UsesSmartRelay { get { return !String.IsNullOrEmpty(DohPath); } }
    internal string[] WindowsNamespaces { get; private set; }

    internal RoutingProfile(string input, bool archived)
    {
        var json = new JavaScriptSerializer { MaxJsonLength = 4000000 };
        document = (Dictionary<string, object>)json.DeserializeObject(input);
        var inbounds = Objects(document, "inbounds");
        var tun = inbounds.Single(item => Text(item, "type") == "tun");
        if (Text(tun, "interface_name") != "Dallas Tunnel")
            throw new InvalidDataException("Профиль должен содержать адаптер Dallas Tunnel.");

        var localDns = new[] { "loopback-dns-v4", "loopback-dns-v6" };
        tun["auto_route"] = true;
        tun["strict_route"] = false;
        tun["dns_mode"] = "disabled";
        tun.Remove("dns_address");
        tun.Remove("route_exclude_address_set");
        tun.Remove("route_address_set");
        var dnsInbound = new Dictionary<string, object> { {"type","direct"}, {"tag","dallas-scoped-dns"},
            {"listen","127.0.0.2"}, {"listen_port",53} };
        var checkInbound = new Dictionary<string, object> { {"type","mixed"}, {"tag","dallas-local-check"},
            {"listen","127.0.0.1"}, {"listen_port",TestProxyPort} };
        document["inbounds"] = new[] { tun, dnsInbound, checkInbound };
        var route = (Dictionary<string, object>)document["route"];
        var scope = route.ContainsKey("rule_set") ? Objects(route, "rule_set").FirstOrDefault(item => Text(item, "tag") == "dallas-windows-scope") : null;
        if (scope != null)
        {
            var hosts = Objects(scope, "rules").SelectMany(item =>
                Strings(item, "domain").Concat(Strings(item, "domain_suffix").SelectMany(name => new[] { name, "." + name })));
            WindowsNamespaces = hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (WindowsNamespaces.Length == 0 || WindowsNamespaces.Any(name => !Regex.IsMatch(name, @"^\.?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")))
                throw new InvalidDataException("Профиль содержит некорректные области DNS Dallas.");
        }
        var rules = Objects(route, "rules").Where(item =>
        {
            if (Text(item, "action") == "hijack-dns") return false;
            object value;
            if (!item.TryGetValue("inbound", out value)) return true;
            var tags = value as object[] ?? new[] { value };
            tags = tags.Where(tag => !localDns.Contains(tag as string) && (string)tag != "dallas-scoped-dns").ToArray();
            if (tags.Length == 0) return false;
            item["inbound"] = tags;
            return true;
        }).ToArray();
        // Telegram Web and the local MTProto bridge use their separately verified direct path.
        tun["route_address"] = new[] { "198.18.0.0/15", "2001:2::/48" };
        route["rules"] = new[] { new Dictionary<string, object> {
            {"inbound",new[]{"dallas-scoped-dns"}}, {"action","hijack-dns"}
        }}.Concat(rules).ToArray();

        var dns = (Dictionary<string, object>)document["dns"];
        var doh = Objects(dns, "servers").SingleOrDefault(item => Text(item, "tag") == "dallas-smart-dns");
        var fake = Objects(dns, "servers").Single(item => Text(item, "type") == "fakeip");
        fake["inet4_range"] = "198.18.0.0/15";
        fake["inet6_range"] = "2001:2::/48";
        foreach (var rule in rules)
        {
            object targets;
            if (rule.TryGetValue("ip_cidr", out targets) && targets is object[])
                rule["ip_cidr"] = ((object[])targets).Select(item => (string)item == "fc00::/18" ? "2001:2::/48" : item).ToArray();
        }
        var carrier = Objects(document, "outbounds").Single(item => Text(item, "type") == "vless");
        if (archived && Text(carrier, "server") == DallasIpv4)
        {
            carrier["server"] = DallasIpv6;
            object excluded;
            var add = tun.TryGetValue("route_exclude_address", out excluded) ? (object[])excluded : new object[0];
            tun["route_exclude_address"] = add.Concat(new[] { DallasIpv6 + "/128" }).Distinct().ToArray();
        }
        if (doh != null)
        {
            if (archived && Text(doh, "server") == DallasIpv4) doh["server"] = DallasIpv6;
            DohHost = Text(doh, "server");
            DohPath = Text(doh, "path");
            IPAddress ip;
            if (Text(doh, "type") != "https" || !IPAddress.TryParse(DohHost, out ip)
                || !DohPath.StartsWith("/dns-query/", StringComparison.Ordinal)
                || DohPath.Any(c => !Char.IsLetterOrDigit(c) && c != '/' && c != '-' && c != '_' && c != '.'))
                throw new InvalidDataException("В профиле отсутствует корректный персональный DoH Dallas.");
        }
        object listen;
        if (document.ContainsKey("experimental"))
        {
            var experimental = (Dictionary<string, object>)document["experimental"];
            experimental.Remove("clash_api");
            experimental.Remove("v2ray_api");
        }
        if (document.TryGetValue("log", out listen))
            ((Dictionary<string, object>)listen).Remove("output");
    }

    internal string ToJson()
    {
        return new JavaScriptSerializer { MaxJsonLength = 4000000 }.Serialize(document);
    }

    internal string ToProbeJson()
    {
        var json = new JavaScriptSerializer { MaxJsonLength = 4000000 };
        var copy = (Dictionary<string, object>)json.DeserializeObject(ToJson());
        copy["inbounds"] = Objects(copy, "inbounds").Where(item => Text(item, "tag") == "dallas-local-check").ToArray();
        var route = (Dictionary<string, object>)copy["route"];
        route["rules"] = Objects(route, "rules").Where(item => !item.ContainsKey("inbound")).ToArray();
        return json.Serialize(copy);
    }

    internal string DohUrl(string dnsQuery)
    {
        var host = DohHost.Contains(":") ? "[" + DohHost + "]" : DohHost;
        return "https://" + host + DohPath + "?dns=" + dnsQuery;
    }

    internal static RoutingProfile FromFile(string path)
    {
        bool archived = String.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase);
        if (!archived) return new RoutingProfile(File.ReadAllText(path, Encoding.UTF8), false);
        var assembly = Assembly.ReflectionOnlyLoadFrom(Path.GetFullPath(path));
        using (var bundled = assembly.GetManifestResourceStream("LaptopProfile"))
        {
            if (bundled != null)
                using (var reader = new StreamReader(bundled)) return new RoutingProfile(reader.ReadToEnd(), false);
        }
        using (var stream = assembly.GetManifestResourceStream("profile"))
        {
            if (stream == null) throw new InvalidDataException("В установщике не найден профиль Dallas.");
            using (var reader = new StreamReader(stream)) return new RoutingProfile(reader.ReadToEnd(), true);
        }
    }

    internal static RoutingProfile FromInstaller()
    {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("LaptopProfile"))
        {
            if (stream == null) throw new InvalidDataException("В установщике отсутствует профиль ноутбука.");
            using (var reader = new StreamReader(stream)) return new RoutingProfile(reader.ReadToEnd(), false);
        }
    }

    internal static RoutingProfile FromLink(string text)
    {
        Uri uri;
        if (String.IsNullOrWhiteSpace(text) || text.Length > 4096 || !Uri.TryCreate(text.Trim(), UriKind.Absolute, out uri))
            throw new InvalidDataException("Вставьте ссылку подписки Dallas или ссылку VLESS Reality.");
        return uri.Scheme == Uri.UriSchemeHttps ? FromClashSubscription(uri) : FromVlessUri(uri);
    }

    private static RoutingProfile FromClashSubscription(Uri uri)
    {
        if (uri.Host.Trim('[', ']') != DallasIpv4 && uri.Host.Trim('[', ']') != DallasIpv6 ||
            !uri.IsDefaultPort || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 ||
            (uri.Query != "" && uri.Query != "?inline=1") ||
            !Regex.IsMatch(uri.AbsolutePath, @"^/dns-profile/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/clash\.yaml$"))
            throw new InvalidDataException("Нужна ссылка подписки Dallas, которая заканчивается на clash.yaml или clash.yaml?inline=1.");

        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        var request = (HttpWebRequest)WebRequest.Create(uri);
        request.AllowAutoRedirect = false;
        request.Proxy = null;
        request.Timeout = request.ReadWriteTimeout = 9000;
        request.Accept = "text/yaml";
        request.UserAgent = "DallasRouting";
        try
        {
            using (var response = (HttpWebResponse)request.GetResponse())
            using (var stream = response.GetResponseStream())
            using (var output = new MemoryStream())
            {
                if (response.StatusCode != HttpStatusCode.OK || response.ContentLength > 1000000)
                    throw new InvalidDataException("Dallas вернул неподдерживаемый ответ подписки.");
                var buffer = new byte[8192];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (output.Length + read > 1000000) throw new InvalidDataException("Профиль Dallas превышает допустимый размер.");
                    output.Write(buffer, 0, read);
                }
                return FromClashYaml(Encoding.UTF8.GetString(output.ToArray()));
            }
        }
        catch (WebException ex)
        {
            using (var response = ex.Response as HttpWebResponse)
            {
                throw new InvalidDataException(response == null
                    ? "Не удалось загрузить подписку Dallas. Проверьте сеть и повторите."
                    : "Dallas ответил HTTP " + (int)response.StatusCode + ". Проверьте ссылку подписки.");
            }
        }
    }

    internal static RoutingProfile FromClashYaml(string yaml)
    {
        // Only read the connection fields in the block-format export from Dallas.
        // The subscription's route rules, DNS settings, and scripts are never imported.
        var entries = new List<Dictionary<string, string>>();
        Dictionary<string, string> current = null;
        bool inProxies = false;
        string group = null;
        foreach (string line in yaml.Split('\n').Select(value => value.TrimEnd('\r')))
        {
            if (!inProxies)
            {
                if (line.TrimStart('\uFEFF') == "proxies:") inProxies = true;
                continue;
            }
            if (String.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith("#", StringComparison.Ordinal)) continue;
            if (!line.StartsWith(" ", StringComparison.Ordinal)) break;
            if (line.StartsWith("  - ", StringComparison.Ordinal))
            {
                current = new Dictionary<string, string>(StringComparer.Ordinal);
                entries.Add(current);
                group = null;
                continue;
            }
            if (current == null) continue;
            var match = Regex.Match(line, @"^( {4}| {6})([a-z][a-z-]*):\s*(.*?)\s*$");
            if (!match.Success) continue;
            string key = match.Groups[2].Value;
            string scalar = match.Groups[3].Value.Trim();
            if (match.Groups[1].Length == 4)
            {
                group = key;
                if (!new[] { "type", "server", "port", "uuid", "network", "tls", "servername", "client-fingerprint", "flow" }.Contains(key)) continue;
            }
            else if (group == "reality-opts")
            {
                if (key != "public-key" && key != "short-id") continue;
            }
            else if (group == "smux")
            {
                if (!new[] { "enabled", "protocol", "max-connections", "min-streams", "padding" }.Contains(key)) continue;
                key = "smux-" + key;
            }
            else continue;
            if (scalar.Length >= 2 && (scalar[0] == '"' || scalar[0] == '\'') && scalar[scalar.Length - 1] == scalar[0])
                scalar = scalar.Substring(1, scalar.Length - 2);
            if (current.ContainsKey(key)) throw new InvalidDataException("Подписка Dallas содержит дублирующий параметр.");
            current.Add(key, scalar);
        }
        var vless = entries.Where(item => TextOption(item, "type", "") == "vless" &&
            new[] { DallasIpv4, DallasIpv6 }.Contains(TextOption(item, "server", ""))).ToArray();
        if (vless.Length != 1 || TextOption(vless[0], "tls", "") != "true")
            throw new InvalidDataException("В подписке не найдено одно подключение VLESS Reality к Dallas.");
        var node = vless[0];
        string host = TextOption(node, "server", "");
        if (host == DallasIpv6) host = "[" + host + "]";
        var fields = new Dictionary<string, string> {
            { "security", "reality" }, { "type", TextOption(node, "network", "") },
            { "sni", TextOption(node, "servername", "") }, { "pbk", TextOption(node, "public-key", "") },
            { "sid", TextOption(node, "short-id", "") }, { "fp", TextOption(node, "client-fingerprint", "chrome") },
            { "flow", TextOption(node, "flow", "") }
        };
        var address = "vless://" + Uri.EscapeDataString(TextOption(node, "uuid", "")) + "@" + host + ":" +
            Uri.EscapeDataString(TextOption(node, "port", "")) + "?" +
            String.Join("&", fields.Select(item => item.Key + "=" + Uri.EscapeDataString(item.Value)));
        return FromVlessUri(new Uri(address), ReadClashMultiplex(node));
    }

    private static Dictionary<string, object> ReadClashMultiplex(Dictionary<string, string> node)
    {
        if (TextOption(node, "smux-enabled", "false") != "true") return null;
        string protocol = TextOption(node, "smux-protocol", "h2mux");
        int maxConnections, minStreams;
        bool padding;
        if (protocol != "h2mux" ||
            !Int32.TryParse(TextOption(node, "smux-max-connections", "1"), out maxConnections) || maxConnections < 1 || maxConnections > 16 ||
            !Int32.TryParse(TextOption(node, "smux-min-streams", "4"), out minStreams) || minStreams < 1 || minStreams > 64 ||
            !Boolean.TryParse(TextOption(node, "smux-padding", "false"), out padding))
            throw new InvalidDataException("Подписка Dallas содержит неподдерживаемую настройку h2mux.");
        return new Dictionary<string, object> {
            { "enabled", true }, { "protocol", protocol }, { "max_connections", maxConnections },
            { "min_streams", minStreams }, { "padding", padding }
        };
    }

    private static RoutingProfile FromVlessUri(Uri uri, Dictionary<string, object> multiplex = null)
    {
        Guid uuid;
        if (uri.Scheme != "vless" ||
            !Guid.TryParse(uri.UserInfo, out uuid) || uuid == Guid.Empty || uri.Port < 1)
            throw new InvalidDataException("Нужна ссылка VLESS Reality из профиля Dallas (vless://…).");

        var host = uri.Host.Trim('[', ']');
        if (host != DallasIpv4 && host != DallasIpv6)
            throw new InvalidDataException("Ссылка не указывает на сервер Dallas.");

        var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var option in uri.Query.TrimStart('?').Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = option.Split(new[] { '=' }, 2);
            if (pair.Length != 2) throw new InvalidDataException("В ссылке VLESS есть неполный параметр.");
            string key = Uri.UnescapeDataString(pair[0]);
            if (options.ContainsKey(key)) throw new InvalidDataException("В ссылке VLESS повторяется параметр.");
            options.Add(key, Uri.UnescapeDataString(pair[1]));
        }

        string transport = TextOption(options, "type", "tcp");
        string serverName = TextOption(options, "sni", "");
        string publicKey = TextOption(options, "pbk", "");
        string shortId = TextOption(options, "sid", "");
        string flow = TextOption(options, "flow", "");
        string fingerprint = TextOption(options, "fp", "chrome");
        if ((transport != "tcp" && transport != "raw") || TextOption(options, "security", "") != "reality" ||
            TextOption(options, "encryption", "none") != "none" || TextOption(options, "headerType", "none") != "none" ||
            (flow != "" && flow != "xtls-rprx-vision") || Uri.CheckHostName(serverName) != UriHostNameType.Dns ||
            !Regex.IsMatch(publicKey, @"^[A-Za-z0-9_-]{43}$") || !Regex.IsMatch(shortId, @"^(?:[A-Fa-f0-9]{2}){0,8}$"))
            throw new InvalidDataException("Ссылка должна содержать TCP VLESS Reality и корректные параметры SNI, pbk и sid.");

        var vless = new Dictionary<string, object> {
            { "type", "vless" }, { "tag", "dallas-vless" }, { "server", host }, { "server_port", uri.Port },
            { "uuid", uuid.ToString() }, { "packet_encoding", "xudp" },
            { "tls", new Dictionary<string, object> {
                { "enabled", true }, { "server_name", serverName },
                { "utls", new Dictionary<string, object> { { "enabled", true }, { "fingerprint", fingerprint } } },
                { "reality", new Dictionary<string, object> { { "enabled", true }, { "public_key", publicKey }, { "short_id", shortId } } }
            } }
        };
        if (flow.Length != 0) vless.Add("flow", flow);
        if (multiplex != null) vless.Add("multiplex", multiplex);
        var json = new JavaScriptSerializer { MaxJsonLength = 4000000 };
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("ProfileTemplate"))
        {
            if (stream == null) throw new InvalidDataException("В установщике отсутствует шаблон маршрутов Dallas.");
            using (var reader = new StreamReader(stream))
            {
                var template = (Dictionary<string, object>)json.DeserializeObject(reader.ReadToEnd());
                template["outbounds"] = Objects(template, "outbounds").Select(current =>
                    Text(current, "tag") == "dallas-vless" ? vless : current).ToArray();
                return new RoutingProfile(json.Serialize(template), false);
            }
        }
    }

    private static string TextOption(Dictionary<string, string> options, string key, string fallback)
    {
        string value;
        return options.TryGetValue(key, out value) ? value : fallback;
    }

    private static Dictionary<string, object>[] Objects(Dictionary<string, object> source, string key)
    {
        return ((object[])source[key]).Cast<Dictionary<string, object>>().ToArray();
    }

    private static string Text(Dictionary<string, object> source, string key)
    {
        object value;
        return source.TryGetValue(key, out value) ? Convert.ToString(value) : "";
    }

    private static IEnumerable<string> Strings(Dictionary<string, object> source, string key)
    {
        object value;
        if (!source.TryGetValue(key, out value)) return Enumerable.Empty<string>();
        return (value as object[] ?? new[] { value }).Select(x => Convert.ToString(x));
    }
}
