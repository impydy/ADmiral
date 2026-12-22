#pragma warning disable CA5350, CA5351 // SHA-1 / MD5 only derive deterministic fake data, never security
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;

namespace ADmiral.Core;

// Fake domain, probe, inventory, deployment and reference data for tests, evaluation and documentation screenshots
// (port of admiral/demo.py). Selected only with mode = "demo"; the shipped app starts in Active Directory mode.
// The data is deterministic (seeded), but not byte-identical to the Python version (other random generator).

/// <summary>A small seeded random generator with the helpers of Python's <c>random.Random</c> that the demo uses.</summary>
internal sealed class DemoRng(int seed)
{
    private readonly Random _r = new(seed);

    public double Next() => _r.NextDouble();

    /// <summary>Inclusive on both ends, like <c>randint</c>.</summary>
    public int Int(int a, int b) => _r.Next(a, b + 1);

    public double Uniform(double a, double b) => a + (b - a) * _r.NextDouble();

    public T Choice<T>(IReadOnlyList<T> items) => items[_r.Next(items.Count)];

    public T Weighted<T>(IReadOnlyList<T> items, IReadOnlyList<double> weights)
    {
        var x = _r.NextDouble() * weights.Sum();
        for (var i = 0; i < items.Count; i++)
        {
            x -= weights[i];
            if (x < 0) return items[i];
        }
        return items[^1];
    }

    public List<T> Sample<T>(IReadOnlyList<T> items, int k)
    {
        var pool = items.ToList();
        var outp = new List<T>(k);
        for (var i = 0; i < k && pool.Count > 0; i++)
        {
            var j = _r.Next(pool.Count);
            outp.Add(pool[j]);
            pool.RemoveAt(j);
        }
        return outp;
    }

    public string Letters(string alphabet, int k) => new([.. Enumerable.Range(0, k).Select(_ => alphabet[_r.Next(alphabet.Length)])]);
}

public static class Demo
{
    public const string Domain = "DC=contoso,DC=local";

    public static readonly IReadOnlyList<string> Groups =
    [
        "CN=Deploy-Office-Pilot,OU=Groups,DC=contoso,DC=local",
        "CN=Deploy-Win11-Upgrade,OU=Groups,DC=contoso,DC=local",
        "CN=GPO-Server-Hardening,OU=Groups,DC=contoso,DC=local",
    ];

    internal static readonly (string Ou, string Prefix, int Count, (string Os, string Ver, double W)[] Oses)[] Layout =
    [
        ("OU=Laptops,OU=Workstations", "LT", 70, [("Windows 11 Enterprise", "10.0 (22631)", 6), ("Windows 11 Enterprise", "10.0 (26100)", 3),
                                                  ("Windows 10 Enterprise", "10.0 (19045)", 2)]),
        ("OU=Desktops,OU=Workstations", "DT", 60, [("Windows 11 Enterprise", "10.0 (22631)", 4), ("Windows 10 Enterprise", "10.0 (19045)", 4),
                                                   ("Windows 10 Pro", "10.0 (19044)", 1)]),
        ("OU=Kiosks,OU=Workstations", "KSK", 14, [("Windows 10 Enterprise LTSC", "10.0 (17763)", 1)]),
        ("OU=App,OU=Servers", "APP", 18, [("Windows Server 2022 Standard", "10.0 (20348)", 3), ("Windows Server 2019 Standard", "10.0 (17763)", 2),
                                          ("Windows Server 2016 Standard", "10.0 (14393)", 1)]),
        ("OU=SQL,OU=Servers", "SQL", 8, [("Windows Server 2022 Datacenter", "10.0 (20348)", 2), ("Windows Server 2019 Datacenter", "10.0 (17763)", 1)]),
        ("OU=File,OU=Servers", "FS", 5, [("Windows Server 2025 Standard", "10.0 (26100)", 1), ("Windows Server 2016 Standard", "10.0 (14393)", 1)]),
        ("OU=Domain Controllers", "DC", 3, [("Windows Server 2022 Datacenter", "10.0 (20348)", 1)]),
        ("OU=Lab", "LAB", 12, [("Windows 11 Pro", "10.0 (22631)", 1), ("Windows Server 2025 Datacenter", "10.0 (26100)", 1)]),
    ];

    /// <summary>sam -> (department, title)</summary>
    public static readonly IReadOnlyDictionary<string, (string Department, string Title)> UserInfo = new Dictionary<string, (string, string)>
    {
        ["kovacs.anna"] = ("Pénzügy", "Könyvelő"), ["nagy.peter"] = ("Fejlesztés", "Szoftverfejlesztő"),
        ["szabo.eszter"] = ("HR", "HR üzletági partner"), ["toth.gabor"] = ("Fejlesztés", "Csapatvezető"),
        ["horvath.zsofia"] = ("Recepció", "Recepciós"), ["varga.balazs"] = ("Raktár", "Raktárvezető"),
        ["kiss.reka"] = ("Pénzügy", "Pénzügyi vezető"), ["molnar.adam"] = ("Üzemeltetés", "Rendszergazda"),
    };

    internal static readonly string[] Users =
        ["kovacs.anna", "nagy.peter", "szabo.eszter", "toth.gabor", "horvath.zsofia", "varga.balazs", "kiss.reka", "molnar.adam"];

    internal static readonly IReadOnlyDictionary<string, string> Display = new Dictionary<string, string>
    {
        ["kovacs.anna"] = "Kovács Anna", ["nagy.peter"] = "Nagy Péter", ["szabo.eszter"] = "Szabó Eszter", ["toth.gabor"] = "Tóth Gábor",
        ["horvath.zsofia"] = "Horváth Zsófia", ["varga.balazs"] = "Varga Balázs", ["kiss.reka"] = "Kiss Réka", ["molnar.adam"] = "Molnár Ádám",
    };

    private static readonly (string Make, string Model, string Family, int Chassis)[] Models =
    [
        ("Dell Inc.", "Latitude 7440", "Latitude", 10), ("Dell Inc.", "OptiPlex 7010", "OptiPlex", 3),
        ("LENOVO", "21AH00BUHV", "ThinkPad T14 Gen 4", 10), ("HP", "HP EliteBook 840 G10", "103C_5336AN HP EliteBook", 10),
        ("HP", "HP ProDesk 600 G6 SFF", "103C_53307F HP ProDesk", 4),
    ];

    private static readonly (string Make, string Model, string Family, int Chassis)[] ServerModels =
        [("VMware, Inc.", "VMware20,1", "", 1), ("Microsoft Corporation", "Virtual Machine", "Virtual Machine", 3)];

    private static readonly (string Name, string Version, string Publisher)[] Apps =
    [
        ("Google Chrome", "131.0.6778.86", "Google LLC"), ("Mozilla Firefox (x64 hu)", "133.0", "Mozilla"),
        ("Microsoft 365 Apps for enterprise - hu-hu", "16.0.18129.20158", "Microsoft Corporation"),
        ("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"), ("Adobe Acrobat Reader (64-bit)", "24.004.20220", "Adobe"),
        ("Notepad++ (64-bit x64)", "8.7.1", "Notepad++ Team"), ("VLC media player", "3.0.21", "VideoLAN"),
        ("Microsoft Teams Meeting Add-in", "1.24.25301", "Microsoft"), ("Zoom Workplace", "6.2.11", "Zoom"),
        ("Cisco Secure Client - AnyConnect VPN", "5.1.4.74", "Cisco Systems, Inc."),
        ("Microsoft Edge", "131.0.2903.70", "Microsoft Corporation"),
        ("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.40.33810.0", "Microsoft Corporation"),
        ("ÁNYK – Általános Nyomtatványkitöltő", "3.44.0", "NAV"), ("Java 8 Update 431", "8.0.4310.10", "Oracle"),
    ];

    private static readonly (string Name, string Version, string Publisher)[] ServerApps =
    [
        ("Microsoft SQL Server 2022 (64-bit)", "16.0.4135.4", "Microsoft Corporation"),
        ("VMware Tools", "12.4.5.23787635", "VMware, Inc."), ("Veeam Agent for Microsoft Windows", "6.2.0.121", "Veeam"),
        ("Microsoft Edge", "131.0.2903.70", "Microsoft Corporation"), ("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"),
    ];

    private static readonly Dictionary<string, string[]> AppVersions = new()
    {
        ["Google Chrome"] = ["131.0.6778.86", "131.0.6778.86", "130.0.6723.117", "128.0.6613.138"],
        ["Mozilla Firefox (x64 hu)"] = ["133.0", "133.0", "132.0.2", "128.5.1"],
        ["7-Zip 24.08 (x64)"] = ["24.08", "24.08", "23.01", "22.01"],
    };

    /// <summary>Make the demo directory available to <see cref="DirectoryFactory"/> (idempotent).</summary>
    public static void Register() => DirectoryFactory.DemoFactory ??= () => new DemoDirectory();

    internal static BigInteger Sha1Int(string text) =>
        BigInteger.Parse("0" + Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(text.ToLowerInvariant()))), NumberStyles.HexNumber);

    internal static string Md5Guid(string text) =>
        Guid.ParseExact(Convert.ToHexStringLower(MD5.HashData(Encoding.UTF8.GetBytes(text))), "N").ToString();

    private static int Mod(BigInteger h, int m) => (int)(h % m);

    // ------------------------------------------------------------------ activity
    /// <summary>Thirty days of made-up checks before today: servers and kiosks always on, the others in office hours, a few at night.</summary>
    public static IEnumerable<ActivityDay> Activity(IReadOnlyList<Dictionary<string, object?>> computers, DateTimeOffset now)
    {
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        foreach (var c in computers)
        {
            var name = (string)c["name"]!;
            var always = !(name.StartsWith("LT", StringComparison.Ordinal) || name.StartsWith("DT", StringComparison.Ordinal) || name.StartsWith("LAB", StringComparison.Ordinal));
            var rng = new DemoRng(Mod(Sha1Int(name), int.MaxValue));
            var night = rng.Next() < 0.12;                                    // left on by its user
            for (var back = 30; back > 0; back--)
            {
                var day = today.AddDays(-back);
                int from = rng.Int(6, 9), to = rng.Int(15, 18), online = 0;
                var away = rng.Next() < 0.15;
                for (var h = 0; h < 24; h++)
                {
                    var local = new DateTimeOffset(day.ToDateTime(new TimeOnly(h, 0)), TimeSpan.Zero).ToOffset(now.Offset);
                    var weekend = local.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday;
                    if (always || night || (!away && !weekend && local.Hour >= from && local.Hour < to)) online |= 1 << h;
                }
                yield return new ActivityDay((string)c["guid"]!, day, (1 << 24) - 1, online);
            }
        }
    }

    // ------------------------------------------------------------------ probe
    /// <summary>Deterministic fake reachability probe (~14 % offline; servers have RDP + WinRM).</summary>
    public static ProbeResult Probe(string host, IReadOnlyList<int> ports, double timeout = 1.0)
    {
        var h = Sha1Int(host);
        var ip = $"10.{Mod(h >> 8, 4) + 10}.{Mod(h >> 16, 254) + 1}.{Mod(h, 253) + 1}";
        if (Mod(h, 100) < 14) return new ProbeResult(ip, []);
        var wanted = ports.ToHashSet();
        var open = new List<int>();
        open.AddRange(new[] { 135, 445 }.Where(wanted.Contains));
        var lower = host.ToLowerInvariant();
        if (lower.Contains("srv", StringComparison.Ordinal) || lower.StartsWith("app", StringComparison.Ordinal)
            || lower.StartsWith("sql", StringComparison.Ordinal) || lower.StartsWith("fs", StringComparison.Ordinal)
            || lower.StartsWith("dc", StringComparison.Ordinal))
            open.AddRange(new[] { 3389, 5985 }.Where(wanted.Contains));
        else if (Mod(h, 100) < 85)
            open.AddRange(new[] { 5985 }.Where(wanted.Contains));
        if (Mod(h, 7) == 0) open.AddRange(new[] { 5986 }.Where(wanted.Contains));
        return new ProbeResult(ip, [.. open.Distinct().Order()]);
    }

    // ------------------------------------------------------------------ inventory
    private static (string Name, string Version, string Publisher) Vary((string Name, string Version, string Publisher) app, DemoRng rng)
    {
        if (!AppVersions.TryGetValue(app.Name, out var options)) return app;
        var v = rng.Choice(options);
        return (app.Name.StartsWith("7-Zip", StringComparison.Ordinal) ? $"7-Zip {v} (x64)" : app.Name, v, app.Publisher);
    }

    private static string Text(IReadOnlyDictionary<string, object?>? c, string key) =>
        c is not null && c.TryGetValue(key, out var v) && v is string s ? s : "";

    /// <summary>A fake (normalized) inventory of one computer; about one host in 23 fails like an unauthorized WinRM call.</summary>
    public static JsonObject Collect(string host, IReadOnlyDictionary<string, object?>? computer = null)
    {
        var big = Sha1Int(host);
        if (big % 23 == 0) throw new CollectError("WinRMTransportError: 401 Unauthorized (demo)");
        var rng = new DemoRng((int)(big & int.MaxValue));
        var osName = Text(computer, "os") is { Length: > 0 } o ? o : "Windows 11 Enterprise";
        var isServer = osName.Contains("Server", StringComparison.Ordinal);
        var name = Text(computer, "name");
        var (make, model, family, chassis) = rng.Choice(isServer ? ServerModels : Models);
        var now = DateTimeOffset.UtcNow;
        var ver = Text(computer, "os_version") is { Length: > 0 } v ? v : "10.0 (22631)";
        var buildNo = ver.Contains('(') ? ver.Split('(')[^1].TrimEnd(')') : "22631";
        string? release = buildNo switch
        {
            "22631" => "23H2", "26100" => "24H2", "19045" => "22H2", "19044" => "21H2", "20348" => "21H2", "17763" => "1809",
            "14393" => "1607", _ => null,
        };
        var size = (double)(isServer ? rng.Choice([80, 127, 200]) : rng.Choice([237, 476, 953]));
        var free = Math.Round(size * rng.Uniform(0.03, 0.7), 1);
        string? user = isServer || rng.Next() < 0.15 ? null : rng.Choice(Users);
        var mac = string.Join(":", Enumerable.Range(0, 6).Select(_ => rng.Int(0, 255).ToString("X2", CultureInfo.InvariantCulture)));
        var ip = Text(computer, "ip") is { Length: > 0 } i ? i : $"10.10.{rng.Int(1, 254)}.{rng.Int(1, 254)}";

        var hotfixes = new List<JsonObject>();
        var nHot = rng.Int(4, 12);
        for (var k = 0; k < nHot; k++)
            hotfixes.Add(new JsonObject
            {
                ["id"] = $"KB50{rng.Int(30000, 49999)}",
                ["description"] = rng.Choice(["Security Update", "Update", "Security Update"]),
                ["installed_on"] = now.AddDays(-rng.Int(3, 400)).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                ["installed_by"] = "NT AUTHORITY\\SYSTEM",
            });
        hotfixes = [.. hotfixes.OrderByDescending(x => (string)x["installed_on"]!, StringComparer.Ordinal)];

        List<(string Name, string Version, string Publisher)> appsSrc = isServer
            ? [.. ServerApps.Where(a => !a.Name.Contains("SQL Server", StringComparison.Ordinal)
                                         || name.StartsWith("SQL", StringComparison.OrdinalIgnoreCase))]
            : [.. rng.Sample(Apps, rng.Int(7, Apps.Length)).Select(a => Vary(a, rng))];
        var apps = new JsonArray();
        foreach (var (n, av, p) in appsSrc.OrderBy(a => a.Name, StringComparer.Ordinal).ThenBy(a => a.Version, StringComparer.Ordinal))
            apps.Add(new JsonObject
            {
                ["name"] = n, ["version"] = av, ["publisher"] = p,
                ["installed"] = now.AddDays(-rng.Int(5, 700)).ToString("yyyyMMdd", CultureInfo.InvariantCulture),
                ["arch"] = n.Contains("x86", StringComparison.Ordinal) || n.Contains("Java", StringComparison.Ordinal) ? "x86" : "x64",
            });

        var disks = new JsonArray { new JsonObject { ["drive"] = "C:", ["label"] = "", ["file_system"] = "NTFS", ["size_gb"] = size, ["free_gb"] = free } };
        if (isServer)
            disks.Add(new JsonObject
            {
                ["drive"] = "D:", ["label"] = "Data", ["file_system"] = "NTFS", ["size_gb"] = 500.0, ["free_gb"] = Math.Round(rng.Uniform(40, 400), 1),
            });

        // BitLocker: laptops encrypted (one still encrypting), desktops partly, servers off; fake recovery keys
        // derived from the name (no random draws, so the rest of the demo data stays the same)
        var blOn = name.StartsWith("LT-", StringComparison.Ordinal) || (!isServer && name.Length > 0 && (name[^1] - '0') % 2 == 0);
        var blBusy = blOn && name.EndsWith('7');
        var bitlocker = new JsonArray();
        var blKeys = new JsonArray();
        foreach (var d in disks.Select(x => (string)x!["drive"]!))
        {
            bitlocker.Add(new JsonObject
            {
                ["drive"] = d, ["volume_type"] = d == "C:" ? "OperatingSystem" : "Data",
                ["status"] = !blOn ? "FullyDecrypted" : blBusy ? "EncryptionInProgress" : "FullyEncrypted",
                ["protection"] = blOn && !blBusy ? "On" : "Off", ["percent"] = !blOn ? 0 : blBusy ? 63 : 100,
                ["method"] = blOn ? "XtsAes128" : "None", ["lock"] = "Unlocked", ["auto_unlock"] = null,
                ["protectors"] = blOn ? "Tpm, RecoveryPassword" : "",
            });
            if (!blOn) continue;
            var h = (uint)string.Concat(name, d).Aggregate(17, (a, ch) => unchecked(a * 31 + ch));
            var groups = Enumerable.Range(0, 8).Select(i => (((h >> (i % 4 * 8)) * 7919u + (uint)i * 104729u) % 90909u * 11u % 1000000u).ToString("D6", CultureInfo.InvariantCulture));
            blKeys.Add(new JsonObject
            {
                ["drive"] = d, ["id"] = $"{{{h:X8}-{(h >> 3) & 0xFFFF:X4}-4A1B-9C2D-{h:X8}{h % 65536:X4}}}", ["plain"] = string.Join("-", groups),
            });
        }

        var svcRows = new List<(string, string, string, string, string)>
        {
            ("BITS", "Background Intelligent Transfer Service", "Running", "Auto", "LocalSystem"),
            ("Dnscache", "DNS Client", "Running", "Auto", "NT AUTHORITY\\NetworkService"),
            ("LanmanServer", "Server", "Running", "Auto", "LocalSystem"),
            ("Spooler", "Print Spooler", isServer ? "Stopped" : "Running", isServer ? "Disabled" : "Auto", "LocalSystem"),
            ("WinRM", "Windows Remote Management (WS-Management)", "Running", "Auto", "NT AUTHORITY\\NetworkService"),
            ("wuauserv", "Windows Update", "Running", "Manual", "LocalSystem"),
            ("W32Time", "Windows Time", "Running", "Manual", "NT AUTHORITY\\LocalService"),
        };
        if (name.StartsWith("SQL", StringComparison.Ordinal))
            svcRows.Add(("MSSQLSERVER", "SQL Server (MSSQLSERVER)", "Running", "Auto", "NT Service\\MSSQLSERVER"));
        var services = new JsonArray();
        foreach (var (n, d, s, m, a) in svcRows)
            services.Add(new JsonObject { ["name"] = n, ["display_name"] = d, ["state"] = s, ["start_mode"] = m, ["account"] = a });

        var logons = new JsonArray();
        if (!isServer)
        {
            foreach (var u in rng.Sample(Users, rng.Int(1, 3)))
            {
                var times = rng.Int(2, 9);
                for (var k = 0; k < times; k++)
                    logons.Add(new JsonObject
                    {
                        ["time"] = Db.FormatUtc(now.AddHours(-rng.Int(1, 24 * 60))), ["user"] = u, ["domain"] = "CONTOSO",
                        ["type"] = rng.Choice([2, 2, 2, 7, 10, 11]),
                        ["ip"] = rng.Choice(["", "", $"10.10.{rng.Int(1, 254)}.{rng.Int(1, 254)}"]),
                    });
            }
            // the end of the sessions (no random draws: the rest of the demo data stays the same): a lock, a Remote
            // Desktop disconnect, then the logoff a few hours later
            var sessions = logons.OfType<JsonObject>().Where(l => (int)l["type"]! is 2 or 10 or 11).ToList();
            for (var k = 0; k < sessions.Count; k++)
            {
                var l = sessions[k];
                var start = DateTimeOffset.Parse((string)l["time"]!, System.Globalization.CultureInfo.InvariantCulture);
                var end = start.AddMinutes(45 + 50 * (k % 7));
                if (end > now) continue;                           // still logged on
                JsonObject Ev(DateTimeOffset at, string ev, string ip = "") =>
                    new() { ["time"] = Db.FormatUtc(at), ["user"] = (string)l["user"]!, ["domain"] = "CONTOSO", ["event"] = ev, ["ip"] = ip };
                if ((int)l["type"]! == 10) logons.Add(Ev(start.AddMinutes(20), "disconnect", (string)l["ip"]!));
                else if (k % 2 == 0) logons.Add(Ev(start.AddMinutes(30), "lock"));
                logons.Add(Ev(end, "logoff"));
            }
            logons.Add(new JsonObject { ["time"] = Db.FormatUtc(now), ["user"] = "DWM-1", ["domain"] = "Window Manager", ["type"] = 2, ["ip"] = "" });
            // a local account's logon: the store drops it (local accounts are not tracked)
            logons.Add(new JsonObject { ["time"] = Db.FormatUtc(now.AddDays(-3)), ["user"] = "Administrator", ["domain"] = name, ["type"] = 2, ["ip"] = "" });
        }

        // every user account of the computer: the local ones, and the domain users with a profile (no random draws, so
        // the rest of the demo data stays the same)
        var accounts = new JsonArray
        {
            new JsonObject { ["name"] = "Administrator", ["domain"] = name, ["full_name"] = "", ["type"] = "local", ["enabled"] = isServer, ["last_use"] = null, ["profile"] = "", ["sid"] = "S-1-5-21-1004336348-1177238915-682003330-500" },
            new JsonObject { ["name"] = "Guest", ["domain"] = name, ["full_name"] = "", ["type"] = "local", ["enabled"] = false, ["last_use"] = null, ["profile"] = "", ["sid"] = "S-1-5-21-1004336348-1177238915-682003330-501" },
        };
        if (!isServer)
            accounts.Add(new JsonObject { ["name"] = "helpdesk", ["domain"] = name, ["full_name"] = "Helpdesk", ["type"] = "local", ["enabled"] = true, ["last_use"] = Db.FormatUtc(now.AddDays(-12)), ["profile"] = @"C:\Users\helpdesk", ["sid"] = "S-1-5-21-1004336348-1177238915-682003330-1001" });
        // local groups (members as text) and the connected displays; deterministic like the accounts above
        var localGroups = new JsonArray
        {
            new JsonObject { ["name"] = "Administrators", ["description"] = "Administrators have complete and unrestricted access to the computer/domain", ["sid"] = "S-1-5-32-544",
                ["members"] = "", ["member_count"] = 0 },          // filled in from the administrators below
            new JsonObject { ["name"] = "Remote Desktop Users", ["description"] = "Members in this group are granted the right to logon remotely", ["sid"] = "S-1-5-32-555",
                ["members"] = isServer ? "" : "CONTOSO\\Helpdesk", ["member_count"] = isServer ? 0 : 1 },
            new JsonObject { ["name"] = "Users", ["description"] = "Users are prevented from making accidental or intentional system-wide changes", ["sid"] = "S-1-5-32-545",
                ["members"] = "NT AUTHORITY\\INTERACTIVE, NT AUTHORITY\\Authenticated Users, CONTOSO\\Domain Users", ["member_count"] = 3 },
            new JsonObject { ["name"] = "Guests", ["description"] = "Guests have the same access as members of the Users group by default", ["sid"] = "S-1-5-32-546",
                ["members"] = $"{name}\\Guest", ["member_count"] = 1 },
        };
        var monitors = new JsonArray();
        static JsonObject Mon(string mfr, string model, string code, string serial, int year, int week, int w, int h, int conn) => new()
        {
            ["manufacturer"] = mfr, ["name"] = model, ["product_code"] = code, ["serial"] = serial, ["year"] = year, ["week"] = week,
            ["width_cm"] = w, ["height_cm"] = h, ["size_in"] = Math.Round(Math.Sqrt(w * w + h * h) / 2.54, 1), ["connection"] = conn, ["active"] = true,
            ["instance"] = $"DISPLAY\\{mfr}{code}\\5&1a2b3c&0&UID{serial.Length}_0",
        };
        var digit = name.Length > 0 ? name[^1] - '0' : 0;
        if (name.StartsWith("LT-", StringComparison.Ordinal))
        {
            monitors.Add(Mon("BOE", "", "0BCA", "", 2023, 14, 31, 17, unchecked((int)0x80000000)));
            if (digit % 2 == 0) monitors.Add(Mon("DEL", "DELL P2422H", "A0D1", $"7Q2V{digit}Y3", 2022, 30, 53, 30, 10));
        }
        else if (!isServer)
        {
            monitors.Add(Mon("DEL", "DELL P2422H", "A0D1", $"3J8K{digit}P1", 2022, 41, 53, 30, 10));
            if (digit % 3 == 0) monitors.Add(Mon("SAM", "S24R35x", "7158", $"H4ZT{digit}00211", 2021, 8, 53, 30, 5));
        }
        var rid = 4100;
        foreach (var u in logons.Select(l => (string?)l!["user"]).Where(u => u is not null && u != "DWM-1" && u != "Administrator").Distinct())
            accounts.Add(new JsonObject { ["name"] = u, ["domain"] = "CONTOSO", ["full_name"] = "", ["type"] = "domain", ["enabled"] = null,
                ["last_use"] = logons.Where(l => (string?)l!["user"] == u && l["event"] is null).Select(l => (string)l!["time"]!).Max(StringComparer.Ordinal),
                ["profile"] = $@"C:\Users\{u}", ["sid"] = $"S-1-5-21-3623811015-3361044348-30300820-{rid++}" });

        var admins = new JsonArray
        {
            new JsonObject { ["name"] = $"{(name.Length > 0 ? name : "PC")}\\Administrator", ["type"] = "User", ["source"] = "Local" },
            new JsonObject { ["name"] = "CONTOSO\\Domain Admins", ["type"] = "Group", ["source"] = "ActiveDirectory" },
        };
        if (user is not null && rng.Next() < 0.2)
            admins.Add(new JsonObject { ["name"] = $"CONTOSO\\{user}", ["type"] = "User", ["source"] = "ActiveDirectory" });
        localGroups[0]!["members"] = string.Join(", ", admins.Select(a => (string)a!["name"]!));
        localGroups[0]!["member_count"] = admins.Count;

        var gateway = string.Join(".", ip.Split('.').Take(3).Append("1"));
        var (biosDate, physical, batteries, startup, tasks, certs) = DemoHealth(host, name, isServer, size, now);
        var raw = new JsonObject
        {
            ["bios_date"] = biosDate, ["physical_disks"] = physical, ["batteries"] = batteries, ["startup"] = startup, ["tasks"] = tasks, ["certificates"] = certs,
            ["logons"] = logons,
            ["os_caption"] = $"Microsoft {osName}", ["os_version"] = $"10.0.{buildNo}", ["os_build"] = $"{buildNo}.{rng.Int(1000, 4500)}",
            ["os_display_version"] = release, ["os_service_pack"] = 0, ["os_architecture"] = "64-bit",
            ["os_installed"] = Db.FormatUtc(now.AddDays(-rng.Int(60, 1500))),
            ["os_serial"] = $"00330-{rng.Int(10000, 99999)}-{rng.Int(10000, 99999)}-AA{rng.Int(100, 999)}",
            ["system_drive"] = "C:", ["last_boot"] = Db.FormatUtc(now.AddHours(-rng.Int(1, 24 * 40))),
            ["time_zone"] = "(UTC+01:00) Belgrád, Budapest, Ljubljana, Pozsony, Prága",
            ["powershell_version"] = "5.1." + buildNo + ".1", ["smb1_server"] = rng.Next() < 0.05, ["smb1_client"] = rng.Next() < 0.1,
            ["ie_version"] = !isServer || rng.Next() < .5 ? "11.0." + buildNo + ".0" : null,
            ["pending_reboot"] = rng.Next() < 0.2,
            ["logged_on_user"] = user is null ? null : $"CONTOSO\\{user}",
            ["user_display_name"] = user is null ? null : Display.GetValueOrDefault(user),
            ["domain"] = "contoso.local", ["domain_controller"] = $"DC0{rng.Int(1, 3)}.contoso.local",
            ["ip_address"] = ip, ["mac_address"] = mac,
            ["manufacturer"] = make, ["model"] = model, ["family"] = family.Length > 0 ? family : null,
            ["sku"] = isServer ? null : rng.Int(1000, 9999).ToString(CultureInfo.InvariantCulture), ["product_version"] = isServer ? null : "1.0",
            ["serial"] = rng.Letters("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", 8),
            ["bios_version"] = $"{rng.Int(1, 2)}.{rng.Int(1, 30)}.{rng.Int(0, 9)}",
            ["bios_manufacturer"] = isServer ? "Phoenix Technologies LTD" : make,
            ["bios_asset_tag"] = isServer ? null : $"IT-{rng.Int(1000, 9999)}",
            ["chassis_type"] = chassis,
            ["cpu"] = isServer ? "Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz"
                : rng.Choice(["13th Gen Intel(R) Core(TM) i7-1365U", "13th Gen Intel(R) Core(TM) i5-13500", "AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics"]),
            ["cpu_count"] = isServer ? 2 : 1, ["cpu_cores"] = isServer ? 8 : rng.Choice([6, 10, 12]),
            ["memory_bytes"] = (long)(isServer ? rng.Choice([16, 32, 64]) : rng.Choice([8, 16, 16, 32])) * 1024L * 1024 * 1024,
            ["c_size_gb"] = size, ["c_free_gb"] = free,
            ["disks"] = disks,
            ["nics"] = new JsonArray
            {
                new JsonObject
                {
                    ["name"] = isServer ? "vmxnet3 Ethernet Adapter" : "Intel(R) Ethernet Connection (16) I219-LM",
                    ["mac"] = mac, ["ip"] = ip, ["gateway"] = gateway, ["dns"] = "10.10.0.11, 10.10.0.12", ["dhcp"] = !isServer,
                },
            },
            ["hotfixes"] = new JsonArray([.. hotfixes]), ["apps"] = apps, ["services"] = services, ["local_admins"] = admins, ["user_accounts"] = accounts, ["local_groups"] = localGroups, ["monitors"] = monitors, ["bitlocker"] = bitlocker, ["bitlocker_keys"] = blKeys,
        };
        if (!isServer) (raw["usb_devices"], raw["usb_events"]) = DemoUsb(name, now);
        return Collector.Normalize(raw);
    }

    private const string LentStick = @"USB\VID_0781&PID_5581\4C530001230101117284", CommonStick = @"USB\VID_0951&PID_1666\E0D55EA574CEF4B0A9190A3B";

    /// <summary>The USB sticks a demo computer remembers: one that wanders between a few computers, one without a serial
    /// number (no random draws, so the rest of the demo data stays the same).</summary>
    private static (JsonArray Devices, JsonArray Events) DemoUsb(string name, DateTimeOffset now)
    {
        JsonArray devices = [], events = [];
        var n = name.Length > 0 && char.IsAsciiDigit(name[^1]) ? name[^1] - '0' : 0;
        void Add(string id, string model, string label, double size, int daysAgo, int hours, bool connected = false)
        {
            var start = now.Date.AddDays(-daysAgo).AddHours(9 + n % 6);
            string first = Db.FormatUtc(start), last = Db.FormatUtc(start.AddHours(26)), gone = Db.FormatUtc(start.AddHours(26 + hours));
            devices.Add(new JsonObject { ["id"] = id, ["name"] = model, ["label"] = label, ["connected"] = connected, ["first_install"] = first, ["last_arrival"] = last, ["last_removal"] = connected ? null : gone });
            events.Add(new JsonObject { ["id"] = id, ["time"] = Db.FormatUtc(start.AddHours(1)), ["event"] = "out", ["name"] = model, ["size_gb"] = 0 });
            events.Add(new JsonObject { ["id"] = id, ["time"] = last, ["event"] = "in", ["name"] = model, ["size_gb"] = size });
        }
        if (name.EndsWith("07", StringComparison.Ordinal)) Add(LentStick, "SanDisk Ultra USB Device", "BACKUP", 57.3, 4 + name[0] % 5, 2);
        if (n is 2 or 5) Add(CommonStick, "Kingston DataTraveler 3.0 USB Device", "KINGSTON", 28.9, 20 + n, 1);
        if (n == 4) Add($@"USB\VID_048D&PID_1234\6&2A7F{n}C1&0&2", "Generic Flash Disk USB Device", "", 7.5, 40, 1);
        return (devices, events);
    }

    /// <summary>What "read the connected stick" finds in the demo.</summary>
    internal static JsonObject LocalUsb() => new()
    {
        ["usb_devices"] = new JsonArray(new JsonObject { ["id"] = LentStick, ["name"] = "SanDisk Ultra USB Device", ["label"] = "BACKUP", ["connected"] = true }),
    };

    /// <summary>The demo's hardware health: its own random stream (seeded from the host), so the rest of the demo data stays
    /// as it was. Some machines are old, some disks worn, some batteries tired, some certificates about to expire.</summary>
    private static (string BiosDate, JsonArray Disks, JsonArray Batteries, JsonArray Startup, JsonArray Tasks, JsonArray Certs) DemoHealth(
        string host, string name, bool isServer, double sizeGb, DateTimeOffset now)
    {
        var rng = new DemoRng((int)((Sha1Int(host + "#health") >> 3) & int.MaxValue));
        var bios = now.AddDays(-rng.Int(90, 365 * 8));
        var ssd = !isServer && rng.Next() < 0.85;
        var wear = ssd ? rng.Weighted([rng.Int(0, 20), rng.Int(20, 70), rng.Int(80, 97)], [0.7, 0.24, 0.06]) : (int?)null;
        var health = rng.Next() < 0.03 ? "Warning" : rng.Next() < 0.01 ? "Unhealthy" : "Healthy";
        var disks = new JsonArray
        {
            new JsonObject
            {
                ["name"] = isServer ? "VMware Virtual NVMe Disk" : ssd ? rng.Choice(["SAMSUNG MZVL2512HCJQ", "KXG60ZNV512G KIOXIA", "WDC PC SN730 SDBQNTY-512G"]) : "ST1000LM035-1RK172",
                ["serial"] = rng.Letters("ABCDEF0123456789", 16), ["media"] = isServer ? "Unspecified" : ssd ? "SSD" : "HDD", ["bus"] = isServer ? "NVMe" : ssd ? "NVMe" : "SATA",
                ["health"] = health, ["status"] = health == "Healthy" ? "OK" : "Degraded", ["size_gb"] = Math.Round(sizeGb * 1.0737, 1), ["firmware"] = $"{rng.Int(1, 9)}B2QGXA7",
                ["wear"] = wear, ["temperature"] = rng.Int(29, 52), ["power_on_hours"] = rng.Int(300, 30000), ["read_errors"] = rng.Next() < 0.04 ? rng.Int(1, 40) : 0,
            },
        };
        var batteries = new JsonArray();
        if (name.StartsWith("LT-", StringComparison.Ordinal))
        {
            var design = rng.Choice([45000, 52000, 57000, 63000]);
            batteries.Add(new JsonObject
            {
                ["name"] = rng.Choice(["5B10W51829", "DELL 7FHHV", "Primary"]), ["manufacturer"] = rng.Choice(["LGC", "SMP", "Celxpert"]),
                ["serial"] = rng.Int(1000, 99999).ToString(CultureInfo.InvariantCulture),
                ["design_mwh"] = design, ["full_mwh"] = (int)(design * rng.Weighted([rng.Uniform(0.85, 1.0), rng.Uniform(0.6, 0.85), rng.Uniform(0.35, 0.6)], [0.6, 0.3, 0.1])),
                ["cycles"] = rng.Int(20, 900),
            });
        }
        var startup = new JsonArray
        {
            new JsonObject { ["name"] = "SecurityHealth", ["command"] = "%windir%\\system32\\SecurityHealthSystray.exe", ["location"] = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", ["user"] = "Public" },
        };
        if (!isServer)
        {
            startup.Add(new JsonObject { ["name"] = "Teams", ["command"] = "\"C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe\" msteams:system-initiated", ["location"] = "HKU\\S-1-5-21-…\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", ["user"] = "CONTOSO\\" + rng.Choice(Users) });
            if (rng.Next() < 0.3) startup.Add(new JsonObject { ["name"] = "OneDrive", ["command"] = "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background", ["location"] = "Common Startup", ["user"] = "Public" });
            if (rng.Next() < 0.05) startup.Add(new JsonObject { ["name"] = "updater", ["command"] = "C:\\Users\\Public\\Libraries\\svch0st.exe -q", ["location"] = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", ["user"] = "Public" });
        }
        string Ago(int hours) => Db.FormatUtc(now.AddHours(-hours));
        var tasks = new JsonArray
        {
            new JsonObject { ["name"] = "GoogleUpdateTaskMachineCore", ["path"] = "\\", ["state"] = "Ready", ["author"] = "", ["run_as"] = "SYSTEM", ["highest"] = true,
                ["action"] = "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe /c", ["last_run"] = Ago(rng.Int(1, 30)), ["next_run"] = Db.FormatUtc(now.AddHours(rng.Int(1, 24))), ["last_result"] = 0 },
            new JsonObject { ["name"] = "Adobe Acrobat Update Task", ["path"] = "\\", ["state"] = "Ready", ["author"] = "Adobe Systems Incorporated", ["run_as"] = "INTERACTIVE", ["highest"] = false,
                ["action"] = "C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe", ["last_run"] = Ago(rng.Int(1, 90)), ["next_run"] = Db.FormatUtc(now.AddHours(rng.Int(1, 48))), ["last_result"] = rng.Next() < 0.1 ? 267011 : 0 },
        };
        if (rng.Next() < 0.05)
            tasks.Add(new JsonObject { ["name"] = "SysCheck", ["path"] = "\\", ["state"] = "Ready", ["author"] = "", ["run_as"] = "SYSTEM", ["highest"] = true,
                ["action"] = "powershell.exe -w hidden -enc SQBFAFgA…", ["last_run"] = Ago(rng.Int(1, 12)), ["next_run"] = Db.FormatUtc(now.AddHours(1)), ["last_result"] = 0 });
        var certs = new JsonArray();
        var fqdn = (name.Length > 0 ? name : host).ToLowerInvariant() + ".contoso.local";
        var machineEnd = now.AddDays(rng.Weighted([rng.Int(40, 360), rng.Int(1, 30), -rng.Int(1, 60)], [0.85, 0.1, 0.05]));
        certs.Add(new JsonObject { ["store"] = "My", ["subject"] = "CN=" + fqdn, ["issuer"] = "CN=CONTOSO-CA, DC=contoso, DC=local", ["name"] = "",
            ["not_before"] = Db.FormatUtc(machineEnd.AddDays(-365)), ["not_after"] = Db.FormatUtc(machineEnd), ["thumbprint"] = rng.Letters("ABCDEF0123456789", 40),
            ["private_key"] = true, ["usage"] = "Client Authentication, Server Authentication", ["self_signed"] = false });
        certs.Add(new JsonObject { ["store"] = "Remote Desktop", ["subject"] = "CN=" + fqdn, ["issuer"] = "CN=" + fqdn, ["name"] = "",
            ["not_before"] = Db.FormatUtc(now.AddDays(-150)), ["not_after"] = Db.FormatUtc(now.AddDays(rng.Int(-10, 30))), ["thumbprint"] = rng.Letters("ABCDEF0123456789", 40),
            ["private_key"] = true, ["usage"] = "Server Authentication", ["self_signed"] = true });
        return (Db.FormatUtc(bios), disks, batteries, startup, tasks, certs);
    }

    // ------------------------------------------------------------------ reference data
    /// <summary>A fake "newest security release" so the monitoring can be shown without internet.</summary>
    public static UpdateReferenceData Reference()
    {
        var rel = DateTimeOffset.UtcNow.AddDays(-20).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var kbs = new Dictionary<string, string>
        {
            ["10.0.26100"] = "KB5072033", ["10.0.22631"] = "KB5072035", ["10.0.19045"] = "KB5071546", ["10.0.19044"] = "KB5071546",
            ["10.0.20348"] = "KB5071547", ["10.0.17763"] = "KB5071544", ["10.0.14393"] = "KB5071543",
        };
        // the server builds also have a server line (Windows Server 2025 / 2022 / 2019 / 2016)
        foreach (var b in new[] { "10.0.26100", "10.0.20348", "10.0.17763", "10.0.14393" })
            kbs[Updates.RefKey(b, Updates.FamilyServer)] = kbs[b];
        var builds = kbs.Keys.ToDictionary(k => k, k => new UpdateRef(2800, "demo", rel)
        {
            Kb = kbs[k], Product = Updates.SplitRefKey(k).Family == Updates.FamilyServer ? "Windows Server (demo)" : "Windows (demo)",
        });
        return new UpdateReferenceData(builds, ["demo"]) { Kbs = kbs };
    }

    /// <summary>The demo CVEs that are on CISA's known-exploited list.</summary>
    public static readonly IReadOnlySet<string> Kev = new HashSet<string> { "CVE-2026-1234", "CVE-2025-0411" };

    /// <summary>Fake CVE data (version ranges) for the demo programs, so the vulnerability view works offline.</summary>
    public static Dictionary<(string Vendor, string Product), List<CveRecord>> Cves()
    {
        static CveRecord Rec(string cve, double score, string endExcl, string summary) =>
            new(cve, "2026-02-10", score, summary, [[null, null, null, endExcl, null]]);
        return new()
        {
            [("google", "chrome")] =
            [
                Rec("CVE-2026-1234", 9.6, "131.0.6778.85", "Use after free in a browser component allows remote code execution."),
                Rec("CVE-2026-0871", 8.8, "131.0.6778.69", "Type confusion in the V8 engine."),
                Rec("CVE-2025-8841", 6.5, "130.0.6723.117", "Insufficient validation of untrusted input."),
            ],
            [("mozilla", "firefox")] =
            [
                Rec("CVE-2025-9120", 7.5, "133.0", "Memory safety bugs fixed in Firefox 133."),
                Rec("CVE-2025-7002", 5.3, "132.0.2", "Information disclosure through a crafted page."),
            ],
            [("7-zip", "7-zip")] = [Rec("CVE-2025-0411", 7.0, "24.09", "Mark-of-the-Web bypass in archive extraction.")],
        };
    }

    // ------------------------------------------------------------------ deployment
    /// <summary>Stands in for the real copy + install (a few seconds per computer, about one in seven fails).
    /// <paramref name="delayScale"/> scales the pauses (0 = none; tests).</summary>
    /// <summary>A Windows Update Catalog stand-in: one entry, whose file has the given hashes (so the demo check succeeds).</summary>
    public static Func<string, IReadOnlyDictionary<string, string>?, string> CatalogFetch(string sha1Hex, string sha256Hex) => (url, form) =>
    {
        const string id = "00000000-0000-4000-8000-000000000001";
        if (form is null)
            return $"<a id='{id}_link' href=\"javascript:void(0);\">Demo Cumulative Update for Windows 11 (demo)</a>";
        var b1 = Convert.ToBase64String(Convert.FromHexString(sha1Hex));
        var b2 = Convert.ToBase64String(Convert.FromHexString(sha256Hex));
        return "downloadInformation[0].enTitle ='Demo Cumulative Update for Windows 11 (demo)';\n" +
               $"downloadInformation[0].files[0].url = 'https://catalog.example/demo_{sha1Hex}.msu';\n" +
               $"downloadInformation[0].files[0].digest = '{b1}';\ndownloadInformation[0].files[0].sha256 = '{b2}';\n" +
               $"downloadInformation[0].files[0].fileName = 'demo_{sha1Hex}.msu';\n";
    };

    /// <summary>Chocolatey answers for the demo (nothing goes to the internet): every search finds the program under its
    /// own name, and every package's newest stable version is 99.0 with a 32 and a 64 bit link.</summary>
    public static ChocoFetch ChocoFetch()
    {
        static string Entry(string id) =>
            $"<entry><title>{System.Security.SecurityElement.Escape(id)}</title><m:properties><d:Id>{System.Security.SecurityElement.Escape(id)}</d:Id>" +
            $"<d:Title>{System.Security.SecurityElement.Escape(id)}</d:Title><d:Version>99.0</d:Version><d:IsPrerelease>false</d:IsPrerelease>" +
            "<d:Authors>Demo</d:Authors><d:DownloadCount>1000</d:DownloadCount><d:Published>2026-01-01T00:00:00</d:Published></m:properties></entry>";
        static string Feed(string? id) =>
            "<feed xmlns='http://www.w3.org/2005/Atom' xmlns:m='http://schemas.microsoft.com/ado/2007/08/dataservices/metadata' " +
            "xmlns:d='http://schemas.microsoft.com/ado/2007/08/dataservices'>" + (id is null ? "" : Entry(id)) + "</feed>";
        return new ChocoFetch(url =>
        {
            var q = Uri.UnescapeDataString(url);
            var m = Regex.Match(q, @"(?:searchTerm=|eq |id=)'([^']*)'");
            var term = m.Success ? m.Groups[1].Value : "";
            var id = q.Contains("searchTerm=", StringComparison.Ordinal) ? Chocolatey.ValidId(Chocolatey.NormalizeName(term)) : Chocolatey.ValidId(term);
            return Feed(id);
        }, _ =>
        {
            using var ms = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            using (var w = new StreamWriter(zip.CreateEntry("tools/chocolateyInstall.ps1").Open()))
                w.Write("$packageArgs = @{\n  url = 'https://example.com/demo/setup-99.0-x86.exe'\n  url64bit = 'https://example.com/demo/setup-99.0-x64.exe'\n}\n");
            return ms.ToArray();
        });
    }

    public static DeployResult Deploy(string host, string localFile, string kind, string args, Action<string, int?> onStep, double delayScale = 1.0)
    {
        void Sleep(double s)
        {
            if (delayScale > 0) Thread.Sleep(TimeSpan.FromSeconds(s * delayScale));
        }
        onStep("connecting", null); Sleep(0.4);
        for (var pct = 0; pct <= 100; pct += 20)
        {
            onStep("copying", pct); Sleep(0.15);
        }
        onStep("starting", null); Sleep(0.3);
        onStep("installing", null); Sleep(1.0);
        onStep("cleanup", null); Sleep(0.3);
        var h = host.Sum(ch => ch) % 7;
        if (h == 0) return new DeployResult(1603, "failed", 1, "", "demo: fatal error during installation");
        return new DeployResult(h == 1 ? 3010 : 0, h == 1 ? "reboot" : "ok", 1, "", "");
    }
}

/// <summary>A deterministic fake domain so ADmiral can be evaluated without a DC. Read-only like the real one.</summary>
public sealed class DemoDirectory : IDirectory
{
    private readonly Lock _lock = new();
    private readonly List<Dictionary<string, object?>> _computers;
    private readonly Dictionary<string, List<string>> _groups;
    private readonly Dictionary<string, string> _groupNames;

    public DemoDirectory(int seed = 42)
    {
        _computers = Generate(seed);
        _groups = Demo.Groups.ToDictionary(g => g.ToLowerInvariant(), _ => new List<string>());
        _groupNames = Demo.Groups.ToDictionary(g => g.ToLowerInvariant(), g => g);
        // one group pre-populated with a few members + a user, like a real messy group
        _groups[Demo.Groups[0].ToLowerInvariant()] =
            [.. _computers.Take(4).Select(c => (string)c["dn"]!), "CN=Jane Admin,OU=Users,DC=contoso,DC=local"];
    }

    /// <summary>The generated computers (tests may remove one to simulate a computer deleted from AD).</summary>
    internal List<Dictionary<string, object?>> Computers => _computers;

    private static List<Dictionary<string, object?>> Generate(int seed)
    {
        var rng = new DemoRng(seed);
        var now = DateTimeOffset.UtcNow;
        var outp = new List<Dictionary<string, object?>>();
        string[] descriptions = ["", "", "", "Pénzügy", "Fejlesztés", "HR", "Recepció", "Raktár"];
        string?[] locations = ["Budapest, Váci út 1. – 3. emelet", "Budapest, Váci út 1. – 5. emelet", "Győr telephely", "Debrecen iroda", null];
        foreach (var (ou, prefix, count, oses) in Demo.Layout)
        {
            for (var i = 1; i <= count; i++)
            {
                var name = prefix == "DC" ? $"DC{i:00}" : $"{prefix}-{i:000}";
                var dn = $"CN={name},{ou},{Demo.Domain}";
                var (osName, osVer, _) = rng.Weighted(oses, [.. oses.Select(o => o.W)]);
                var roll = rng.Next();
                var days = roll < 0.08 ? rng.Int(60, 400) : roll < 0.15 ? rng.Int(15, 44) : rng.Int(0, 13);
                var last = now.AddDays(-days).AddMinutes(-rng.Int(0, 1440));
                var created = now.AddDays(-rng.Int(days + 30, days + 2000));
                var enabled = rng.Next() > 0.04;
                var description = rng.Choice(descriptions);
                var location = prefix is "DC" or "SQL" or "APP" or "FS" ? "Budapest DC – Rack B2" : rng.Choice(locations);
                var memberOf = new List<string>();
                if (prefix is "APP" or "SQL" or "FS") memberOf.Add($"CN=GPO-Server-Hardening,OU=Groups,{Demo.Domain}");
                if (prefix == "LT") memberOf.Add($"CN=BitLocker-Laptops,OU=Groups,{Demo.Domain}");
                memberOf.Sort(StringComparer.Ordinal);
                outp.Add(new Dictionary<string, object?>
                {
                    ["guid"] = Demo.Md5Guid(dn), ["name"] = name, ["dns_hostname"] = $"{name.ToLowerInvariant()}.contoso.local",
                    ["dn"] = dn, ["ou"] = DnUtil.OuPath(dn), ["os"] = osName, ["os_version"] = osVer, ["enabled"] = enabled,
                    ["last_logon"] = Db.FormatUtc(last), ["created"] = Db.FormatUtc(created), ["description"] = description,
                    ["location"] = location, ["member_of"] = memberOf,
                });
            }
        }
        return outp;
    }

    public string Test() => $"Demo domain contoso.local ({_computers.Count} computers)";

    public List<AdOu> ListOus(string? parent = null)
    {
        parent = string.IsNullOrEmpty(parent) ? Demo.Domain : parent;
        var kids = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var c in _computers)
        {
            var dn = DnUtil.ParentDn((string)c["dn"]!);
            while (dn.Length > 0 && DnUtil.IsUnder(dn, Demo.Domain) && DnUtil.NormDn(dn) != DnUtil.NormDn(Demo.Domain))
            {
                if (DnUtil.NormDn(DnUtil.ParentDn(dn)) == DnUtil.NormDn(parent))
                    kids[dn] = DnUtil.SplitDn(dn)[0].Value;
                dn = DnUtil.ParentDn(dn);
            }
        }
        if (DnUtil.NormDn(parent) == DnUtil.NormDn(Demo.Domain)) kids[$"OU=Users,{Demo.Domain}"] = "Users";       // only users in it
        return [.. kids.Select(kv => new AdOu(kv.Key, kv.Value)).OrderBy(o => o.Name.ToLowerInvariant(), StringComparer.Ordinal)];
    }

    public List<Dictionary<string, object?>> FetchComputers(string? baseDn = null, bool subtree = true)
    {
        var scope = string.IsNullOrEmpty(baseDn) ? null : new AdScope(baseDn, subtree);
        // memberOf mirrors the demo groups' member lists, like a real DC would
        Dictionary<string, HashSet<string>> groups;
        lock (_lock)
            groups = _groups.ToDictionary(kv => _groupNames[kv.Key], kv => kv.Value.Select(m => m.ToLowerInvariant()).ToHashSet());
        var outp = new List<Dictionary<string, object?>>();
        foreach (var c in _computers)
        {
            var dn = (string)c["dn"]!;
            if (scope is not null && !scope.Contains(dn)) continue;
            var d = new Dictionary<string, object?>(c);
            var all = new HashSet<string>((List<string>)c["member_of"]!, StringComparer.Ordinal);
            foreach (var (g, ms) in groups)
                if (ms.Contains(dn.ToLowerInvariant())) all.Add(g);
            d["member_of"] = all.OrderBy(x => x.ToLowerInvariant(), StringComparer.Ordinal).ToList();
            outp.Add(d);
        }
        return outp;
    }

    public List<string> GroupMembers(string groupDn)
    {
        lock (_lock)
        {
            if (!_groups.TryGetValue((groupDn ?? "").ToLowerInvariant(), out var members))
                throw new KeyNotFoundException($"Group not found: {groupDn}  (demo groups: {string.Join(", ", Demo.Groups)})");
            return [.. members];
        }
    }

    public Dictionary<string, Dictionary<string, object?>> FetchUsers(IEnumerable<string> names)
    {
        var outp = new Dictionary<string, Dictionary<string, object?>>();
        foreach (var n in names)
        {
            var key = n.ToLowerInvariant();
            if (!Demo.Display.TryGetValue(key, out var display)) continue;
            var (dept, title) = Demo.UserInfo.GetValueOrDefault(key, ("", ""));
            var sp = display.IndexOf(' ');
            var first = sp < 0 ? display : display[..sp];
            var last = sp < 0 ? "" : display[(sp + 1)..];
            outp[key] = new Dictionary<string, object?>
            {
                ["guid"] = Demo.Md5Guid(key), ["sam"] = key, ["upn"] = $"{key}@contoso.local", ["display_name"] = display,
                ["given_name"] = last, ["surname"] = first, ["mail"] = $"{key}@contoso.local", ["department"] = dept, ["title"] = title,
                ["company"] = "Contoso Kft.", ["phone"] = "+36 1 555 01" + (10 + key.Length % 80).ToString(CultureInfo.InvariantCulture),
                ["mobile"] = null, ["office"] = "Budapest, Váci út 1.", ["manager"] = "Jane Admin", ["description"] = null, ["enabled"] = true,
                ["last_logon"] = Db.UtcNow(), ["created"] = "2019-03-01T08:00:00+00:00", ["password_set"] = "2026-01-10T09:00:00+00:00",
                ["dn"] = $"CN={display},OU=Users,{Demo.Domain}", ["ou"] = "contoso.local/Users",
                ["member_of"] = new List<string> { $"CN=Domain Users,CN=Users,{Demo.Domain}", $"CN=VPN-Users,OU=Groups,{Demo.Domain}" },
            };
        }
        return outp;
    }

    public List<Dictionary<string, object?>> FetchOuUsers(string? baseDn = null, bool subtree = true) =>
        [.. FetchUsers(Demo.Display.Keys).Values.Where(r => string.IsNullOrEmpty(baseDn) || new AdScope(baseDn, subtree).Contains((string)r["dn"]!))];

    // The demo domain has no real privileges; evaluation always "passes" the admin gate.
    public (bool Ok, string Detail) IsAdminAccount(string user) => (true, "demo domain (admin gate not enforced)");

    public Dictionary<string, (bool Ok, string Detail)> OuAdminScope(string user, IEnumerable<string> ouDns) =>
        ouDns.Where(o => !string.IsNullOrEmpty(o)).Distinct().ToDictionary(o => o, _ => (true, "demo domain (admin gate not enforced)"));
}
