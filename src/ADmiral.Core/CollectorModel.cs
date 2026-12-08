using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace ADmiral.Core;

/// <summary>Pure data normalisation of collected inventory that the store needs (ported from admiral/collector.py):
/// cleaning the logon history. The collection itself (scripts, WinRM, SMB) lives elsewhere.</summary>
public static partial class CollectorModel
{
    /// <summary>Logon types kept in the history (event 4624 LogonType).</summary>
    public static readonly IReadOnlyDictionary<int, string> LogonTypes = new Dictionary<int, string>
    {
        [2] = "interactive", [7] = "unlock", [10] = "remote", [11] = "cached",
    };

    /// <summary>The session events kept beside the logons (<c>event</c> field; a row without one is a logon): logoff
    /// (4647 / 4634 / LocalSessionManager 23), workstation locked (4800), Remote Desktop session disconnected (24) and
    /// reconnected (25).</summary>
    public static readonly IReadOnlySet<string> SessionEvents = new HashSet<string>(StringComparer.Ordinal)
        { "logoff", "lock", "disconnect", "reconnect" };

    /// <summary>Session events of one user of the same kind this close to each other are one event (one logoff is
    /// written as 4647, 4634 for each of the user's two tokens and LocalSessionManager 23).</summary>
    public static readonly TimeSpan SameEventWindow = TimeSpan.FromSeconds(10);

    public const int MaxLogons = 1000;

    /// <summary>A logon (not a session event: <see cref="SessionEvents"/>)?</summary>
    public static bool IsLogon(JsonObject e) => string.IsNullOrEmpty(Str(e["event"])) || Str(e["event"]) == "logon";

    private static readonly HashSet<string> SystemUsers =
        ["system", "local service", "network service", "anonymous logon", "guest", "defaultaccount", "wdagutilityaccount"];

    private static readonly HashSet<string> SystemDomains =
        ["nt authority", "nt service", "window manager", "font driver host", "iis apppool"];

    [GeneratedRegex(@"^(dwm|umfd)-\d+\z", RegexOptions.IgnoreCase)]
    private static partial Regex VirtualAccount();

    /// <summary>True for a person's account; false for machine ($), service and virtual system accounts
    /// (SYSTEM, DWM-1, UMFD-0, LOCAL SERVICE, ANONYMOUS LOGON, ...).</summary>
    public static bool RealUser(string? domain, string? user)
    {
        var u = (user ?? "").Trim();
        var d = (domain ?? "").Trim().ToLowerInvariant();
        if (u.Length == 0 || u.EndsWith('$') || SystemUsers.Contains(u.ToLowerInvariant()) || SystemDomains.Contains(d))
            return false;
        return !VirtualAccount().IsMatch(u);
    }

    /// <summary>Is <paramref name="domain"/> the account database of the computer itself (a local account)? Only known
    /// with the computer's name; without it nothing counts as local.</summary>
    public static bool IsLocalDomain(string? domain, string? computerName)
    {
        if (string.IsNullOrWhiteSpace(computerName)) return false;
        var d = (domain ?? "").Trim();
        return d == "." || string.Equals(d, computerName.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The account-database names that mean "a local account of this computer" in a logon event: ".", the
    /// computer's name (also cut to the 15-character NetBIOS name, and the first label of its DNS name), the domain of
    /// its collected local accounts (Win32_UserAccount: the real COMPUTERNAME, even when the AD name differs), every
    /// other known computer's name (a renamed or cloned computer's older events) and "MicrosoftAccount" (a Microsoft
    /// account signed in to Windows is a local account of that computer).</summary>
    public static HashSet<string> LocalDomains(IEnumerable<string?> computerNames, IEnumerable<string?>? accountDomains = null)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".", "MicrosoftAccount" };
        void Add(string? n)
        {
            var v = (n ?? "").Trim();
            if (v.Length == 0) return;
            var dot = v.IndexOf('.', StringComparison.Ordinal);
            if (dot > 0) v = v[..dot];
            set.Add(v);
            if (v.Length > 15) set.Add(v[..15]);
        }
        foreach (var n in computerNames) Add(n);
        foreach (var d in accountDomains ?? []) Add(d);
        return set;
    }

    /// <summary>The domains of the local accounts in a collected <c>user_accounts</c> list (rows with type "local").</summary>
    public static IEnumerable<string?> LocalAccountDomains(IEnumerable<JsonNode?>? accounts) =>
        (accounts ?? []).OfType<JsonObject>().Where(a => Str(a["type"]) == "local").Select(a => Str(a["domain"]));

    /// <summary>Is the logon event <paramref name="e"/> ({domain, ...}) one of a local account?</summary>
    public static bool IsLocalLogon(JsonObject e, ISet<string> localDomains) =>
        localDomains.Contains((Str(e["domain"]) ?? "").Trim());

    /// <summary>"COMPUTER\\user" / ".\\user" of that computer's own (local) account?</summary>
    public static bool IsLocalAccountName(string? account, string? computerName)
    {
        var a = (account ?? "").Trim();
        var i = a.IndexOf('\\', StringComparison.Ordinal);
        return i > 0 && IsLocalDomain(a[..i], computerName);
    }

    /// <summary>Keep real users' interactive logons and session events, newest first, without duplicates, at most
    /// <see cref="MaxLogons"/>. A logon is <c>{time, user, domain, type, ip}</c>; a session event is
    /// <c>{time, user, domain, event, ip}</c> without a logon type (so older versions, which require one, drop it instead
    /// of taking it for a logon). With <paramref name="computerName"/>, the logons of that
    /// computer's local accounts (domain = the computer name, or ".") are dropped too.</summary>
    public static List<JsonObject> CleanLogons(IEnumerable<JsonNode?>? rows, string? computerName = null) =>
        CleanLogons(rows, string.IsNullOrWhiteSpace(computerName) ? null : LocalDomains([computerName]));

    /// <summary><see cref="CleanLogons(IEnumerable{JsonNode?}?, string?)"/> with the local domains given
    /// (<see cref="LocalDomains"/>); null drops no account as local.</summary>
    public static List<JsonObject> CleanLogons(IEnumerable<JsonNode?>? rows, ISet<string>? localDomains)
    {
        var seen = new HashSet<(string, string, string, int, string)>();
        var outList = new List<JsonObject>();
        foreach (var node in rows ?? [])
        {
            if (node is not JsonObject r) continue;
            var user = Str(r["user"]);
            var domain = Str(r["domain"]);
            if (!RealUser(domain, user) || (localDomains is not null && localDomains.Contains((domain ?? "").Trim()))) continue;
            var ev = (Str(r["event"]) ?? "").Trim().ToLowerInvariant();
            if (ev == "logon") ev = "";
            var typ = 0;
            if (ev.Length == 0)
            {
                if (Int(r["type"]) is not { } t || !LogonTypes.ContainsKey(t)) continue;
                typ = t;
            }
            else if (!SessionEvents.Contains(ev)) continue;
            var time = Str(r["time"]);
            if (string.IsNullOrEmpty(time)) continue;
            var ip = (Str(r["ip"]) ?? "").Trim();
            var rec = new JsonObject { ["time"] = time, ["user"] = user!.Trim(), ["domain"] = (domain ?? "").Trim() };
            if (ev.Length == 0) rec["type"] = typ;
            else rec["event"] = ev;
            rec["ip"] = ip is "-" or "::1" or "127.0.0.1" ? "" : ip;
            var key = (time, user.Trim().ToLowerInvariant(), (domain ?? "").Trim().ToLowerInvariant(), typ, ev);
            if (seen.Add(key)) outList.Add(rec);
        }
        // newest first (ISO timestamps sort as text); OrderByDescending is stable like Python's sort
        var sorted = outList.OrderByDescending(x => (string)x["time"]!, StringComparer.Ordinal);
        // one session event written several times (see SameEventWindow): the newest copy stays
        var lastKept = new Dictionary<(string, string, string), DateTimeOffset>();
        var result = new List<JsonObject>();
        foreach (var e in sorted)
        {
            if (result.Count == MaxLogons) break;
            if (Str(e["event"]) is { } ev && ParseTime(Str(e["time"])) is { } t)
            {
                var k = (Str(e["user"])!.ToLowerInvariant(), Str(e["domain"])!.ToLowerInvariant(), ev);
                if (lastKept.TryGetValue(k, out var kept) && kept - t <= SameEventWindow) continue;
                lastKept[k] = t;
            }
            result.Add(e);
        }
        return result;
    }

    private static DateTimeOffset? ParseTime(string? s) =>
        DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;

    private static string? Str(JsonNode? n) => n switch
    {
        null => null,
        JsonValue v when v.GetValueKind() == JsonValueKind.String => v.GetValue<string>(),
        JsonValue v when v.GetValueKind() is JsonValueKind.True or JsonValueKind.False => v.GetValue<bool>() ? "True" : "False",
        _ => n.ToJsonString(),
    };

    private static int? Int(JsonNode? n)
    {
        if (n is not JsonValue v) return null;
        switch (v.GetValueKind())
        {
            case JsonValueKind.Number:
                return double.TryParse(v.ToJsonString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d)
                       && d is >= int.MinValue and <= int.MaxValue ? (int)Math.Truncate(d) : null;
            case JsonValueKind.String:
                return int.TryParse(v.GetValue<string>().Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var p) ? p : null;
            case JsonValueKind.True:
                return 1;
            case JsonValueKind.False:
                return 0;
            default:
                return null;
        }
    }
}
