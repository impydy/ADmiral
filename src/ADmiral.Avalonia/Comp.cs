using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>Reading the service's rows: serialized once, so every field is read by the (snake_case) name the service
/// gives it.</summary>
internal static class J
{
    // the keys exactly as the service returns them
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = null, DictionaryKeyPolicy = null, NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping, MaxDepth = 128,
    };

    public static JsonNode? Of(object? value) => JsonSerializer.SerializeToNode(value, value?.GetType() ?? typeof(object), Options);
    public static JsonObject Obj(object? value) => Of(value) as JsonObject ?? [];
    public static List<JsonObject> List(object? value) => [.. Rows(Of(value))];
    public static List<JsonObject> Kids(this JsonNode? o, string key) => [.. Rows((o as JsonObject)?[key])];
    public static List<string> Texts(this JsonNode? o, string key) => [.. ((o as JsonObject)?[key] as JsonArray ?? []).Select(Text)];
    public static int Int(this JsonNode? o, string key) => (int)(o.Num(key) ?? 0);
    public static IEnumerable<JsonObject> Rows(JsonNode? n) => (n as JsonArray)?.OfType<JsonObject>() ?? [];

    public static string S(this JsonNode? o, string key) => Text((o as JsonObject)?[key]);

    public static string Text(JsonNode? n) => n switch
    {
        null => "",
        JsonValue v when v.GetValueKind() == JsonValueKind.String => v.GetValue<string>(),
        JsonArray a => string.Join(", ", a.Select(Text)),
        _ => n.ToJsonString(),
    };

    public static double? Num(this JsonNode? o, string key) =>
        double.TryParse(o.S(key), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? d : null;

    public static bool? Bool(this JsonNode? o, string key) => (o as JsonObject)?[key]?.GetValueKind() switch
    {
        JsonValueKind.True => true, JsonValueKind.False => false, _ => null,
    };

    /// <summary>JavaScript's !!value.</summary>
    public static bool Truthy(this JsonNode? o, string key) => o.S(key) is not ("" or "false" or "0");
}

/// <summary>One computer of the list (or the full record of the computer window).</summary>
internal sealed partial class Comp(JsonObject data)
{
    public JsonObject Data { get; } = data;
    public JsonObject? Inv { get; } = data["inventory"] as JsonObject;
    public string Guid { get; } = data.S("guid");
    public string Name { get; } = data.S("name");
    public string Host => S("dns_hostname") is { Length: > 0 } h ? h : Name;
    public bool? Online => Data.Bool("online");
    public bool Enabled => Data.Truthy("enabled");
    public bool AllowScan => Data.Bool("allow_scan") != false;
    public string Ou => S("ou");
    public string ScanState => S("scan_status");
    public List<string> Tags { get; } = [.. (data["tags"] as JsonArray ?? []).Select(J.Text)];
    public List<int> Ports { get; } = [.. (data["open_ports"] as JsonArray ?? []).Select(p => (int)p!)];
    public string Security => (Data["security"] as JsonObject).S("state");

    public string S(string key) => Data.S(key);
    public string I(string key) => Inv.S(key);

    [GeneratedRegex("server", RegexOptions.IgnoreCase)]
    private static partial Regex ServerRe();

    [GeneratedRegex(@"Server (\d{4}(?: R2)?)")]
    private static partial Regex ServerVerRe();

    [GeneratedRegex(@"Windows (\d+(?:\.\d)?)")]
    private static partial Regex WinVerRe();

    public bool IsServer => ServerRe().IsMatch(S("os")) || ServerRe().IsMatch(I("os_caption"));

    public string OsShort
    {
        get
        {
            if (I("os_short") is { Length: > 0 } v) return v;
            var os = S("os");
            if (ServerVerRe().Match(os) is { Success: true } m) return m.Groups[1].Value;
            return WinVerRe().Match(os) is { Success: true } w ? w.Groups[1].Value : os;
        }
    }

    public (string Class, string Text) SecurityState => Security switch
    {
        "current" => ("st-ok", T("sec.current")), "missing" => ("st-bad", T("sec.missing")),
        "pending" => ("st-warn", T("sec.pending")), _ => ("faint", T("sec.unknown")),
    };

    /// <summary>The scan status; <paramref name="phase"/> = what a running job does with this computer right now.</summary>
    public (string Class, string Text) ScanStatus(string? phase) => (phase, ScanState) switch
    {
        ("collect", _) => ("st-run", T("v.collecting")), ("deploy", _) => ("st-run", T("v.deploying")), (not null, _) => ("st-run", T("v.probing")),
        (_, "ok") => ("st-ok", T("v.ok")), (_, "partial") => ("st-warn", T("v.partial")), (_, "failed") => ("st-bad", T("v.failed")),
        (_, "offline") => ("muted", T("v.offline")), _ => ("faint", AllowScan ? T("v.not_scanned") : T("v.disabled")),
    };
}

internal static class Fmt
{
    public static readonly IReadOnlyDictionary<int, string> Ports = new Dictionary<int, string>
    {
        [22] = "SSH", [135] = "RPC", [139] = "NetBIOS", [445] = "SMB", [3389] = "RDP", [5985] = "WinRM", [5986] = "WinRM (HTTPS)",
    };

    public static DateTimeOffset? Parse(string iso) =>
        DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var d) ? d : null;

    public static string Date(string iso) => iso.Length == 0 ? "" : Parse(iso) is not { } d ? iso
        : d.LocalDateTime.ToString(Lang == "hu" ? "yyyy. MM. dd. HH:mm" : "MM/dd/yyyy, hh:mm tt", Culture);

    public static string Day(string iso) => iso.Length == 0 ? "" : Parse(iso) is { } d ? Day(d.LocalDateTime) : iso;
    public static string Day(DateTime d) => d.ToString(Lang == "hu" ? "yyyy. MM. dd." : "MM/dd/yyyy", Culture);
    public static string Number(double v) => v.ToString("#,##0.##", Culture);

    public static string Size(double n) => n >= 1073741824 ? Dec(n / 1073741824, 1) + " GB" : n >= 1048576 ? Dec(n / 1048576, 1) + " MB" : n >= 1024 ? Dec(n / 1024, 0) + " KB" : n + " B";
    public static string Dec(double v, int digits) => v.ToString("F" + digits, CultureInfo.InvariantCulture);

    public static string Uptime(double? sec)
    {
        if (sec is not { } s) return "";
        long d = (long)(s / 86400), h = (long)(s % 86400 / 3600), m = (long)(s % 3600 / 60);
        return d > 0 ? T("u.days_hours", ("d", d), ("h", h)) : h > 0 ? T("u.hours_mins", ("h", h), ("m", m)) : T("u.mins", ("m", m));
    }

    public static string Gb(double? v) => v is null ? "" : v.Value.ToString("#,##0.###", Culture) + " GB";
    public static string YesNo(bool? v) => T(v == true ? "v.yes" : v == false ? "v.no" : "v.unknown");
}
