using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace ADmiral.Core;

/// <summary>Something worth a look on a computer's hardware: <see cref="Level"/> bad (act now) or warn (soon);
/// <see cref="Code"/> names the text (hw.f.&lt;code&gt;), <see cref="Values"/> fill it in.</summary>
public sealed record HardwareFinding([property: JsonPropertyName("level")] string Level, [property: JsonPropertyName("code")] string Code,
                                     [property: JsonPropertyName("values")] IReadOnlyDictionary<string, string> Values);

/// <summary>The hardware health and lifecycle of one computer, worked out from its inventory and the dates entered by hand.</summary>
public sealed record HardwareHealth
{
    /// <summary>purchase (entered by hand) | bios (the BIOS release date: an estimate) | virtual (a virtual machine: its BIOS
    /// date says nothing about its age) | "" (unknown)</summary>
    [JsonPropertyName("age_source")] public string AgeSource { get; init; } = "";
    [JsonPropertyName("since")] public DateOnly? Since { get; init; }
    [JsonPropertyName("age_years")] public double? AgeYears { get; init; }
    [JsonPropertyName("replace")] public bool Replace { get; init; }
    /// <summary>ok | warn | bad | "" (no disk reported)</summary>
    [JsonPropertyName("disks")] public string Disks { get; init; } = "";
    [JsonPropertyName("wear")] public int? Wear { get; init; }
    /// <summary>The weakest battery's full charge as a share of its design capacity.</summary>
    [JsonPropertyName("battery")] public int? Battery { get; init; }
    [JsonPropertyName("warranty_end")] public DateOnly? WarrantyEnd { get; init; }
    /// <summary>ok | soon | expired | "" (not entered)</summary>
    [JsonPropertyName("warranty")] public string Warranty { get; init; } = "";
    [JsonPropertyName("certs_expired")] public int CertsExpired { get; init; }
    [JsonPropertyName("certs_soon")] public int CertsSoon { get; init; }
    [JsonPropertyName("findings")] public List<HardwareFinding> Findings { get; init; } = [];
    /// <summary>ok | warn | bad: the worst finding.</summary>
    [JsonPropertyName("level")] public string Level => Findings.Any(f => f.Level == "bad") ? "bad" : Findings.Count > 0 ? "warn" : "ok";
}

public static partial class Lifecycle
{
    [System.Text.RegularExpressions.GeneratedRegex(@"virtual machine|vmware|virtualbox|\bkvm\b|qemu|\bxen\b|parallels|hyper-v|bochs|nutanix|amazon ec2|google compute",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase)]
    private static partial System.Text.RegularExpressions.Regex VirtualRe();

    /// <summary>Is the computer a virtual machine (by its maker / model)?</summary>
    public static bool IsVirtual(JsonObject? inventory) =>
        VirtualRe().IsMatch($"{S(inventory?["manufacturer"])} {S(inventory?["model"])} {S(inventory?["bios_manufacturer"])}");

    /// <summary>A drive's wear (percent of its rated life used) from which it is worth replacing / urgent.</summary>
    public const int WearWarn = 80, WearBad = 95;

    public static DateOnly? ParseDate(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = text.Trim();
        if (DateOnly.TryParseExact(t.Length >= 10 ? t[..10] : t, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)) return d;
        return Db.ParseIso(t) is { } iso ? DateOnly.FromDateTime(iso.UtcDateTime) : null;
    }

    /// <summary>A date typed by the user: yyyy-MM-dd (also yyyy.MM.dd, yyyy. MM. dd.), empty = none. Throws
    /// <see cref="ArgumentException"/> for anything else or a date far off.</summary>
    public static string? CleanDate(string? text)
    {
        var t = (text ?? "").Trim().TrimEnd('.');
        if (t.Length == 0) return null;
        string[] formats = ["yyyy-MM-dd", "yyyy.MM.dd", "yyyy. MM. dd", "yyyy/MM/dd", "yyyy-M-d", "yyyy.M.d", "yyyy. M. d"];
        if (!DateOnly.TryParseExact(t, formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) || d.Year is < 1980 or > 2100)
            throw new ArgumentException($"'{text}' is not a date (yyyy-MM-dd).");
        return d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    private static string S(JsonNode? n) => n is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : n?.ToJsonString() ?? "";
    private static double? Num(JsonNode? n) => Collector.Number(n) is { } d0 ? d0
        : n is JsonValue s && s.GetValueKind() == JsonValueKind.String && double.TryParse(s.GetValue<string>(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? d : null;
    private static bool Bool(JsonNode? n) => n is JsonValue v && v.GetValueKind() == JsonValueKind.True;

    private static Dictionary<string, string> V(params (string K, object? V)[] values) =>
        values.ToDictionary(x => x.K, x => Convert.ToString(x.V, CultureInfo.InvariantCulture) ?? "");

    /// <summary>Work out the health of one computer. <paramref name="items"/>: its list sections (physical_disks, batteries,
    /// certificates); <paramref name="inventory"/>: its scalar inventory (bios_date).</summary>
    public static HardwareHealth Assess(JsonObject? inventory, IReadOnlyDictionary<string, List<JsonObject>> items, string? purchaseDate,
                                        string? warrantyEnd, LifecycleSettings cfg, DateTimeOffset now)
    {
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var findings = new List<HardwareFinding>();
        List<JsonObject> Rows(string k) => items.TryGetValue(k, out var l) ? l : [];

        // age: the purchase date, or else the BIOS release date (a new machine ships with a BIOS a few months old)
        var purchase = ParseDate(purchaseDate);
        var virtualMachine = IsVirtual(inventory);
        var bios = virtualMachine ? null : ParseDate(S(inventory?["bios_date"]));
        var since = purchase ?? bios;
        double? age = since is { } s0 ? Math.Round((today.DayNumber - s0.DayNumber) / 365.25, 1) : null;
        var replace = age is { } a0 && a0 >= cfg.ReplaceYears;
        if (replace) findings.Add(new("warn", purchase is not null ? "old" : "old_bios", V(("years", age), ("max", cfg.ReplaceYears))));

        // physical disks
        var disks = Rows("physical_disks");
        var diskState = disks.Count == 0 ? "" : "ok";
        int? wear = null;
        foreach (var d in disks)
        {
            var name = S(d["name"]) is { Length: > 0 } n ? n : S(d["serial"]);
            var health = S(d["health"]);
            if (health is "Unhealthy")
            {
                findings.Add(new("bad", "disk_unhealthy", V(("disk", name))));
                diskState = "bad";
            }
            else if (health is "Warning")
            {
                findings.Add(new("warn", "disk_warning", V(("disk", name))));
                if (diskState != "bad") diskState = "warn";
            }
            if (Num(d["wear"]) is { } w && w is >= 0 and <= 100)
            {
                wear = Math.Max(wear ?? 0, (int)w);
                if (w >= WearWarn)
                {
                    var bad = w >= WearBad;
                    findings.Add(new(bad ? "bad" : "warn", "disk_wear", V(("disk", name), ("wear", (int)w))));
                    diskState = bad ? "bad" : diskState == "bad" ? "bad" : "warn";
                }
            }
            if (Num(d["read_errors"]) is { } e && e > 0)
            {
                findings.Add(new("warn", "disk_errors", V(("disk", name), ("n", (long)e))));
                if (diskState == "ok") diskState = "warn";
            }
        }

        // batteries: the full charge against the design capacity
        int? battery = null;
        foreach (var b in Rows("batteries"))
        {
            if (Num(b["design_mwh"]) is not { } design || design <= 0 || Num(b["full_mwh"]) is not { } full || full <= 0) continue;
            var pct = (int)Math.Round(Math.Min(100, full / design * 100));
            battery = Math.Min(battery ?? 100, pct);
        }
        if (battery is { } bp && bp < cfg.BatteryMinPercent) findings.Add(new("warn", "battery", V(("pct", bp), ("min", cfg.BatteryMinPercent))));

        // warranty
        var warranty = ParseDate(warrantyEnd);
        var wstate = "";
        if (warranty is { } we)
        {
            var left = we.DayNumber - today.DayNumber;
            wstate = left < 0 ? "expired" : left <= cfg.WarrantyWarnDays ? "soon" : "ok";
            if (wstate == "expired") findings.Add(new("warn", "warranty_expired", V(("date", we.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)))));
            else if (wstate == "soon") findings.Add(new("warn", "warranty_soon", V(("date", we.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)), ("days", left))));
        }

        // machine certificates with a private key (the computer's own identities), apart from the self-signed Remote
        // Desktop one Windows renews by itself
        int expired = 0, soon = 0;
        foreach (var c in Rows("certificates"))
        {
            if (!Bool(c["private_key"]) || (S(c["store"]) == "Remote Desktop" && Bool(c["self_signed"]))) continue;
            if (Db.ParseIso(S(c["not_after"])) is not { } end) continue;
            var left = (end - now).TotalDays;
            var subject = S(c["subject"]);
            if (left < 0)
            {
                expired++;
                findings.Add(new("bad", "cert_expired", V(("subject", subject), ("date", end.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)))));
            }
            else if (left <= cfg.CertWarnDays)
            {
                soon++;
                findings.Add(new("warn", "cert_soon", V(("subject", subject), ("date", end.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)), ("days", (int)Math.Floor(left)))));
            }
        }

        return new HardwareHealth
        {
            AgeSource = purchase is not null ? "purchase" : bios is not null ? "bios" : virtualMachine ? "virtual" : "", Since = since, AgeYears = age, Replace = replace,
            Disks = diskState, Wear = wear, Battery = battery, WarrantyEnd = warranty, Warranty = wstate, CertsExpired = expired, CertsSoon = soon,
            Findings = findings,
        };
    }
}
