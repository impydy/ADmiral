using System.Globalization;
using System.Text.RegularExpressions;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

internal sealed class ReportCondition
{
    public string Col { get; set; } = "name";
    public string Op { get; set; } = "contains";
    public string Value { get; set; } = "";
    public string Value2 { get; set; } = "";
    public bool Active => !string.IsNullOrWhiteSpace(Value);
}

internal sealed class ReportFilter
{
    public string Match { get; set; } = "all";
    public List<ReportCondition> Conds { get; set; } = [];
}

/// <summary>A column a report can have. <paramref name="Value"/>: the plain text that goes into the file and that the
/// filter compares.</summary>
internal sealed record ReportColumn(string Id, string Category, string LabelKey, Func<Comp, string> Value)
{
    public string Label => T(LabelKey);
}

/// <summary>The report (export) of the listed computers: columns, filter and file content, without any control (port of
/// app.js "report (export) editor").</summary>
internal sealed partial class Report
{
    public static readonly IReadOnlyList<string> DefaultColumns =
        ["name", "online", "os", "os_version", "release", "ip", "user", "manufacturer", "model", "serial", "ou", "last_logon"];

    public static readonly IReadOnlyList<string> Ops =
        ["contains", "not_contains", "equals", "starts_with", "ends_with", "ver_between", "ver_gt", "ver_lt", "ver_ge"];

    public IReadOnlyList<ReportColumn> Columns { get; }

    public Report(AppState state)
    {
        var collections = new Dictionary<string, List<string>>();          // computer -> the names of its collections
        foreach (var f in state.Fleets)
            foreach (var g in (f["guids"] as System.Text.Json.Nodes.JsonArray ?? []).Select(J.Text))
                (collections.TryGetValue(g, out var l) ? l : collections[g] = []).Add(f.S("name"));

        var cols = new List<ReportColumn>();
        void Cat(string category, params (string Id, string Label, Func<Comp, string> Value)[] items) =>
            cols.AddRange(items.Select(i => new ReportColumn(i.Id, category, i.Label, i.Value)));
        static Func<Comp, string> Inv(string key) => c => c.I(key);
        static Func<Comp, string> Date(string key) => c => Fmt.Date(c.I(key));
        static string Flag(bool? v) => v is null ? "" : Fmt.YesNo(v);
        static Func<Comp, string> InvFlag(string key) => c => c.I(key).Length == 0 ? "" : Flag(c.Inv.Truthy(key));
        static Func<Comp, string> Sec(string key) => c => c.Data["security"].S(key);

        Cat("cw.general", ("name", "col.name", c => c.Name), ("dns_hostname", "f.host", c => c.S("dns_hostname")), ("description", "col.description", c => c.S("description")),
            ("online", "col.online", c => Flag(c.Online)), ("uptime", "col.uptime", c => Fmt.Uptime(c.Data.Num("uptime_s"))), ("last_boot", "f.boot", Date("last_boot")),
            ("user", "col.user", Inv("logged_on_user")), ("user_display_name", "f.display_name", Inv("user_display_name")),
            ("ip", "col.ip", c => c.I("ip_address") is { Length: > 0 } ip ? ip : c.S("ip")), ("mac", "f.mac", Inv("mac_address")), ("time_zone", "f.tz", Inv("time_zone")),
            ("added", "f.added", c => Fmt.Date(c.S("added"))), ("tags", "col.tags", c => string.Join(", ", c.Tags)),
            ("collections", "cw.cat.collections", c => string.Join(", ", collections.GetValueOrDefault(c.Guid) ?? [])));
        Cat("cw.os", ("os", "col.os", c => c.OsShort), ("os_name", "rp.os_name", c => c.I("os_caption") is { Length: > 0 } v ? v : c.S("os")),
            ("os_version", "col.os_version", c => c.I("os_version") is { Length: > 0 } v ? v : BuildRe().Replace(c.S("os_version"), ".$1")),
            ("release", "col.release", Inv("os_display_version")), ("os_build", "rp.os_build", Inv("os_build")), ("os_installed", "rp.os_installed", Date("os_installed")),
            ("os_architecture", "f.arch", Inv("os_architecture")), ("powershell_version", "f.ps", Inv("powershell_version")), ("ie_version", "f.ie", Inv("ie_version")),
            ("smb1_server", "f.smb1s", InvFlag("smb1_server")), ("smb1_client", "f.smb1c", InvFlag("smb1_client")), ("reboot", "col.reboot", InvFlag("pending_reboot")));
        Cat("cw.ad", ("ou", "col.ou", c => string.Join('/', c.Ou.Split('/').Skip(1))), ("domain", "f.domain", c => c.I("domain") is { Length: > 0 } d ? d : c.Ou.Split('/')[0]),
            ("location", "col.location", c => c.S("location")), ("last_logon", "col.last_logon", c => Fmt.Date(c.S("last_logon"))), ("created", "f.created", c => Fmt.Date(c.S("created"))),
            ("enabled", "f.account", c => T(c.Enabled ? "v.enabled" : "v.disabled")), ("dn", "f.dn", c => c.S("dn")));
        Cat("cw.system", ("manufacturer", "col.manufacturer", Inv("manufacturer")), ("model", "col.model", Inv("model")), ("serial", "col.serial", Inv("serial")),
            ("chassis", "col.chassis", Inv("chassis")), ("memory", "col.memory", c => Fmt.Gb(c.Inv.Num("memory_gb"))), ("cfree", "col.cfree", c => Fmt.Gb(c.Inv.Num("c_free_gb"))),
            ("cpu", "f.cpu", Inv("cpu")), ("cpu_cores", "rp.cpu_cores", Inv("cpu_cores")), ("bios_version", "f.bios_version", Inv("bios_version")),
            ("bios_manufacturer", "f.bios_manufacturer", Inv("bios_manufacturer")), ("asset", "f.asset", Inv("bios_asset_tag")), ("sku", "f.sku", Inv("sku")));
        Cat("cw.updates", ("security", "col.security", c => c.SecurityState.Text), ("sec_installed", "sec.installed", Sec("installed")), ("sec_latest", "sec.latest", Sec("latest")));
        Cat("cw.scanning", ("scan_status", "col.scan_status", c => c.ScanStatus(state.Phase(c)).Text), ("scanned", "col.scanned", c => c.ScanState == "failed" ? "" : Fmt.Date(c.S("collected_at"))),
            ("collect_error", "f.error", c => c.S("collect_error")), ("allow_scan", "f.allow_scan", c => Flag(c.AllowScan)));
        Columns = cols;
    }

    [GeneratedRegex(@" \(([0-9]+)\)")]
    private static partial Regex BuildRe();

    [GeneratedRegex("[0-9]+")]
    private static partial Regex NumberRe();

    [GeneratedRegex(@"[^\p{L}\p{N}_-]")]
    private static partial Regex UnsafeRe();

    public ReportColumn? Column(string id) => Columns.FirstOrDefault(c => c.Id == id);

    /// <summary>"10.0.19045.3803" / "v1.2-beta" as [10, 0, 19045, 3803] / [1, 2]; null when there is no number at all.</summary>
    internal static double[]? VersionParts(string v)
    {
        var parts = NumberRe().Matches(v).Select(m => double.Parse(m.ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture)).ToArray();
        return parts.Length == 0 ? null : parts;
    }

    internal static int CompareVersions(double[] a, double[] b)
    {
        for (var i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            double x = i < a.Length ? a[i] : 0, y = i < b.Length ? b[i] : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    /// <summary>Does the computer satisfy the condition? Text matching ignores case.</summary>
    public bool Matches(Comp c, ReportCondition f)
    {
        if (Column(f.Col) is not { } col) return true;
        string v = col.Value(c).ToLowerInvariant(), q = f.Value.Trim().ToLowerInvariant();
        switch (f.Op)
        {
            case "contains": return v.Contains(q, StringComparison.Ordinal);
            case "not_contains": return !v.Contains(q, StringComparison.Ordinal);
            case "equals": return v == q;
            case "starts_with": return v.StartsWith(q, StringComparison.Ordinal);
            case "ends_with": return v.EndsWith(q, StringComparison.Ordinal);
        }
        if (VersionParts(v) is not { } have || VersionParts(q) is not { } a) return false;
        return f.Op switch
        {
            "ver_gt" => CompareVersions(have, a) > 0,
            "ver_lt" => CompareVersions(have, a) < 0,
            "ver_ge" => CompareVersions(have, a) >= 0,
            "ver_between" => VersionParts(f.Value2) is { } b && CompareVersions(have, a) >= 0 && CompareVersions(have, b) <= 0,
            _ => true,
        };
    }

    /// <summary>The computers the filter leaves; a condition without a value does not filter.</summary>
    public List<Comp> Filtered(IEnumerable<Comp> rows, ReportFilter filter)
    {
        var conds = filter.Conds.Where(f => f.Active).ToList();
        if (conds.Count == 0) return [.. rows];
        return [.. rows.Where(c => filter.Match == "any" ? conds.Exists(f => Matches(c, f)) : conds.TrueForAll(f => Matches(c, f)))];
    }

    /// <summary>A quoted CSV field. A leading = + - @ would be a formula in Excel: an apostrophe goes before it.</summary>
    internal static string CsvField(string v)
    {
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v;
        return "\"" + v.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    /// <summary>The report as CSV for Excel: BOM, semicolons, CRLF.</summary>
    public string Csv(IEnumerable<Comp> rows, IEnumerable<string> columns)
    {
        var use = columns.Select(Column).OfType<ReportColumn>().ToList();
        var lines = rows.Select(c => string.Join(';', use.Select(col => CsvField(col.Value(c))))).Prepend(string.Join(';', use.Select(c => CsvField(c.Label))));
        return "﻿" + string.Join("\r\n", lines) + "\r\n";
    }

    public static string Names(IEnumerable<Comp> rows) => string.Join("\r\n", rows.Select(c => c.Host)) + "\r\n";

    public static string FileStem(string name) => UnsafeRe().Replace(name, "_");
}
