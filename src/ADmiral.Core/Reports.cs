using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Core;

/// <summary>A report that is sent by e-mail on a schedule.</summary>
public sealed record ReportSchedule
{
    [JsonPropertyName("id")] public long Id { get; init; }
    [JsonPropertyName("name")] public string Name { get; init; } = "";
    /// <summary>computers | hardware | software | vulns | deployments</summary>
    [JsonPropertyName("report")] public string Report { get; init; } = "computers";
    /// <summary>xlsx | pdf</summary>
    [JsonPropertyName("format")] public string Format { get; init; } = "xlsx";
    [JsonPropertyName("recipients")] public List<string> Recipients { get; init; } = [];
    /// <summary>daily | weekly | monthly</summary>
    [JsonPropertyName("repeat")] public string Repeat { get; init; } = "weekly";
    /// <summary>weekly: bit 0 = Monday ... bit 6 = Sunday; monthly: the day of the month (the last day in shorter months).</summary>
    [JsonPropertyName("days")] public int Days { get; init; } = 1;
    [JsonPropertyName("start_time")] public TimeOnly StartTime { get; init; } = new(7, 0);
    [JsonPropertyName("enabled")] public bool Enabled { get; init; } = true;
    /// <summary>UTC: when it is sent next.</summary>
    [JsonPropertyName("next_run")] public DateTimeOffset? NextRun { get; init; }
    [JsonPropertyName("last_run")] public DateTimeOffset? LastRun { get; init; }
    /// <summary>Why the last sending failed (null: it went out).</summary>
    [JsonPropertyName("last_error")] public string? LastError { get; init; }
}

/// <summary>A report's content: a title and a table of texts.</summary>
public sealed record ReportTable(string Title, IReadOnlyList<string> Header, IReadOnlyList<IReadOnlyList<string>> Rows);

/// <summary>The reports, their files and the checks of a report schedule.</summary>
public static class Reports
{
    public static readonly IReadOnlyList<string> Kinds = ["computers", "hardware", "software", "vulns", "deployments"];
    public static readonly IReadOnlyList<string> Formats = ["xlsx", "pdf"];
    public static readonly IReadOnlyList<string> Repeats = ["daily", "weekly", "monthly"];
    public const int MaxRecipients = 20;

    /// <summary>A sent report is late by at most this much (ADmiral was not running at the time): later it waits for the next time.</summary>
    public const int LateMinutes = 12 * 60;

    /// <summary>Renders a PDF (title, sub lines, header, rows). Set by the window program, which has the drawing library;
    /// without it a PDF report cannot be made.</summary>
    public static Func<string, IReadOnlyList<string>, IReadOnlyList<string>, IReadOnlyList<IReadOnlyList<string>>, byte[]>? PdfRenderer { get; set; }

    public static bool ValidAddress(string? s)
    {
        if (string.IsNullOrWhiteSpace(s) || s.Length > 254 || s.Any(c => char.IsControl(c) || c is ',' or ';' or '<' or '>' or '"')) return false;
        try { return new MailAddress(s).Address == s.Trim() && s.Contains('@', StringComparison.Ordinal); }
        catch (FormatException) { return false; }
    }

    /// <summary>"a@x.hu; b@x.hu, c@x.hu" -> the addresses (each checked; throws <see cref="ArgumentException"/>).</summary>
    public static List<string> ParseRecipients(string text)
    {
        var list = text.Split([',', ';', '\n', '\r', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var a in list)
            if (!ValidAddress(a)) throw new ArgumentException(I18n.T("err.rep_address", ("address", a)));
        return list;
    }

    /// <summary>The timing as a deployment schedule (the same calendar rules), with a <see cref="LateMinutes"/> window.</summary>
    internal static DeploySchedule Timing(ReportSchedule s) => new()
    {
        Repeat = s.Repeat, Days = s.Days, StartDate = DateOnly.MinValue, StartTime = s.StartTime, WindowMinutes = LateMinutes, Enabled = s.Enabled, NextRun = s.NextRun,
    };

    public static DateTimeOffset? NextRunUtc(ReportSchedule s, DateTimeOffset nowUtc, TimeZoneInfo? zone = null) =>
        Schedules.NextRunUtc(Timing(s), nowUtc, includeOpen: false, zone);

    /// <summary>Check the fields (throws <see cref="ArgumentException"/>); returns it cleaned up.</summary>
    public static ReportSchedule Validate(ReportSchedule s)
    {
        var name = (s.Name ?? "").Trim();
        if (name.Length is 0 or > Schedules.MaxNameChars || name.Any(char.IsControl)) throw new ArgumentException($"The name must be 1-{Schedules.MaxNameChars} characters.");
        if (!Kinds.Contains(s.Report)) throw new ArgumentException($"Unknown report: {s.Report}");
        if (!Formats.Contains(s.Format)) throw new ArgumentException($"Unknown format: {s.Format}");
        if (!Repeats.Contains(s.Repeat)) throw new ArgumentException($"Unknown repeat: {s.Repeat}");
        if (s.Repeat == "weekly" && (s.Days & 0x7F) == 0) throw new ArgumentException("Choose at least one weekday.");
        if (s.Repeat == "monthly" && s.Days is < 1 or > 31) throw new ArgumentException("The day of the month must be 1-31.");
        var to = s.Recipients.Select(r => r.Trim()).Where(r => r.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (to.Count == 0) throw new ArgumentException(I18n.T("err.rep_no_recipient"));
        if (to.Count > MaxRecipients) throw new ArgumentException(I18n.T("err.rep_too_many", ("n", MaxRecipients)));
        foreach (var a in to)
            if (!ValidAddress(a)) throw new ArgumentException(I18n.T("err.rep_address", ("address", a)));
        return s with { Name = name, Recipients = to, Days = s.Repeat == "weekly" ? s.Days & 0x7F : s.Repeat == "monthly" ? s.Days : 0 };
    }

    /// <summary>"weekly · Mon, Fri 07:00" in the log language.</summary>
    public static string Describe(ReportSchedule s)
    {
        var at = s.StartTime.ToString("HH:mm", CultureInfo.InvariantCulture);
        var days = string.Join(", ", Enumerable.Range(0, 7).Where(i => (s.Days & (1 << i)) != 0).Select(i => I18n.T("rep.day" + i)));
        return s.Repeat switch
        {
            "daily" => I18n.T("rep.when_daily", ("at", at)),
            "weekly" => I18n.T("rep.when_weekly", ("days", days), ("at", at)),
            _ => I18n.T("rep.when_monthly", ("day", s.Days), ("at", at)),
        };
    }

    /// <summary>The file of a report: its bytes and the file name.</summary>
    public static (byte[] Bytes, string FileName, string ContentType) File(ReportTable t, string format, DateTimeOffset now)
    {
        // a plain ASCII name: some mail programs garble accented attachment names
        var plain = string.Concat(t.Title.Normalize(System.Text.NormalizationForm.FormD)
            .Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)
            .Select(c => char.IsAsciiLetterOrDigit(c) ? c : '-')).Trim('-');
        while (plain.Contains("--", StringComparison.Ordinal)) plain = plain.Replace("--", "-", StringComparison.Ordinal);
        var stem = $"ADmiral-{plain}-{Schedules.ToLocal(now):yyyy-MM-dd}";
        if (format == "pdf")
        {
            var render = PdfRenderer ?? throw new InvalidOperationException(I18n.T("err.rep_no_pdf"));
            var printed = I18n.T("rep.made", ("at", Schedules.ToLocal(now).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)), ("n", t.Rows.Count));
            return (render(t.Title, [printed], t.Header, t.Rows), stem + ".pdf", "application/pdf");
        }
        return (Exporters.XlsxBytes(t.Header, t.Rows.Select(r => (IReadOnlyList<object?>)[.. r])),
                stem + ".xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
    }
}

/// <summary>Report schedules, the reports' content and sending them by e-mail.</summary>
public sealed partial class AdmiralService
{
    /// <summary>Sends a mail (tests put a fake here); the default goes through <see cref="Settings"/>.Mail.</summary>
    internal Action<MailSettings, MailMessage>? MailSender { get; set; }

    private static string Yes(object? v) => v is true ? I18n.T("rep.yes") : v is false ? I18n.T("rep.no") : "";

    private static string Day(object? iso) => Db.ParseIso(iso as string) is { } d ? Schedules.ToLocal(d).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "";

    /// <summary>The content of a report (the same data as the pages, in the log language).</summary>
    public ReportTable BuildReport(string kind)
    {
        string H(string col) => I18n.T("rep.col." + col);
        string Title() => I18n.T("rep." + kind);
        switch (kind)
        {
            case "computers":
            {
                var rows = Store.Computers(Settings.StaleDays).Select(c =>
                {
                    var inv = c["inventory"] as JsonObject;
                    string I(string k) => Str(inv?[k]);
                    return (IReadOnlyList<string>)[Str(c["name"]), Yes(c["online"]), Str(c["os"]), I("os_display_version"), Str(c["ip"]), I("logged_on_user"),
                        I("manufacturer"), I("model"), I("serial"), Str(c["ou"]), Day(c["last_logon"]), Day(c["collected_at"])];
                }).OrderBy(r => r[0], StringComparer.CurrentCultureIgnoreCase).ToList();
                return new(Title(), [H("name"), H("online"), H("os"), H("release"), H("ip"), H("user"), H("manufacturer"), H("model"), H("serial"), H("ou"), H("last_logon"), H("collected")], rows);
            }
            case "hardware":
            {
                var rows = HardwareReport().Select(r =>
                {
                    var h = (HardwareHealth)r["hardware"]!;
                    return (IReadOnlyList<string>)[Str(r["name"]), Str(r["manufacturer"]), Str(r["model"]), Str(r["serial"]),
                        h.AgeYears is { } y ? y.ToString("0.0", CultureInfo.InvariantCulture) : "", Yes(h.Replace), I18n.T("rep.level." + (h.Level is { Length: > 0 } l ? l : "ok")),
                        string.Join(", ", h.Findings.Select(f => f.Code)), Str(r["purchase_date"]), Str(r["warranty_end"])];
                }).OrderBy(r => r[6] == I18n.T("rep.level.ok") ? 1 : 0).ThenBy(r => r[0], StringComparer.CurrentCultureIgnoreCase).ToList();
                return new(Title(), [H("name"), H("manufacturer"), H("model"), H("serial"), H("age"), H("replace"), H("state"), H("findings"), H("purchase"), H("warranty")], rows);
            }
            case "software":
            {
                var rows = SoftwareList().OrderByDescending(s => s.Devices).ThenBy(s => s.Name, StringComparer.CurrentCultureIgnoreCase)
                    .Select(s => (IReadOnlyList<string>)[s.Name, s.Publisher, s.Devices.ToString(CultureInfo.InvariantCulture),
                        string.Join(", ", s.Versions.Take(10).Select(v => $"{v.Version} ({v.Devices})"))]).ToList();
                return new(Title(), [H("name"), H("publisher"), H("devices"), H("versions")], rows);
            }
            case "vulns":
            {
                var items = (Vulnerabilities()["items"] as List<Row> ?? []).Where(r => r["hidden"] is false);
                var rows = items.Select(r => (IReadOnlyList<string>)[Str(r["cve"]), Str(r["software"]), Str(r["severity"]),
                    r["score"] is double d ? d.ToString("0.0", CultureInfo.InvariantCulture) : "", Yes(r["kev"]), Str(r["devices"]), Str(r["published"])]).ToList();
                return new(Title(), [H("cve"), H("software"), H("severity"), H("score"), H("kev"), H("devices"), H("published")], rows);
            }
            case "deployments":
            {
                var since = DateTimeOffset.UtcNow.AddDays(-31);
                var rows = Store.Deployments(2000).Where(d => Db.ParseIso(d["created"] as string) is { } c && c >= since)
                    .Select(d => (IReadOnlyList<string>)[Str(d["id"]), Day(d["created"]), Str(d["package_name"]) is { Length: > 0 } n ? n : Str(d["package_id"]), Str(d["version"]),
                        Str(d["kind"]), Str(d["status"]), Str(d["total"]), Str(d["ok"]), Str(d["reboot"]), Str(d["current"]), Str(d["failed"]), Str(d["unreachable"])]).ToList();
                return new(Title(), [H("id"), H("created"), H("package"), H("version"), H("kind"), H("status"), H("total"), H("ok"), H("reboot"), H("current"), H("failed"), H("unreachable")], rows);
            }
            default: throw new ArgumentException($"Unknown report: {kind}");
        }
    }

    // ------------------------------------------------------------------ mail
    /// <summary>Send a mail through the configured server (throws when it cannot).</summary>
    private void SendMail(string subject, string body, IReadOnlyList<string> to, (byte[] Bytes, string Name, string Type)? file)
    {
        var m = Settings.Mail;
        if (m.Host.Length == 0) throw new InvalidOperationException(I18n.T("err.mail_none"));
        using var msg = new MailMessage { From = new MailAddress(m.From, "ADmiral"), Subject = subject, Body = body, IsBodyHtml = false };
        foreach (var a in to) msg.To.Add(a);
        MemoryStream? data = null;
        try
        {
            if (file is { } f)
            {
                data = new MemoryStream(f.Bytes, writable: false);
                msg.Attachments.Add(new Attachment(data, f.Name, f.Type));
            }
            if (MailSender is { } fake)
            {
                fake(m, msg);
                return;
            }
            // STARTTLS with the system's certificate check; a server that does not offer it fails (no silent fall back to clear text)
            using var smtp = new SmtpClient(m.Host, m.Port) { EnableSsl = m.Security == "starttls", Timeout = 60_000, DeliveryMethod = SmtpDeliveryMethod.Network };
            smtp.UseDefaultCredentials = false;
            if (m.User.Length > 0) smtp.Credentials = new NetworkCredential(m.User, m.Password);
            smtp.Send(msg);
        }
        finally
        {
            data?.Dispose();
        }
    }

    /// <summary>Send a test mail to <paramref name="to"/>: {ok, message}.</summary>
    public Row TestMail(string to)
    {
        try
        {
            var list = Reports.ParseRecipients(to);
            if (list.Count == 0) throw new ArgumentException(I18n.T("err.rep_no_recipient"));
            SendMail(I18n.T("rep.test_subject"), I18n.T("rep.test_body"), list, null);
            return new Row { ["ok"] = true, ["message"] = I18n.T("rep.test_ok", ("to", string.Join(", ", list))) };
        }
        catch (Exception exc) when (exc is SmtpException or InvalidOperationException or ArgumentException or FormatException or IOException)
        {
            return new Row { ["ok"] = false, ["message"] = exc.InnerException is { } inner ? $"{exc.Message} ({inner.Message})" : exc.Message };
        }
    }

    /// <summary>Build a report, make its file and mail it to the recipients.</summary>
    private void SendReport(ReportSchedule s, DateTimeOffset now)
    {
        var table = BuildReport(s.Report);
        var file = Reports.File(table, s.Format, now);
        var body = I18n.T("rep.body", ("name", s.Name), ("report", table.Title), ("n", table.Rows.Count), ("when", Reports.Describe(s)));
        SendMail($"ADmiral – {s.Name}", body, s.Recipients, (file.Bytes, file.FileName, file.ContentType));
    }

    // ------------------------------------------------------------------ schedules
    /// <summary>The clock of the report schedules (tests set it).</summary>
    internal Func<DateTimeOffset> ReportClock { get; set; } = () => DateTimeOffset.UtcNow;

    public List<ReportSchedule> ReportScheduleList() => Store.ReportSchedules();

    /// <summary>Create (id 0) or change a report schedule; the next sending is worked out from now. Returns it as saved.</summary>
    public ReportSchedule SaveReportSchedule(ReportSchedule s)
    {
        s = Reports.Validate(s);
        if (s.Format == "pdf" && Reports.PdfRenderer is null) throw new ArgumentException(I18n.T("err.rep_no_pdf"));
        if (s.Id != 0 && Store.ReportSchedule(s.Id) is null) throw new ArgumentException(I18n.T("err.sched_not_found"));
        s = s with { NextRun = s.Enabled ? Reports.NextRunUtc(s, ReportClock()) : null };
        var id = Store.SaveReportSchedule(s);
        Store.Log(s.Id == 0 ? "report_schedule_add" : "report_schedule_change", $"{s.Name}: {s.Report} {s.Format} → {string.Join(", ", s.Recipients)}");
        return Store.ReportSchedule(id)!;
    }

    public void DeleteReportSchedule(long id)
    {
        if (Store.ReportSchedule(id) is not { } s) throw new ArgumentException(I18n.T("err.sched_not_found"));
        Store.DeleteReportSchedule(id);
        Store.Log("report_schedule_delete", s.Name);
    }

    public ReportSchedule SetReportEnabled(long id, bool on)
    {
        if (Store.ReportSchedule(id) is not { } s) throw new ArgumentException(I18n.T("err.sched_not_found"));
        return SaveReportSchedule(s with { Enabled = on });
    }

    /// <summary>Send a report now (the next scheduled time stays). Returns null when sent, else why not.</summary>
    public string? SendReportNow(long id)
    {
        if (Store.ReportSchedule(id) is not { } s) throw new ArgumentException(I18n.T("err.sched_not_found"));
        var error = TrySend(s, ReportClock());
        Store.ReportResult(id, error);
        return error;
    }

    private string? TrySend(ReportSchedule s, DateTimeOffset now)
    {
        try
        {
            SendReport(s, now);
            Store.Log("report_sent", $"{s.Name} → {string.Join(", ", s.Recipients)}");
            return null;
        }
        catch (Exception exc) when (exc is not (OutOfMemoryException or ObjectDisposedException))
        {
            var why = exc.InnerException is { } inner ? $"{exc.Message} ({inner.Message})" : exc.Message;
            Log.Logger.LogWarning("Report '{Name}' not sent: {Error}", s.Name, why);
            return why;
        }
    }

    /// <summary>Send the reports that are due (each once, even with several ADmirals on the same data). A report more than
    /// <see cref="Reports.LateMinutes"/> late is skipped and waits for its next time. Returns the ids sent or tried.</summary>
    public List<long> RunDueReports(DateTimeOffset? now = null)
    {
        var at = now ?? ReportClock();
        var done = new List<long>();
        foreach (var s in Store.ReportSchedules())
        {
            var state = Schedules.State(Reports.Timing(s), at);
            if (state == Schedules.Due.No) continue;
            var next = Reports.NextRunUtc(s, at);
            if (!Store.ClaimReport(s.Id, s.NextRun!.Value, next, at)) continue;
            if (state == Schedules.Due.Missed)
            {
                Store.ReportResult(s.Id, I18n.T("log.rep_missed", ("at", Schedules.ToLocal(s.NextRun!.Value).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))));
                continue;
            }
            Store.ReportResult(s.Id, TrySend(s, at));
            done.Add(s.Id);
        }
        return done;
    }
}
