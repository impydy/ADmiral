using System.Globalization;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>Reports sent by e-mail on a schedule (XLSX or PDF), with "send now" and "download now".</summary>
internal sealed partial class MainWindow
{
    private List<JsonObject> _reports = [];
    private Func<Task>? _repReload;

    private static string To(JsonObject s) => string.Join(", ", (s["recipients"] as JsonArray ?? []).Select(J.Text));

    private static string ReportWhen(JsonObject s)
    {
        var at = s.S("start_time") is { Length: >= 5 } t ? t[..5] : s.S("start_time");
        return s.S("repeat") switch
        {
            "daily" => T("mr.when.daily", ("at", at)),
            "weekly" => T("mr.when.weekly", ("days", string.Join(", ", Enumerable.Range(0, 7).Where(i => (s.Int("days") & (1 << i)) != 0).Select(WeekdayName))), ("at", at)),
            _ => T("mr.when.monthly", ("day", s.Int("days")), ("at", at)),
        };
    }

    private static (string Text, string Cls) ReportLast(JsonObject s) =>
        !s.Truthy("last_run") ? ("–", "faint")
        : s.S("last_error") is { Length: > 0 } e ? (Fmt.Date(s.S("last_run")) + " · " + e, "st-bad")
        : (Fmt.Date(s.S("last_run")) + " · " + T("mr.sent"), "st-ok");

    private DockPanel ReportsPage()
    {
        var host = Host();
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("mrcol." + id), text, cell, Id: id);
        var table = new Table<JsonObject>(
        [
            C("name", s => s.S("name"), s => Ui.Row(6, Ui.Icon("report", 16, !s.Truthy("enabled")), Ui.Text(s.S("name"), s.Truthy("enabled") ? "" : "faint"))),
            C("report", s => T("mr.kind." + s.S("report")) + " · " + s.S("format").ToUpperInvariant()),
            C("when", ReportWhen),
            C("to", s => To(s)),
            C("next", s => s.Truthy("enabled") ? Fmt.Date(s.S("next_run")) : T("sch.off")) with { Key = s => s.S("next_run") },
            C("last", s => ReportLast(s).Text, s => new TextBlock { Text = ReportLast(s).Text, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }
                .Cls(ReportLast(s).Cls).Tip(ReportLast(s).Text)),
        ], ("name", 1))
        {
            Single = true, Open = s => ReportDialog(s),
            Menu = s =>
            [
                Ui.Item(T("mr.edit"), "edit", () => ReportDialog(s)),
                Ui.Item(T("mr.send_now"), "message", () => _ = SendReportNow(s)),
                Ui.Item(T(s.Truthy("enabled") ? "sch.disable" : "sch.enable"), "block", () => _ = Guard(async () =>
                {
                    var id = (long)s.Num("id")!;
                    var on = !s.Truthy("enabled");
                    await Task.Run(() => Service.SetReportEnabled(id, on));
                    await ReloadReports();
                })),
                new Separator(),
                Ui.Item(T("mr.delete"), "delete", () => _ = DeleteReport(s)),
            ],
        };
        var mailMissing = Service.Settings.Mail.Host.Length == 0;
        void Draw()
        {
            var rows = _reports.Where(s => Passes("reports", s.S("name"), T("mr.kind." + s.S("report")), To(s))).ToList();
            table.Show(rows);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T(_reports.Count > 0 ? "page.empty" : "mr.empty"));
            PageStatus(T("mr.count", ("n", rows.Count)));
        }
        Task Load() => LoadPage(() => J.List(Service.ReportScheduleList()), list => { _reports = list; Draw(); });
        _repReload = Load;
        PageStatus(T("u.loading"));
        _ = Load();
        var top = Ui.Col(6, Ui.Wrapped(T("mr.hint"), "faint"));
        if (mailMissing)
            top.Children.Add(Ui.Row(8, Ui.Callout(T("mr.no_mail")), Ui.Btn(T("mr.open_settings"), () => SetSection("settings"), "settings")));
        return Page(Ui.PageHead("report", T("nav.reports"), T("mr.sub"),
                Ui.Btn(T("mr.download"), () => ReportDialog(null, downloadOnly: true), "export"), Ui.Btn(T("mr.new"), () => ReportDialog(null), primary: true),
                FilterBox("reports", T("page.filter"), Draw)),
            Page(top, host));
    }

    private Task ReloadReports() => State.Section == "reports" && _repReload is { } r ? r() : Task.CompletedTask;

    private async Task SendReportNow(JsonObject s)
    {
        if (!await Confirm(T("mr.send_confirm", ("name", s.S("name")), ("to", To(s))))) return;
        await Guard(async () =>
        {
            var id = (long)s.Num("id")!;
            PageStatus(T("mr.sending"));
            var error = await Task.Run(() => Service.SendReportNow(id));
            if (error is null) Toast(T("mr.sent_toast", ("name", s.S("name"))));
            else Toast(T("mr.failed", ("error", error)), bad: true);
            await ReloadReports();
        });
    }

    private async Task DeleteReport(JsonObject s)
    {
        if (!await Confirm(T("mr.delete_confirm", ("name", s.S("name"))), title: T("mr.delete"))) return;
        await Guard(async () =>
        {
            var id = (long)s.Num("id")!;
            await Task.Run(() => Service.DeleteReportSchedule(id));
            await ReloadReports();
        });
    }

    /// <summary>Save the file of a report now (what a scheduled one would attach).</summary>
    internal async Task DownloadReport(string kind, string format)
    {
        var now = DateTimeOffset.UtcNow;
        var file = await Task.Run(() => Reports.File(Service.BuildReport(kind), format, now));
        if (await SaveFile(file.FileName, file.Bytes) is { } path) Toast(T("mr.saved_file", ("path", path)));
    }

    /// <summary>New (null) or existing report schedule; with <paramref name="downloadOnly"/> only the report and format are
    /// asked and the file is saved at once.</summary>
    internal void ReportDialog(JsonObject? existing, bool downloadOnly = false)
    {
        var kind = existing?.S("report") is { Length: > 0 } k ? k : "computers";
        var format = existing?.S("format") is { Length: > 0 } f ? f : "xlsx";
        var name = new TextBox { Text = existing?.S("name") ?? "", MaxLength = Schedules.MaxNameChars, PlaceholderText = T("mr.kind." + kind) };
        var pickKind = Pick(Reports.Kinds.Select(x => new Choice(x, T("mr.kind." + x))), kind, v => { kind = v; name.PlaceholderText = T("mr.kind." + v); });
        var pickFormat = Pick(Reports.Formats.Select(x => new Choice(x, x.ToUpperInvariant())), format, v => format = v);
        var what = Ui.Row(16, Ui.Field(T("mr.report"), pickKind), Ui.Field(T("mr.format"), pickFormat));
        Layer? layer = null;
        if (downloadOnly)
        {
            layer = Dialog(T("mr.download"), Ui.Col(8, what, Ui.Wrapped(T("mr.download_hint"), "faint")),
                [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("mr.download_btn"), () => _ = Guard(async () => { layer!.Close(); await DownloadReport(kind, format); }), "export", primary: true)],
                width: 520);
            return;
        }

        var to = new TextBox { Text = existing is null ? "" : To(existing), AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MinHeight = 52,
                               PlaceholderText = "it@contoso.local, boss@contoso.local" };
        var repeat = existing?.S("repeat") is { Length: > 0 } r ? r : "weekly";
        var time = new TextBox { Text = existing?.S("start_time") is { Length: >= 5 } st ? st[..5] : "07:00", Width = 80, PlaceholderText = "HH:mm" };
        var dayBits = existing is not null && repeat == "weekly" ? existing.Int("days") : 1;                 // Monday
        var weekdays = new WrapPanel();
        for (var i = 0; i < 7; i++)
        {
            var bit = i;
            var cb = new CheckBox { Content = WeekdayName(bit), IsChecked = (dayBits & (1 << bit)) != 0, Margin = new Thickness(0, 0, 10, 0) };
            cb.IsCheckedChanged += (_, _) => dayBits = cb.IsChecked == true ? dayBits | (1 << bit) : dayBits & ~(1 << bit);
            weekdays.Children.Add(cb);
        }
        var monthDay = new NumericUpDown { Value = existing is not null && repeat == "monthly" ? existing.Int("days") : 1, Minimum = 1, Maximum = 31, FormatString = "0", Width = 110 };
        var weekField = Ui.Field(T("sch.weekdays"), weekdays);
        var monthField = Ui.Field(T("sch.month_day"), Ui.Row(8, monthDay, Ui.Text(T("sch.month_day_hint"), "faint")));
        void ShowRepeat()
        {
            weekField.IsVisible = repeat == "weekly";
            monthField.IsVisible = repeat == "monthly";
        }
        var pickRepeat = Pick(Reports.Repeats.Select(x => new Choice(x, T("sch.repeat." + x))), repeat, v => { repeat = v; ShowRepeat(); });
        ShowRepeat();
        var enabled = new CheckBox { Content = T("mr.enabled"), IsChecked = existing?.Bool("enabled") ?? true };
        var body = Ui.Col(8,
            Ui.Field(T("sch.name"), name), what,
            Ui.Field(T("mr.to"), to), Ui.Wrapped(T("mr.to_hint"), "faint"),
            Ui.Heading(T("sch.when")),
            Ui.Row(16, Ui.Field(T("sch.repeat"), pickRepeat), Ui.Field(T("mr.time"), time)),
            weekField, monthField, Ui.Wrapped(T("mr.when_hint"), "faint"), enabled);
        if (Service.Settings.Mail.Host.Length == 0) body.Children.Insert(0, Ui.Callout(T("mr.no_mail")));

        async Task Save()
        {
            if (!TimeOnly.TryParseExact((time.Text ?? "").Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var at))
            {
                Toast(T("sch.bad_time"), bad: true);
                return;
            }
            List<string> recipients;
            try { recipients = Reports.ParseRecipients(to.Text ?? ""); }
            catch (ArgumentException exc)
            {
                Toast(exc.Message, bad: true);
                return;
            }
            var s = new ReportSchedule
            {
                Id = existing is null ? 0 : (long)existing.Num("id")!,
                Name = (name.Text ?? "").Trim() is { Length: > 0 } n ? n : T("mr.kind." + kind),
                Report = kind, Format = format, Recipients = recipients, Repeat = repeat,
                Days = repeat == "weekly" ? dayBits : repeat == "monthly" ? (int)(monthDay.Value ?? 1) : 0, StartTime = at, Enabled = enabled.IsChecked == true,
            };
            var saved = await Task.Run(() => Service.SaveReportSchedule(s));
            layer!.Close();
            Toast(saved.NextRun is { } next ? T("mr.saved_next", ("when", Fmt.Date(next.ToString("O", CultureInfo.InvariantCulture)))) : T("mr.saved"));
            if (State.Section == "reports") await ReloadReports();
            else SetSection("reports");
        }
        layer = Dialog(T(existing is null ? "mr.new" : "mr.edit_title"), new ScrollViewer { Content = body, MaxHeight = 640 },
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("d.save"), () => _ = Guard(Save), primary: true)],
            left: [Ui.Btn(T("mr.download_btn"), () => _ = Guard(() => DownloadReport(kind, format)), "export")], width: 640);
    }
}
