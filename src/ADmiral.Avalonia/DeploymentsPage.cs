using System.Globalization;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>A table row whose data is replaced while the row (its place, its selection) stays.</summary>
internal sealed class LiveRow(string key, JsonObject data)
{
    public string Key { get; } = key;
    public JsonObject Data { get; set; } = data;
}

/// <summary>The installer's switches, with the usual ones for its type as buttons.</summary>
internal sealed class ArgsField
{
    private static readonly string[] Msi = ["/qn /norestart", "/quiet /norestart"];
    private static readonly string[] Exe = ["/S", "/silent", "/verysilent /norestart", "/quiet /norestart", "--silent", ""];

    private readonly TextBox _box = new TextBox().Cls("mono");
    private readonly WrapPanel _presets = new();

    public Control View { get; }
    public string Text => _box.Text ?? "";

    public ArgsField() => View = Ui.Col(6, Ui.Field(T("dp.args"), _box), _presets, Ui.Wrapped(T("dp.args_hint"), "faint"));

    /// <summary>msi, exe or "" (not an installer).</summary>
    public static string Extension(string? path) => Path.GetExtension(path ?? "").ToLowerInvariant() switch { ".msi" => "msi", ".exe" => "exe", _ => "" };
    public static string[] Presets(string? path) => Extension(path) switch { "msi" => Msi, "exe" => Exe, _ => [""] };

    public void Set(string text) => _box.Text = text;

    public void For(string path)
    {
        _presets.Children.Clear();
        foreach (var p in Presets(path))
        {
            var b = Ui.Btn(p.Length > 0 ? p : T("dp.no_switches"), () => _box.Text = p);
            b.Margin = new Thickness(0, 0, 4, 4);
            _presets.Children.Add(b);
        }
        _box.Text = Presets(path)[0];
    }
}

// Deployments: install something of the package library on chosen computers, with every step tracked.
internal sealed partial class MainWindow
{
    private static readonly string[] DeploySteps = ["queued", "verifying", "connecting", "copying", "starting", "installing", "cleanup", "done"];

    private DateTime _dpFrom = new(DateTime.Today.Year, DateTime.Today.Month, 1), _dpTo = DateTime.Today;
    private string _dpStatus = "";
    private long _dpPicked;
    private List<JsonObject> _deployments = [];
    private DispatcherTimer? _dpTimer;
    private Func<Task>? _dpRefresh;

    // a computer in these steps has not started yet: it can still be cancelled (the service decides, atomically)
    private static bool Waiting(JsonObject target) => target.S("step") is "queued" or "verifying";
    // computers a "repeat" runs again: failed, unreachable and cancelled (never touched) ones
    private static int Repeatable(JsonObject d) => d.Int("failed") + d.Int("unreachable") + d.Int("cancelled");
    private static DateTime Created(JsonObject d) => Fmt.Parse(d.S("created"))?.LocalDateTime ?? DateTime.MinValue;

    private static string Duration(double? sec)
    {
        if (sec is not { } s) return "";
        if (s < 60) return T("dp.dur.s", ("s", s));
        var m = Math.Floor(s / 60);
        return s % 60 > 0 ? T("dp.dur.ms", ("m", m), ("s", s % 60)) : T("dp.dur.m", ("m", m));
    }

    // ------------------------------------------------------------------ the numbers of the four cards
    internal sealed record DeployStats(List<JsonObject> Rows, int Failed, double? Rate, List<(string Name, double Rate, int Bad, int All)> Worst);

    internal static DeployStats Statistics(IEnumerable<JsonObject> list, DateTime from, DateTime to)
    {
        var rows = list.Where(d => Created(d) is var c && c >= from && c < to).ToList();
        double good = rows.Sum(d => d.Int("ok") + d.Int("reboot")), done = good + rows.Sum(d => d.Int("failed"));
        var worst = rows.GroupBy(d => d.S("package_id")).Select(g => (Name: g.First().S("package_name"), Bad: g.Sum(d => d.Int("failed")), All: g.Sum(d => d.Int("ok") + d.Int("reboot") + d.Int("failed"))))
            .Where(p => p.Bad > 0).Select(p => (p.Name, Rate: 100.0 * p.Bad / p.All, p.Bad, p.All)).OrderByDescending(p => p.Rate).ThenByDescending(p => p.Bad).Take(3).ToList();
        return new DeployStats(rows, rows.Count(d => d.Int("failed") > 0), done > 0 ? good / done * 100 : null, worst);
    }

    private static Control Delta(double? cur, double? prev, bool lowerIsBetter = false, bool points = false)
    {
        if (cur is not { } c || prev is not { } p) return new Panel();
        var diff = c - p;
        var sign = diff >= 0 ? "+" : "";
        var text = points ? $"{sign}{Fmt.Dec(diff, 2)}%" : p == 0 ? c == 0 ? "0%" : "+100%" : $"{sign}{Fmt.Dec(diff / p * 100, 2)}%";
        var chip = Ui.Chip(text, diff == 0 ? "muted" : diff < 0 == lowerIsBetter ? "st-ok" : "st-bad").Tip(T("dp.vs_prev"));
        chip.HorizontalAlignment = HorizontalAlignment.Left;
        return chip;
    }

    private TileGrid Cards()
    {
        DateTime from = _dpFrom, to = _dpTo.AddDays(1);
        DeployStats cur = Statistics(_deployments, from, to), prev = Statistics(_deployments, from - (to - from), from);       // and the period of the same length before
        var perDay = cur.Rows.ToLookup(d => Created(d).Date);
        List<double> Series(Func<JsonObject, bool> count) => [.. Enumerable.Range(0, Math.Max(1, (to - from).Days)).Select(i => (double)perDay[from.AddDays(i)].Count(count))];
        static Border Card(string title, Control body) =>
            new Border { Child = Ui.Col(4, Ui.Text(T(title), "muted", 12, TextWrapping.Wrap), body), CornerRadius = new CornerRadius(4), BorderThickness = new Thickness(1), Padding = new Thickness(12, 8), MinHeight = 92 }
                .Res(Border.BackgroundProperty, "Panel").Res(Border.BorderBrushProperty, "Border");
        static Control Number(string n, Control delta, List<double>? series)
        {
            var g = new Grid { ColumnDefinitions = new ColumnDefinitions("*,1.2*") };
            g.Children.Add(Ui.Col(2, Ui.Text(n, size: 26), delta));
            if (series is not null) g.Children.Add(new Spark(series) { Height = 52 }.At(0, 1));
            return g;
        }
        Control worst = Ui.Text(T("dp.card.none"), "faint");
        if (cur.Worst.Count > 0)
        {
            var list = Ui.Col(3);
            foreach (var (name, rate, bad, all) in cur.Worst)
                list.Children.Add(new DockPanel { Children = { Ui.Text($"  {bad}/{all}", "faint", 12.5).Docked(Dock.Right), Ui.Text($"  {Fmt.Dec(rate, 0)}%", "st-bad", 12.5).Docked(Dock.Right), new TextBlock { Text = name, FontSize = 12.5, TextTrimming = TextTrimming.CharacterEllipsis } } });
            worst = list;
        }
        var cards = new TileGrid { MinTile = 201, Gap = 8, Margin = new Thickness(0, 0, 0, 8) };
        cards.Children.AddRange([
            Card("dp.card.total", Number(cur.Rows.Count.ToString(Culture), Delta(cur.Rows.Count, prev.Rows.Count), Series(_ => true))),
            Card("dp.card.rate", Number(cur.Rate is { } r ? Fmt.Dec(r, 2) + "%" : "–", Delta(cur.Rate, prev.Rate, points: true), null)),
            Card("dp.card.failed", Number(cur.Failed.ToString(Culture), Delta(cur.Failed, prev.Failed, lowerIsBetter: true), Series(d => d.Int("failed") > 0))),
            Card("dp.card.worst", worst),
        ]);
        return cards;
    }

    // ------------------------------------------------------------------ cells
    private static StackPanel StatusCells(JsonObject d)
    {
        static Control C(int n, string icon, string cls, string tip) => new Border { MinWidth = 44, Background = Brushes.Transparent, Child = Ui.Row(3, Ui.Icon(icon, 14, n == 0), Ui.Text(n.ToString(Culture), n > 0 ? cls : "faint")) }.Tip(T(tip));
        return Ui.Row(6, C(d.Int("queued"), "dst_queued", "", "dp.step.queued"), C(d.Int("running"), "dst_run", "st-run", "dp.step.installing"), C(d.Int("ok"), "dst_ok", "st-ok", "dp.out.ok"),
            C(d.Int("reboot"), "dst_warn", "st-warn", "dp.out.reboot"), C(d.Int("failed"), "dst_bad", "st-bad", "dp.out.failed"), C(d.Int("unreachable"), "dst_off", "", "dp.out.unreachable"),
            C(d.Int("current"), "dst_same", "", "dp.out.current"), C(d.Int("cancelled"), "dst_cancel", "", "dp.out.cancelled"));
    }

    private static StackPanel TargetState(JsonObject x)
    {
        static StackPanel Run(string text, double percent) => Ui.Row(6, Ui.Text(text, "st-run"), Ui.Meter(percent, 90, 10));
        var step = x.S("step");
        if (step.StartsWith("chain:", StringComparison.Ordinal))                      // chain:<i>:<n>:<type>
        {
            var p = step.Split(':');
            return Run(T("ch.running", ("i", p[1]), ("n", p[2]), ("type", T("ch.type." + p[3]))), x.Num("percent") ?? 0);
        }
        if (step != "done")
            return Run(T("dp.step." + step) + (step is "copying" or "verifying" && x.Truthy("percent") ? $" {x.S("percent")}%" : ""), 100.0 * Array.IndexOf(DeploySteps, step) / (DeploySteps.Length - 1));
        var outcome = x.S("outcome");
        Control? icon = null;
        var (cls, text) = outcome switch
        {
            "ok" => ("st-ok", "dp.out.ok"), "reboot" => ("st-warn", "dp.out.reboot"), "unreachable" => ("faint", "dp.out.unreachable"), "current" => ("faint", "dp.out.current"), "cancelled" => ("faint", "dp.out.cancelled"),
            _ => ("st-bad", x.S("error").StartsWith("INTEGRITY:", StringComparison.Ordinal) ? "dp.out.integrity" : "dp.out.failed"),
        };
        if (outcome == "cancelled") icon = Ui.Icon("dst_cancel", 14);
        if (text == "dp.out.integrity") icon = Ui.Icon("block", 14);
        var row = icon is null ? Ui.Row(5) : Ui.Row(5, icon);
        row.Children.Add(Ui.Text(T(text), cls));
        if (text is "dp.out.ok" or "dp.out.reboot" or "dp.out.failed" && x.S("exit_code") is { Length: > 0 } code)
            row.Children.Add(Ui.Text($"({code})", "mono").Tip(Has("dp.code." + code) ? T("dp.code." + code) : T("dp.code.unknown", ("code", code))));       // what the exit code means
        return row;
    }

    private static string TargetMessage(JsonObject x) => x.S("error") is { Length: > 0 } e ? e.ReplaceLineEndings(" ") : x.S("log").Split('\n')[^1];

    // ------------------------------------------------------------------ the page
    /// <summary>Show new data in a table that is redrawn every second: the same rows keep their place, only changed ones are drawn again.</summary>
    private static void ShowLive(Table<LiveRow> table, List<LiveRow> live, IReadOnlyList<(string Key, JsonObject Data)> rows, Func<LiveRow, bool>? selected = null)
    {
        if (live.Count > 0 && live.Count == rows.Count && live.Zip(rows).All(p => p.First.Key == p.Second.Key))
        {
            for (var i = 0; i < rows.Count; i++)
            {
                if (JsonNode.DeepEquals(live[i].Data, rows[i].Data)) continue;
                live[i].Data = rows[i].Data;
                table.Refresh(live[i]);
            }
            return;
        }
        live.Clear();
        live.AddRange(rows.Select(r => new LiveRow(r.Key, r.Data)));
        table.Show([.. live], selected);
    }

    private DockPanel DeploymentsPage()
    {
        ContentControl cards = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch }, list = Host(), detail = Host();
        var drawnCards = "";
        static Col<LiveRow> C(string id, string key, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) =>
            new(T(key), r => text(r.Data), cell is null ? null : r => cell(r.Data), Id: id, Desc: id != "package");
        var table = new Table<LiveRow>(
        [
            C("created", "dp.col.last", d => Fmt.Date(d.S("created"))) with { Key = r => r.Data.S("created") },
            C("package", "dp.col.deployment", d => d.S("package_name"), d => Ui.Row(6, d.S("kind") == "uninstall" ? Ui.Chip(T("un.kind"), "st-warn") : new Panel(), Ui.Text(d.S("package_name") + (d.Truthy("version") ? $" (v.{d.S("version")})" : "")), Ui.Text(d.S("args"), "mono"))),
            C("total", "dp.col.to", d => T("dp.devices", ("n", d.S("total")))) with { Key = r => r.Data.Int("total") },
            C("statuses", "dp.col.statuses", _ => "", StatusCells) with { Key = r => r.Data.Int("failed") * 1e6 + r.Data.Int("unreachable") * 1e3 + r.Data.Int("cancelled") * 10 + r.Data.Int("reboot") },
            C("avg", "dp.col.avg", d => Duration(d.Num("avg_seconds"))) with { Key = r => r.Data.Num("avg_seconds") ?? -1 },
        ], ("created", -1))
        {
            Single = true,
            Picked = sel =>
            {
                if (sel.Count == 0) return;
                _dpPicked = (long)sel[0].Data.Num("id")!;
                _ = RefreshDeployments();
            },
            Menu = r =>
            {
                var d = r.Data;
                var id = (long)d.Num("id")!;
                var running = d.S("status") == "running";
                return
                [
                    Ui.Item(T("dp.retry", ("n", Repeatable(d))), "rocket", () => _ = RetryDeployment(d), !running && Repeatable(d) > 0),
                    Ui.Item(T("dp.cancel_all", ("n", d.S("queued"))), "block", () => _ = CancelTargets(id, null, d.Int("queued")), running && d.Int("queued") > 0),
                    Ui.Item(T("dp.log.btn"), null, () => _ = DeploymentLog(id)),
                ];
            },
        };
        List<LiveRow> live = [], liveTargets = [];
        List<JsonObject> Rows() => [.. _deployments.Where(d => Created(d) is var c && c >= _dpFrom && c < _dpTo.AddDays(1) && (_dpStatus.Length == 0 || d.S("status") == _dpStatus)
            && Passes("deployments", d.S("package_name"), d.S("version"), d.S("args"), d.S("package_id"), d.S("status")))];
        void Draw()
        {
            var stamp = $"{_dpFrom}|{_dpTo}|{string.Join(',', _deployments.Select(d => $"{d.S("id")}:{d.S("ok")}:{d.S("reboot")}:{d.S("failed")}"))}";
            if (stamp != drawnCards)
            {
                cards.Content = Cards();
                drawnCards = stamp;
            }
            var rows = Rows();
            ShowLive(table, live, [.. rows.Select(d => (d.S("id"), d))], r => r.Data.Num("id") == _dpPicked);
            if (rows.Count > 0 && list.Content != table.View) list.Content = table.View;
            else if (rows.Count == 0) list.Content = Ui.Empty(T("dp.empty"));
            PageStatus(T("dp.count", ("n", rows.Count)));
        }

        // the chosen deployment: one row per computer
        JsonObject? shown = null;
        var head = new ContentControl();
        var headText = "";
        Table<LiveRow>? targets = null;
        Table<LiveRow> Targets() => new(
        [
            new(T("dp.col.computer"), x => x.Data.S("name"), x => Ui.Row(6, Ui.Icon("computer"), Ui.Text(x.Data.S("name")))),
            new(T("dp.col.state"), x => x.Data.S("outcome") + x.Data.S("step"), x =>
            {
                var row = TargetState(x.Data);
                if (shown.S("status") != "running" || !Waiting(x.Data)) return row;
                // only a computer that has not started yet gets a cancel button; a started one always runs to its end
                var b = Ui.Btn(T("dp.cancel_one"), () => _ = CancelTargets((long)shown.Num("id")!, [x.Key], 1, x.Data.S("name")), "dst_cancel").Tip(T("dp.cancel_one_tip"));
                b.Padding = new Thickness(6, 0);
                row.Children.Add(b);
                return row;
            }),
            new(T("dp.col.started"), x => Fmt.Date(x.Data.S("started")), Key: x => x.Data.S("started")), new(T("dp.col.finished"), x => Fmt.Date(x.Data.S("finished")), Key: x => x.Data.S("finished")),
            new(T("dp.col.message"), x => TargetMessage(x.Data), x => new TextBlock { Text = TargetMessage(x.Data), TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }
                .Cls(x.Data.S("outcome") == "failed" ? "st-bad" : "faint").Tip(x.Data.S("log") is { Length: > 0 } log ? log : x.Data.S("error"))),
        ]);
        void DrawDetail(JsonObject? d)
        {
            if (d is null)
            {
                shown = null;
                targets = null;
                detail.Content = null;
                return;
            }
            var id = (long)d.Num("id")!;
            if (targets is null || shown.S("id") != d.S("id"))
            {
                targets = Targets();
                targets.View.Columns[^1].MaxWidth = double.PositiveInfinity;
                liveTargets.Clear();
                headText = "";
                head = new ContentControl();                // the old head still sits in the previous detail panel: a control can have only one parent
                detail.Content = Page(head, targets.View);
            }
            shown = d;
            var rows = d.Kids("targets");
            var waiting = d.S("status") == "running" ? rows.Count(Waiting) : 0;
            var text = T("dp.detail", ("id", d.S("id")), ("file", d.S("kind") switch { "chain" => T("ch.chain"), "uninstall" => T("un.kind"), _ => d.S("file") }), ("args", d.S("args") is { Length: > 0 } a ? a : "–"));
            if (headText != text + waiting)
            {
                headText = text + waiting;
                var line = Ui.Row(8, Ui.Text(text, "faint"), Ui.Btn(T("dp.log.btn"), () => _ = DeploymentLog(id)));
                if (waiting > 0) line.Children.Add(Ui.Btn(T("dp.cancel_all", ("n", waiting)), () => _ = CancelTargets(id, null, waiting), "block").Tip(T("dp.cancel_one_tip")));
                line.Margin = new Thickness(10, 6);
                head.Content = line;
            }
            ShowLive(targets, liveTargets, [.. rows.Select(x => (x.S("guid"), x))]);
        }

        var reading = false;
        async Task Refresh()
        {
            if (reading) return;
            reading = true;
            await LoadPage(() =>
            {
                var all = J.List(Service.Store.Deployments());
                var id = _dpPicked != 0 ? _dpPicked : all.Count > 0 ? (long)all[0].Num("id")! : 0;
                return (All: all, Id: id, Detail: id != 0 ? Service.Store.Deployment(id) is { } d ? J.Obj(d) : null : null);
            }, r =>
            {
                _deployments = r.All;
                if (_dpPicked == 0) _dpPicked = r.Id;
                Draw();
                if (r.Id == _dpPicked) DrawDetail(r.Detail);
                else Dispatcher.UIThread.Post(() => _ = Refresh());                  // another one was chosen meanwhile
                Watch(r.All.Exists(d => d.S("status") == "running"));
            });
            reading = false;
        }
        var page = _pageNo;
        void Watch(bool on)
        {
            _dpTimer?.Stop();
            if (!on) return;
            _dpTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _dpTimer.Tick += (_, _) =>
            {
                if (page != _pageNo || _closed.IsCancellationRequested) _dpTimer?.Stop();
                else _ = Refresh();
            };
            _dpTimer.Start();
        }
        _dpRefresh = Refresh;

        // filter, range, search, export
        static CalendarDatePicker Date(DateTime value) => new CalendarDatePicker
        {
            SelectedDate = value, SelectedDateFormat = CalendarDatePickerFormat.Custom, CustomDateFormatString = Lang == "hu" ? "yyyy. MM. dd." : "MM/dd/yyyy", Width = 140, MinHeight = 26, FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center, FirstDayOfWeek = Culture.DateTimeFormat.FirstDayOfWeek,
        }.Res(Avalonia.Controls.Primitives.TemplatedControl.BorderBrushProperty, "FieldBorder").Res(Avalonia.Controls.Primitives.TemplatedControl.BackgroundProperty, "Panel");
        CalendarDatePicker from = Date(_dpFrom), to = Date(_dpTo);
        var setting = false;
        void Range(DateTime f, DateTime t)
        {
            (_dpFrom, _dpTo) = (f.Date, t.Date);
            setting = true;
            from.SelectedDate = _dpFrom;
            to.SelectedDate = _dpTo;
            setting = false;
            Draw();
        }
        from.SelectedDateChanged += (_, _) => { if (!setting && from.SelectedDate is { } d) Range(d, d > _dpTo ? d : _dpTo); };
        to.SelectedDateChanged += (_, _) => { if (!setting && to.SelectedDate is { } d) Range(_dpFrom > d ? d : _dpFrom, d); };
        ComboBox? preset = null;
        preset = Pick([new("", T("dp.range")), new("month", T("dp.r.month")), new("7", T("dp.r.7")), new("30", T("dp.r.30")), new("all", T("dp.r.all"))], "", v =>
        {
            var today = DateTime.Today;
            if (v.Length == 0) return;
            if (v == "month") Range(new DateTime(today.Year, today.Month, 1), today);
            else if (v == "all") Range(_deployments.Count > 0 ? _deployments.Min(Created) : today, today);
            else Range(today.AddDays(1 - int.Parse(v, CultureInfo.InvariantCulture)), today);
            Dispatcher.UIThread.Post(() => preset!.SelectedIndex = 0);
        });
        var status = Pick([new("", T("dp.st.all")), .. new[] { "running", "done", "partial", "failed", "skipped" }.Select(s => new Choice(s, T("dp.st." + s)))], _dpStatus, v => { _dpStatus = v; Draw(); });
        status.Width = preset.Width = 150;
        var export = Ui.Btn(T("page.export") + " ▾", () => { }, "export");
        export.Click += (_, _) =>
        {
            var m = new MenuFlyout { Placement = PlacementMode.BottomEdgeAlignedRight };
            m.Items.Add(Ui.Item("CSV", null, () => _ = ExportDeployments(table.Shown, xlsx: false)));
            m.Items.Add(Ui.Item("XLSX", null, () => _ = ExportDeployments(table.Shown, xlsx: true)));
            m.ShowAt(export);
        };
        var right = Ui.Row(12, FilterBox("deployments", T("dp.search"), Draw), export);
        var bar = new TwoSides
        {
            Margin = new Thickness(0, 0, 0, 8),
            Children = { Ui.Row(6, Ui.Icon("filter"), Ui.Text(T("dp.filter_label"), "faint"), status, new Border { Width = 8 }, from, Ui.Text("–"), to, preset), right },
        };
        var split = new Grid { RowDefinitions = new RowDefinitions("*,2*"), RowSpacing = 4 };
        split.Children.AddRange([list, detail.At(1)]);
        _ = Refresh();
        return Page(Ui.PageHead("rocket", T("nav.deployments"), "", Ui.Btn(T("nav.schedules"), () => SetSection("schedules"), "sync"), Ui.Btn(T("dp.deploy"), () => _ = DeployDialog(), primary: true)), Page(Ui.Col(0, cards, bar), split));
    }

    private Task ExportDeployments(IReadOnlyList<LiveRow> rows, bool xlsx) => Guard(async () =>
    {
        string[] header = [.. new[] { "dp.col.last", "dp.col.deployment", "dp.col.version", "dp.col.args", "dp.col.to", "dp.step.queued", "dp.step.installing", "dp.out.ok", "dp.out.reboot", "dp.out.failed", "dp.out.unreachable", "dp.out.current", "dp.out.cancelled", "dp.col.avg_s", "dp.col.status" }.Select(k => T(k))];
        string[] numbers = ["total", "queued", "running", "ok", "reboot", "failed", "unreachable", "current", "cancelled"];
        var data = rows.Select(r => r.Data).Select(d => (List<object?>)
            [Fmt.Date(d.S("created")), d.S("package_name"), d.S("version"), d.S("args"), .. numbers.Select(n => (object?)d.Int(n)), d.Num("avg_seconds") is { } s ? s : "", T("dp.st." + d.S("status"))]).ToList();
        var name = string.Create(CultureInfo.InvariantCulture, $"ADmiral-deployments-{_dpFrom:yyyy-MM-dd}_{_dpTo:yyyy-MM-dd}");
        if (!xlsx)
        {
            await SaveText(name + ".csv", Csv(header, data.Select(r => r.Select(v => Convert.ToString(v, CultureInfo.InvariantCulture) ?? ""))));
            return;
        }
        var sheet = T("nav.deployments");
        var bytes = await Task.Run(() => Exporters.XlsxBytes(header, data, sheet));
        if (await SaveFile(name + ".xlsx", bytes) is { } path) Toast(T("exp.saved", ("path", path)));
    });

    // ------------------------------------------------------------------ log, repeat, cancel
    private async Task DeploymentLog(long id)
    {
        var text = "";
        if (!await Guard(async () => text = await Task.Run(() => Service.DeploymentLog(id)))) return;
        Dialog(T("dp.log.title", ("id", id)), new SelectableTextBlock { Text = text, TextWrapping = TextWrapping.Wrap }.Cls("mono"), width: 820, left: [Ui.Btn(T("pk.copy"), () => _ = Guard(async () =>
        {
            await SetClipboard(text);
            Toast(T("dp.log.copied"));
        }))]);
    }

    private Task RefreshDeployments() => State.Section == "deployments" && _dpRefresh is { } r ? r() : Task.CompletedTask;

    private async Task RetryDeployment(JsonObject d)
    {
        if (!await Confirm(T("dp.retry_confirm", ("n", Repeatable(d)), ("pkg", d.S("package_name"))))) return;
        await Guard(async () =>
        {
            var id = (long)d.Num("id")!;
            _dpPicked = (long)J.Obj(await Task.Run(() => Service.RetryDeployment(id))).Num("id")!;
            Toast(T("dp.retry_started"));
        });
        await RefreshDeployments();
    }

    /// <summary>Cancel computers that have not started yet (<paramref name="guids"/> null: every waiting one). One that is already
    /// connecting, copying or installing is never interrupted: the service refuses it.</summary>
    private async Task CancelTargets(long id, string[]? guids, int n, string name = "")
    {
        var text = name.Length > 0 ? T("dp.cancel_one_confirm", ("name", name)) : T("dp.cancel_confirm", ("n", n));
        if (!await Confirm(text, safe: true, title: T("dp.cancel_title"), yesText: T("dp.cancel_yes"), noText: T("dp.cancel_no"))) return;
        await Guard(async () => Toast(T("dp.cancelled_n", ("n", J.Obj(await Task.Run(() => Service.CancelDeploymentTargets(id, guids))).S("cancelled")))));
        await RefreshDeployments();
    }

    // ------------------------------------------------------------------ a new deployment
    private sealed record DeployOption(string PackageId, string Label, string Path = "", bool Update = false, List<JsonObject>? Steps = null);

    private static string FileName(string path) => path[(path.LastIndexOf('/') + 1)..];

    /// <summary>One step of a chain as text.</summary>
    internal static string StepText(JsonObject s)
    {
        string f = FileName(s.S("file")), msg = s.Truthy("text") ? $" „{s.S("text")}”" : "", script = s.S("script").Split('\n')[0];
        var sec = ("s", (object?)s.S("seconds"));
        var d = s.S("type") switch
        {
            "install" => $"{f} {s.S("args")}",
            "copy" => $"{f} → {s.S("path")}" + (s.S("acl") == "admins" ? $" ({T("ch.acl.admins")}{(s.Truthy("reader") ? ", " + s.S("reader") : "")})" : "") + (s.Bool("overwrite") == false ? $" ({T("ch.keep")})" : "") + (s.Truthy("backup") ? $" ({T("ch.backup")})" : ""),
            "delete" => s.S("path"), "reboot" => T(s.Truthy("wait") ? "ch.reboot_wait" : "ch.in_s", sec) + msg, "shutdown" => T("ch.in_s", sec) + (s.Truthy("only_if_woken") ? $" ({T("ch.only_woken")})" : "") + msg, "wol" => T("ch.wol_text", sec), "powershell" or "cmd" => script,
            "wait" => T("ch.wait_text", sec), "message" => $"„{s.S("text")}” ({T("ch.msg_text", sec)})", _ => "",
        };
        return T("ch.type." + s.S("type")) + (d.Trim().Length > 0 ? ": " + d.Trim() : "") + (s.Truthy("continue_on_error") ? $" ({T("ch.continue")})" : "");
    }

    /// <summary>The confirmation: every target by name, then what a sync peer changed that may have put computers into this
    /// selection, then the computers skipped as not confirmed by AD yet.</summary>
    private static string ConfirmText(string package, JsonObject pv)
    {
        static string Day(string s) => s[..Math.Min(16, s.Length)].Replace('T', ' ');
        List<string> parts = [T("dp.confirm", ("pkg", package), ("n", pv.Texts("ids").Count)), FirstNames(pv.Texts("names"))];
        if (pv.Kids("peer_collections") is { Count: > 0 } cols) parts.Add($"⚠ {T("dp.peer_cols")}\n{string.Join('\n', cols.Select(c => $"  {c.S("name")} ({Day(c.S("at"))})"))}");
        var tags = pv.Kids("peer_tags");
        if (pv.Int("peer_tags_total") is > 0 and var total)
            parts.Add($"⚠ {T("dp.peer_tags")}\n{string.Join('\n', tags.Select(x => $"  {x.S("computer")}: {x.S("tag")} ({Day(x.S("at"))})"))}" + (total > tags.Count ? "\n  " + T("dp.more", ("n", total - tags.Count)) : ""));
        if (pv.Texts("refused") is { Count: > 0 } refused) parts.Add(T("dp.skipped", ("names", string.Join(", ", refused))));
        return string.Join("\n\n", parts);
    }

    private List<DeployOption> DeployOptions(List<JsonObject> packages)
    {
        var numeric = StringComparer.Create(CultureInfo.InvariantCulture, CompareOptions.NumericOrdering);
        // the packages (installation chains) first, then the library's single installers, then the Windows updates
        return
        [
            .. packages.Where(p => p.Kids("steps").Count > 0).Select(p => new DeployOption(p.S("id"), $"{p.S("name")} {p.S("version")} — {T("ch.option", ("n", p.Kids("steps").Count))}", Steps: p.Kids("steps"))),
            .. packages.Where(p => p.S("kind") is not ("chain" or "winupdate")).SelectMany(p => p.Kids("files").Where(f => f.S("kind") == "installer" && ArgsField.Extension(f.S("path")).Length > 0)
                .Select(f => new DeployOption(p.S("id"), $"{p.S("name")} {(f.Truthy("version") ? f.S("version") : p.S("version"))} — {FileName(f.S("path"))}", f.S("path")))),
            .. packages.Where(p => p.S("kind") == "winupdate").OrderByDescending(p => p.S("os_build"), numeric).SelectMany(p => p.Kids("files").Where(f => IsUpdateFile(f.S("path")))
                .Select(f => new DeployOption(p.S("id"), $"{T("pk.wu.section")}: {p.S("name")} — {p.S("os_build")} ({p.S("version")})", f.S("path"), Update: true))),
        ];
    }

    /// <summary>Choose what to install and where. <paramref name="package"/> (and <paramref name="path"/>; none = its chain) and <paramref name="ids"/>: chosen when the dialog opens.</summary>
    internal async Task DeployDialog(string package = "", string path = "", IEnumerable<string>? ids = null)
    {
        List<JsonObject> packages = [];
        if (!await Guard(async () => packages = (await Task.Run(() => J.Obj(Service.PackagesStatus()))).Kids("packages"))) return;
        var options = DeployOptions(packages);
        if (options.Count == 0)
        {
            Toast(T("dp.no_installers"), bad: true);
            return;
        }
        // nothing is chosen in advance: no package (unless the caller names one) and no computer (unless the caller lists them)
        var option = options.Find(o => o.PackageId == package && (path.Length > 0 ? o.Path == path : o.Steps is not null));
        var comps = ByName();
        var sel = (ids ?? []).Where(State.ByGuid.ContainsKey).ToHashSet();
        HashSet<string> fleetSel = [], covered = [];
        var args = new ArgsField();
        var about = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        Button? go = null;
        void Chosen()
        {
            go!.IsEnabled = option is not null;
            args.View.IsVisible = option is { Update: false, Steps: null };
            about.Content = option switch
            {
                { Update: true } => Ui.Boxed(Ui.Row(6, Ui.Icon("patch", 14), Ui.Wrapped(T("dp.wu_hint"))), "Panel2", "BorderSoft", padding: new Thickness(10, 8)),
                { Steps: { } steps } => Ui.Boxed(Ui.Col(3, [Ui.Heading(T("ch.steps")), .. steps.Select((s, i) => Ui.Wrapped($"{i + 1}. {StepText(s)}"))]), "Panel2", "BorderSoft", padding: new Thickness(10, 4, 10, 8)),
                _ => null,
            };
            if (args.View.IsVisible) args.For(option!.Path);
        }
        var pick = Pick(options.Select((o, i) => new Choice(i.ToString(CultureInfo.InvariantCulture), o.Label)), option is null ? "" : options.IndexOf(option).ToString(CultureInfo.InvariantCulture), v =>
        {
            option = options[int.Parse(v, CultureInfo.InvariantCulture)];
            Chosen();
        });
        pick.PlaceholderText = T("dp.pick_package_ph");

        var count = Ui.Text("", "faint");
        void Count() => count.Text = T("dp.selected", ("n", sel.Union(covered).Count()));
        var list = new CheckList(g => (sel.Contains(g) || covered.Contains(g), covered.Contains(g)), (g, on) => { if (on) sel.Add(g); else sel.Remove(g); Count(); }, 230);
        var fleets = new CheckList(f => (fleetSel.Contains(f), false), (f, on) =>
        {
            if (on) fleetSel.Add(f);
            else fleetSel.Remove(f);
            covered = FleetMembers(fleetSel);
            list.Redraw();
            Count();
        }, 120);
        fleets.Show(FleetRows());
        var filter = Ui.Search(T("dp.filter"), 240);
        void DrawList()
        {
            var q = (filter.Text ?? "").Trim();
            list.Show([.. comps.Where(c => c.Name.Contains(q, StringComparison.CurrentCultureIgnoreCase)).Select(ComputerRow)]);
            Count();
        }
        void All(bool on)
        {
            foreach (var r in list.Rows)
            {
                if (on) sel.Add(r.Id);
                else sel.Remove(r.Id);
            }
            list.Redraw();
            Count();
        }
        filter.TextChanged += (_, _) => DrawList();
        var inventory = new CheckBox { Content = T("dp.refresh_inv") };
        var body = Ui.Col(8, Ui.Field(T("dp.installer"), pick), args.View, about);
        if (State.Fleets.Count > 0) body.Children.Add(Ui.Field(T("dp.collections"), fleets.View));
        body.Children.AddRange([Ui.Row(8, filter, count, Ui.Btn(T("dp.all"), () => All(true)), Ui.Btn(T("dp.none"), () => All(false))), list.View, inventory]);

        Layer? layer = null;
        async Task Start()
        {
            if (option is not { } o) return;
            if (sel.Count == 0 && fleetSel.Count == 0)
            {
                Toast(T("dp.pick_computers"), bad: true);
                return;
            }
            // the targets as the service sees them now (collection members fresh), with what a sync peer changed: exactly
            // the computers listed here are deployed to
            List<string> computers = [.. sel];
            List<long> fleetIds = [.. fleetSel.Select(f => long.Parse(f, CultureInfo.InvariantCulture))];
            var pv = J.Obj(await Task.Run(() => Service.DeploymentPreview(computers, fleetIds)));
            var targets = pv.Texts("ids");
            if (targets.Count == 0)
            {
                Toast(pv.Texts("refused") is { Count: > 0 } refused ? T("dp.skipped", ("names", string.Join(", ", refused))) : T("dp.pick_computers"), bad: true);
                return;
            }
            if (!await Confirm(ConfirmText(o.Label, pv), title: T("dp.new"))) return;
            var switches = o.Update ? "" : args.Text;
            layer!.Close();                                              // confirmed: the work goes on in the background
            await Deploy(inventory.IsChecked == true, targets, () => o.Steps is not null ? Service.StartChainDeployment(o.PackageId, targets) : Service.StartDeployment(o.PackageId, o.Path, switches, targets));
        }
        go = Ui.Btn(T("dp.start"), () => _ = Guard(async () =>
        {
            go!.IsEnabled = false;                                       // one start per dialog: no double submit
            try { await Start(); }
            finally { go.IsEnabled = option is not null; }
        }), primary: true);
        Chosen();
        DrawList();
        var schedule = Ui.Btn(T("sch.schedule"), () =>
        {
            layer!.Close();
            _ = ScheduleDialog(null, new SchedulePrefill(option?.Steps is not null ? "chain" : "install", option?.PackageId ?? "", option?.Path ?? "", [.. sel], [.. fleetSel]));
        }, "sync").Tip(T("sch.schedule_tip"));
        layer = Dialog(T("dp.new"), body, [Ui.Btn(T("d.cancel"), () => layer!.Close()), go], left: [schedule]);
    }

    /// <summary>Start the confirmed deployment (after reading the inventories again, when asked) and show it on its page.</summary>
    private async Task Deploy<TRow>(bool inventory, List<string> ids, Func<TRow> start)
    {
        var done = Busy(T("dp.preparing"));
        try
        {
            if (inventory)
            {
                var job = await Task.Run(() => ServiceJobs.Start(Service, "collect", ids: ids));
                Toast(T("dp.inv_running", ("n", ids.Count)));
                await Follow(job.Id);
            }
            _dpPicked = (long)J.Obj(await Task.Run(start)).Num("id")!;
        }
        finally
        {
            done();
        }
        Toast(T("dp.started"));
        if (State.Section == "deployments") await RefreshDeployments();
        else SetSection("deployments");
    }
}
