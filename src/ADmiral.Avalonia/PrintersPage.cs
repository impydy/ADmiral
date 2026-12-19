using System.Globalization;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Printers: network printers read over SNMP (toner level, page count, model), each with its own OIDs, a location and a note.
internal sealed partial class MainWindow
{
    private static readonly string[] PrinterOids = ["oid_model", "oid_toner", "oid_toner_max", "oid_pages", "oid_serial", "oid_status"];
    private static readonly Dictionary<string, string> PrinterDefaults = new()
    {
        ["oid_model"] = "1.3.6.1.2.1.25.3.2.1.3.1", ["oid_toner"] = "1.3.6.1.2.1.43.11.1.1.9.1.1", ["oid_toner_max"] = "1.3.6.1.2.1.43.11.1.1.8.1.1",
        ["oid_pages"] = "1.3.6.1.2.1.43.10.2.1.4.1.1", ["oid_serial"] = "1.3.6.1.2.1.43.5.1.1.17.1", ["oid_status"] = "1.3.6.1.2.1.25.3.5.1.1.1",
    };
    private static string ColorOids(string table) => string.Join(", ", Enumerable.Range(1, 4).Select(i => $"1.3.6.1.2.1.43.11.1.1.{table}.1.{i}"));
    private static readonly Color[] TonerColors = [Color.Parse("#3b82f6"), Color.Parse("#06b6d4"), Color.Parse("#d946ef"), Color.Parse("#eab308")];
    private static readonly Color[] TonerColorsCmyk = [Color.Parse("#9ca3af"), Color.Parse("#06b6d4"), Color.Parse("#d946ef"), Color.Parse("#eab308")];     // black, cyan, magenta, yellow

    private List<JsonObject> _printers = [];
    private long _printerPicked;
    private bool _printerBusy;
    private Action? _drawPrinters;

    private static string IpKey(string ip) => System.Net.IPAddress.TryParse(ip, out var a) && ip.Count(c => c == '.') == 3
        ? string.Join('.', a.GetAddressBytes().Select(b => b.ToString("D3", CultureInfo.InvariantCulture))) : "z" + ip;

    private static SvgView Mark(string icon, string tip) => Ui.Icon(icon, 14).Tip(tip);

    /// <summary>One meter per toner: green, orange below 25 %, red below 10 %.</summary>
    private static StackPanel TonerCell(JsonObject p)
    {
        var row = Ui.Row(8);
        var toner = p.Kids("toner");
        foreach (var x in toner)
        {
            if (x.Num("pct") is { } pct)
                row.Children.Add(Ui.Row(4, Ui.Meter(pct, toner.Count > 1 ? 30 : 90, 10, pct < 10 ? "Bad" : pct < 25 ? "Warn" : "Ok"), Ui.Text(x.S("pct") + "%")).Tip(x.S("oid")));
            else row.Children.Add(Ui.Text(T(x.Num("level") == -3 ? "pr.toner_some" : "pr.toner_unknown"), "faint").Tip(x.S("oid")));
        }
        if (p.S("error") is { Length: > 0 } err) row.Children.Add(Mark(toner.Count > 0 ? "dst_warn" : "dst_bad", err));
        return row;
    }

    private DockPanel PrintersPage()
    {
        var host = Host();
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("pr.col." + id), text, cell, Id: id);
        var table = new Table<JsonObject>(
        [
            C("ip", p => p.S("ip"), p =>
            {
                var row = Ui.Row(6, Ui.Icon("printer"), Ui.Text(p.S("ip")));
                if (p.Truthy("error") && p.Kids("toner").Count == 0) row.Children.Add(Mark("dst_bad", p.S("error")));
                return row;
            }) with { Key = p => IpKey(p.S("ip")) },
            C("model", p => p.S("model"), p =>
            {
                var row = Ui.Row(6, Ui.Text(p.S("model")));
                if (p.Truthy("status")) row.Children.Add(Ui.Text($"({T("pr.status." + p.S("status"))})", "faint"));
                return row;
            }),
            C("location", p => p.S("location")),
            C("toner", p => "", TonerCell) with { Key = p => p.Kids("toner").Select(x => x.Num("pct") ?? 101).DefaultIfEmpty(102).Min() },
            C("pages", p => p.Num("pages") is { } n ? Fmt.Number(n) : "") with { Num = true, Key = p => p.Num("pages") ?? -1 },
            C("note", p => p.S("note").Replace("\n", " · ", StringComparison.Ordinal)),
        ], StoredSort("prsort", "ip"))
        {
            Single = true, Sorted = s => State.Store.Set("prsort", s), Open = p => _ = PrinterHistory(p),
            Picked = sel => _printerPicked = sel.Count > 0 ? (long)sel[0].Num("id")! : 0,
            Menu = p =>
            [
                Ui.Item(T("pr.edit"), null, () => PrinterDialog(p)), Ui.Item(T("pr.hist"), null, () => _ = PrinterHistory(p)),
                Ui.Item(T("pr.poll_one"), "sync", () => _ = PollPrinters([(long)p.Num("id")!])), Ui.Item(T("pr.delete"), null, () => _ = DeletePrinter(p)),
            ],
        };
        void Draw()
        {
            var rows = _printers.Where(p => Passes("printers", p.S("ip"), p.S("model"), p.S("location"), p.S("note"), p.S("serial"))).ToList();
            table.Show(rows, p => p.Num("id") == _printerPicked);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T("pr.empty"));
            PageStatus(T("pr.count", ("n", rows.Count)));
        }
        _drawPrinters = Draw;
        Draw();
        // show what is stored at once, then read the printers
        _ = LoadPage(() => J.List(Service.PrinterList()), list =>
        {
            _printers = list;
            Draw();
            if (list.Count > 0) _ = PollPrinters(null);
        });
        return Page(Ui.PageHead("printer", T("nav.printers"), T("pr.sub"), Ui.Btn(T("pr.add"), () => PrinterDialog(null), primary: true),
            Ui.Btn(T("pr.scan"), PrinterScanDialog, "scan"), Ui.Btn(T("pr.poll"), () => _ = PollPrinters(null), "sync"), FilterBox("printers", T("pr.search"), Draw)), host);
    }

    private void MergePrinters(IEnumerable<JsonObject> changed)
    {
        foreach (var p in changed)
        {
            var i = _printers.FindIndex(x => x.S("id") == p.S("id"));
            if (i >= 0) _printers[i] = p;
            else _printers.Add(p);
        }
        if (State.Section == "printers") _drawPrinters?.Invoke();
    }

    private async Task PollPrinters(long[]? ids)
    {
        if (_printerBusy) return;
        _printerBusy = true;
        var done = Busy(T("pr.polling"));
        await Guard(async () => MergePrinters(await Task.Run(() => J.List(Service.PrinterPoll(ids)))));
        done();
        _printerBusy = false;
    }

    private async Task DeletePrinter(JsonObject p)
    {
        if (!await Confirm(T("pr.delete_confirm", ("ip", p.S("ip"))))) return;
        await Guard(async () =>
        {
            await Task.Run(() => Service.PrinterDelete((long)p.Num("id")!));
            _printers.RemoveAll(x => x.S("id") == p.S("id"));
            MergePrinters([]);
        });
    }

    // ------------------------------------------------------------------ history and forecast
    private async Task PrinterHistory(JsonObject p)
    {
        JsonObject? h = null;
        await Guard(async () => h = await Task.Run(() => J.Obj(Service.PrinterHistory((long)p.Num("id")!))));
        if (h is null) return;
        var title = T("pr.hist_title", ("ip", p.S("ip")));
        var days = h.Kids("days");
        if (days.Count == 0)
        {
            Dialog(title, Ui.Empty(T("pr.hist_none")));
            return;
        }
        static DateTime Day(string d) => DateTime.ParseExact(d, "yyyy-MM-dd", CultureInfo.InvariantCulture);
        static double? At(JsonObject d, int i) => d["toner"] is JsonArray a && i < a.Count && a[i] is { } v ? (double)v : null;
        var n = days.Max(d => (d["toner"] as JsonArray)?.Count ?? 0);
        var colors = n == 4 ? TonerColorsCmyk : TonerColors;
        var forecast = J.Rows((h["forecast"] as JsonObject)?["toner"] is JsonArray fa ? new JsonArray([.. fa.Select(f => f is JsonObject o ? o.DeepClone() : new JsonObject())]) : null).ToList();
        List<ChartLine> lines = [];
        var notes = Ui.Col(3);
        for (var i = 0; i < n; i++)
        {
            var pts = days.Where(d => At(d, i) is not null).Select(d => (X: Day(d.S("day")), Y: At(d, i)!.Value)).ToList();
            if (pts.Count == 0) continue;
            var color = colors[i % colors.Length];
            lines.Add(new ChartLine(color, pts));
            var f = i < forecast.Count ? forecast[i] : null;
            var name = n > 1 ? T("pr.toner_n", ("n", i + 1)) : T("pr.col.toner");
            string note;
            if (f.S("empty_on") is { Length: > 0 } empty)
            {
                DateTime end = Day(empty), cap = pts[^1].X.AddDays(90);               // the chart shows at most 90 days ahead
                lines.Add(new ChartLine(color, [pts[^1], end <= cap ? (end, 0) : (cap, pts[^1].Y * (1 - (cap - pts[^1].X) / (end - pts[^1].X)))], Dash: true));
                note = T("pr.hist_use", ("name", name), ("last", f.S("last")), ("per", f.S("per_day")), ("date", Fmt.Day(end)), ("days", f.S("days_left")));
            }
            else note = T("pr.hist_nofc", ("name", name), ("last", f.S("last") is { Length: > 0 } last ? last : "–"));
            notes.Children.Add(Ui.Row(6, new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(5), Background = new SolidColorBrush(color) }, Ui.Text(note, wrap: TextWrapping.Wrap)));
        }
        var body = Ui.Col(8, Ui.Text($"{T("pr.hist_n", ("n", days.Count))} · - - - {T("pr.hist_fc")}", "faint"));
        if (lines.Count > 0) body.Children.Add(new LineChart(lines, 0, 100, "%") { Height = 230 });
        body.Children.Add(notes);
        var pages = days.Where(d => d.Num("pages") is not null).Select(d => (X: Day(d.S("day")), Y: d.Num("pages")!.Value)).ToList();
        if (pages.Count > 0)
        {
            double max = pages.Max(x => x.Y), min = pages.Min(x => x.Y), pad = Math.Max(4, Math.Ceiling((max - min) * 0.1));
            var head = Ui.Row(6, Ui.Heading(T("pr.hist_pages")));
            if (h["forecast"].Num("pages_per_day") is { } ppd) head.Children.Add(Ui.Text(T("pr.hist_ppd", ("n", Fmt.Number(ppd))), "faint"));
            body.Children.AddRange([head, new LineChart([new ChartLine(TonerColors[0], pages)], Math.Max(0, min - pad), max + pad, "") { Height = 230 }]);
        }
        Dialog(title, body);
    }

    // ------------------------------------------------------------------ add, edit
    private static Grid TwoColumns(params Control[] parts)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, RowSpacing = 10 };
        for (var i = 0; i < parts.Length; i++)
        {
            if (i % 2 == 0) g.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            g.Children.Add(parts[i].At(i / 2, i % 2));
        }
        return g;
    }

    private static ComboBox SnmpVersion(string current, Action<string> changed) => Pick([new("2c", "v2c"), new("1", "v1")], current == "1" ? "1" : "2c", changed);

    private void PrinterDialog(JsonObject? p)
    {
        TextBox Box(string key, string fallback = "") => new() { Text = p is null ? fallback : p.S(key) };
        TextBox ip = Box("ip"), model = Box("model"), community = Box("community", "public"), location = Box("location");
        var note = Ui.Area(p.S("note"), 2);
        var version = p.S("version") == "1" ? "1" : "2c";
        var oids = PrinterOids.ToDictionary(k => k, k => Box(k, PrinterDefaults[k]).Cls("mono"));
        JsonObject Data()
        {
            var d = new JsonObject
            {
                ["ip"] = (ip.Text ?? "").Trim(), ["model"] = model.Text ?? "", ["location"] = location.Text ?? "", ["note"] = (note.Text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal),
                ["community"] = community.Text ?? "", ["version"] = version,
            };
            foreach (var (k, box) in oids) d[k] = box.Text ?? "";
            return d;
        }
        var preset = Pick([new("", ""), new("mono", T("pr.preset.mono")), new("color", T("pr.preset.color"))], "", v =>
        {
            if (v.Length == 0) return;
            oids["oid_toner"].Text = v == "color" ? ColorOids("9") : PrinterDefaults["oid_toner"];
            oids["oid_toner_max"].Text = v == "color" ? ColorOids("8") : PrinterDefaults["oid_toner_max"];
        });
        preset.Width = 200;
        var result = new SelectableTextBlock { TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center }.Cls("mono");
        void Say(string text, bool bad)
        {
            result.Text = text;
            if (bad) result.Res(TextBlock.ForegroundProperty, "Bad");
            else result.Res(TextBlock.ForegroundProperty, "Text");
        }
        var test = Ui.Btn(T("pr.test"), async void () =>
        {
            Say(T("pr.test_run"), false);
            try
            {
                var data = Data();
                var r = await Task.Run(() => J.Obj(Service.PrinterTest(data)));
                if (r.Truthy("error") && r["toner"] is null)
                {
                    Say(r.S("error"), true);
                    return;
                }
                static string Or(string s) => s.Length > 0 ? s : "–";
                var toner = string.Join(", ", r.Kids("toner").Select(x => x.Num("pct") is not null ? x.S("pct") + "%" : Or(x.S("level"))));
                Say(T("pr.test_res", ("model", Or(r.S("model"))), ("serial", Or(r.S("serial"))), ("status", r.Truthy("status") ? T("pr.status." + r.S("status")) : "–"), ("pages", Or(r.S("pages"))), ("toner", Or(toner)))
                    + (r.Truthy("error") ? "\n" + r.S("error") : ""), false);
            }
            catch (Exception exc) when (exc is not OutOfMemoryException)
            {
                Say(ErrorText(exc), true);
            }
        });
        var oidHead = new DockPanel { Margin = new Thickness(0, 8, 0, 0), Children = { Ui.Row(6, Ui.Text(T("pr.preset"), "faint"), preset).Docked(Dock.Right), Ui.Heading(T("pr.oid.title")) } };
        var body = Ui.Col(10,
            TwoColumns(Ui.Field(T("pr.f.ip"), ip), Ui.Field(T("pr.f.model"), model), Ui.Field(T("pr.f.community"), community), Ui.Field(T("pr.f.version"), SnmpVersion(version, v => version = v)), Ui.Field(T("pr.f.location"), location)),
            Ui.Field(T("pr.f.note"), note), oidHead, Ui.Wrapped(T("pr.oid.hint"), "faint"),
            TwoColumns([.. PrinterOids.Select(k => Ui.Field(T("pr." + k.Replace("oid_", "oid.", StringComparison.Ordinal)), oids[k]))]),
            new DockPanel { Children = { test.Docked(Dock.Left), new Border { Child = result, Margin = new Thickness(10, 0, 0, 0) } } });
        Layer? layer = null;
        layer = Dialog(T(p is null ? "pr.title_add" : "pr.title_edit"), body,
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T(p is null ? "d.add" : "d.save"), () => _ = Guard(async () =>
            {
                if (string.IsNullOrWhiteSpace(ip.Text))
                {
                    ip.Focus();
                    return;
                }
                var data = Data();
                var saved = J.Obj(await Task.Run(() => p is null ? Service.PrinterAdd(data) : Service.PrinterUpdate((long)p.Num("id")!, data)));
                layer!.Close();
                _printerPicked = (long)saved.Num("id")!;
                MergePrinters([saved]);
            }), primary: true),
        ], left: p is null ? null : [Ui.Btn(T("pr.hist"), () => _ = PrinterHistory(p))]);
        FocusSoon(ip);
    }

    // ------------------------------------------------------------------ IP range scan
    private sealed record PrinterScanSettings(string Range = "", string Community = "public", string Version = "2c", bool All = false);

    private void PrinterScanDialog()
    {
        var set = State.Store.Get("prscan", new PrinterScanSettings());
        void Save(PrinterScanSettings s) => State.Store.Set("prscan", set = s);
        List<JsonObject> found = [];
        var scanned = false;
        TextBox range = new() { Text = set.Range, PlaceholderText = "192.168.1.0/24" }, community = new() { Text = set.Community };
        var version = set.Version;
        var status = Ui.Text("", "faint", wrap: TextWrapping.Wrap);
        var result = Host();
        result.MinHeight = 120;
        Button? go = null;
        void Draw()
        {
            var rows = found.Where(r => set.All || r.Truthy("printer")).ToList();
            var table = new Table<JsonObject>(
            [
                new("", _ => "", r =>
                {
                    if (r.Truthy("known")) return Ui.Text(T("pr.scan.known"), "faint");
                    Button? b = null;
                    b = Ui.Btn(T("d.add"), () => _ = AddFound(r, b!));
                    b.Padding = new Thickness(8, 0);
                    return b;
                }),
                new(T("pr.scan.col.ip"), r => r.S("ip"), r => Ui.Row(6, Ui.Icon(r.Truthy("printer") ? "printer" : "scan"), Ui.Text(r.S("ip"))), Key: r => IpKey(r.S("ip"))), new(T("pr.scan.col.name"), r => r.S("name")),
                new(T("pr.scan.col.model"), r => r.S("model") + (r.Truthy("color") ? $" ({T("pr.scan.color")})" : "")), new(T("pr.scan.col.location"), r => r.S("location")),
                new(T("pr.scan.col.serial"), r => r.S("serial")), new(T("pr.scan.col.pages"), r => r.Num("pages") is { } n ? Fmt.Number(n) : "", Num: true),
            ]);
            table.View.MaxHeight = Math.Max(160, Bounds.Height * 0.45);
            table.Show(rows);
            result.Content = rows.Count > 0 ? table.View : scanned ? Ui.Empty(T("pr.scan.none")) : null;
        }
        async Task AddFound(JsonObject r, Button b)
        {
            b.IsEnabled = false;
            b.Content = T("pr.scan.adding");
            var data = new JsonObject { ["ip"] = r.S("ip"), ["community"] = set.Community, ["version"] = set.Version, ["model"] = r.S("model"), ["location"] = r.S("location") };
            if (r.Truthy("color"))
            {
                data["oid_toner"] = ColorOids("9");
                data["oid_toner_max"] = ColorOids("8");
            }
            await Guard(async () =>
            {
                var p = J.Obj(await Task.Run(() => Service.PrinterAdd(data)));
                r["known"] = p["id"]?.DeepClone();
                MergePrinters([p]);
            });
            Draw();
        }
        async Task Go()
        {
            var text = (range.Text ?? "").Trim();
            if (text.Length == 0)
            {
                range.Focus();
                return;
            }
            Save(set with { Range = text, Community = (community.Text ?? "").Trim() is { Length: > 0 } c ? c : "public", Version = version });
            go!.IsEnabled = false;
            status.Text = T("pr.scan.running");
            status.Res(TextBlock.ForegroundProperty, "Faint");
            scanned = false;
            found = [];
            Draw();
            try
            {
                var r = await Task.Run(() => J.Obj(Service.PrinterScan(set.Range, set.Community, set.Version)));
                found = r.Kids("found");
                scanned = true;
                status.Text = T("pr.scan.result", ("n", r.S("scanned")), ("p", found.Count(x => x.Truthy("printer"))), ("d", found.Count));
            }
            catch (Exception exc) when (exc is not OutOfMemoryException)
            {
                status.Text = ErrorText(exc);
                status.Res(TextBlock.ForegroundProperty, "Bad");
            }
            go.IsEnabled = true;
            Draw();
        }
        go = Ui.Btn(T("pr.scan.go"), () => _ = Go(), "scan", primary: true);
        go.VerticalAlignment = VerticalAlignment.Bottom;
        range.OnEnter(() => _ = Go());
        var all = Ui.Check(T("pr.scan.all"), set.All, on => { Save(set with { All = on }); Draw(); });
        Dialog(T("pr.scan.title"), Ui.Col(8,
            ConditionRow("2*,*,90,Auto", Ui.Field(T("pr.scan.range"), range), Ui.Field(T("pr.f.community"), community), Ui.Field(T("pr.f.version"), SnmpVersion(version, v => version = v)), go),
            Ui.Wrapped(T("pr.scan.hint"), "faint"), new DockPanel { Children = { all.Docked(Dock.Right), status } }, result), width: 1000);
        FocusSoon(range);
    }
}
