using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Software (installed programs and their versions) and vulnerabilities (CVEs that match them).
internal sealed partial class MainWindow
{
    private Table<JsonObject>? _software, _vulns;
    private string _softwarePicked = "", _vulnPicked = "", _severity = "";

    // ------------------------------------------------------------------ software
    private static string Spread(JsonObject s)
    {
        var v = s.Kids("versions");
        return string.Join(" · ", v.Select(x => $"{x.S("version")} ({x.S("devices")})")) + (s.Int("version_count") > v.Count ? " · …" : "");
    }

    private static string ChocoText(JsonNode? c) => c is null ? "" : c.Num("older") > 0 ? T("sw.choco_newer", ("v", c.S("latest")), ("n", c.S("older"))) : T("sw.choco_current", ("v", c.S("latest")));

    /// <summary>The newest stable Chocolatey version, and how many computers have an older one.</summary>
    private static Control ChocoCell(JsonNode? c)
    {
        if (c is null) return new Panel();
        var tip = T(c.Truthy("package_id") ? "sw.choco_tip" : "sw.choco_tip_name", ("id", c.S("id")), ("pkg", c.S("package_id")), ("at", c.Truthy("checked") ? Fmt.Date(c.S("checked")) : "–"));
        return c.Num("older") > 0 ? Ui.Row(0, Ui.Chip(ChocoText(c), "st-warn")).Tip(tip) : Ui.Text(ChocoText(c), "st-ok").Tip(tip);
    }

    private DockPanel SoftwarePage()
    {
        var host = Host();
        var choco = Service.ChocoEnabled;
        List<JsonObject> all = [];
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("swcol." + id), text, cell, Id: id);
        List<Col<JsonObject>> cols =
        [
            C("name", s => s.S("name"), s => Ui.Row(6, Ui.Icon("apps"), Ui.Text(s.S("name")))), C("publisher", s => s.S("publisher")),
            C("devices", s => s.S("devices")) with { Num = true }, C("version_count", s => s.S("version_count")) with { Num = true },
        ];
        if (choco) cols.Add(C("choco", s => ChocoText(s["choco"]), s => ChocoCell(s["choco"])) with { Key = s => s["choco"] is { } c ? 1 + (c.Num("older") ?? 0) : 0.0 });
        cols.Add(C("spread", Spread));
        var table = _software = new Table<JsonObject>(cols, StoredSort("swsort", "name"))
        {
            Single = true, Sorted = s => State.Store.Set("swsort", s), Open = s => OpenSoftware(s.S("key")), Picked = sel => _softwarePicked = sel.Count > 0 ? sel[0].S("key") : "",
        };
        void Draw()
        {
            var rows = all.Where(s => Passes("software", [s.S("name"), s.S("publisher"), .. s.Kids("versions").Select(v => v.S("version"))])).ToList();
            table.Show(rows, s => s.S("key") == _softwarePicked);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T("sw.empty"));
            PageStatus(T("sw.count", ("n", rows.Count)));
        }
        PageStatus(T("u.loading"));
        _ = LoadPage(() => J.List(Service.SoftwareList()), list => { all = list; Draw(); });
        return Page(Ui.PageHead("apps", T("nav.software"), T("sw.sub"),
            Ui.Btn(T("page.export"), () => _ = Guard(() => SaveText("ADmiral-software.csv", Csv(cols.Select(c => c.Header), table.Shown.Select(s => cols.Select(c => c.Text(s) ?? ""))))), "export"),
            Ui.Btn(T("tb.details"), () => { if (_softwarePicked.Length > 0) OpenSoftware(_softwarePicked); }, "details"), FilterBox("software", T("sw.search"), Draw)), host);
    }

    private void OpenSoftware(string key) => OpenWindow(new SoftwareWindow(this, [.. (_software?.Shown ?? []).Select(s => s.S("key"))], key));

    // ------------------------------------------------------------------ vulnerabilities
    /// <summary>CVEs without an affected version or older than 10 years are hidden (and not counted) unless asked for.</summary>
    internal bool ShowHiddenVulns
    {
        get => State.Store.Get("vuhidden", false);
        set => State.Store.Set("vuhidden", value);
    }

    internal static string HiddenReason(JsonObject v) => v.Truthy("hidden") ? T("vu.hidden_" + v.S("hidden_reason")) : "";
    internal static string Score(JsonObject v) => v.Num("score") is { } s ? Fmt.Dec(s, 1) : "";
    private static int Rank(JsonObject v) => v.S("severity") switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0 };

    internal TextBlock CveLink(string cve) => Ui.Link(cve, () => OpenUrl("https://nvd.nist.gov/vuln/detail/" + Uri.EscapeDataString(cve))).Tip(T("vu.open_nvd", ("cve", cve)));

    internal static Control Severity(JsonObject v) => Ui.Tag(T("sev." + v.S("severity")), v.S("severity") switch { "critical" => "Bad", "high" => "Warn", "medium" => "Text", _ => "Faint" }, v.S("severity") is "critical" or "high");
    internal static Control Kev(JsonObject v) => v.Truthy("kev") ? Ui.Badge("KEV").Tip(T("vu.kev_tip")) : new Panel();

    private Func<JsonObject, Control> VulnCell(Func<JsonObject, string> text) => v => Ui.Text(text(v), v.Truthy("hidden") ? "faint" : "").Tip(HiddenReason(v));

    private Col<JsonObject> VulnCol(string id) => id switch
    {
        "cve" => new("", v => v.S("cve"), v => Ui.Row(6, Ui.Icon("warn"), CveLink(v.S("cve")))),
        "score" => new("", Score, VulnCell(Score), Num: true, Key: v => v.Num("score") ?? -1, Desc: true),
        "severity" => new("", v => T("sev." + v.S("severity")), Severity, Key: v => Rank(v), Desc: true),
        "kev" => new("", v => v.Truthy("kev") ? "KEV" : "", Kev),
        "devices" => new("", v => v.S("devices"), VulnCell(v => v.S("devices")), Num: true, Key: v => v.Num("devices") ?? 0, Desc: true),
        _ => new Col<JsonObject>("", v => v.S(id), VulnCell(v => v.S(id))),
    } with { Header = T("vucol." + id), Id = id };

    internal Col<JsonObject>[] VulnCols(params string[] ids) => [.. ids.Select(VulnCol)];

    private DockPanel VulnsPage()
    {
        var host = Host();
        JsonObject? data = null;
        var cols = VulnCols("cve", "software", "range", "score", "severity", "kev", "devices", "published");
        var table = _vulns = new Table<JsonObject>(cols, StoredSort("vusort", "score", -1))
        {
            Single = true, Sorted = s => State.Store.Set("vusort", s), Open = v => OpenVuln(v.S("cve")), Picked = sel => _vulnPicked = sel.Count > 0 ? sel[0].S("cve") : "",
        };
        var cards = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        var status = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        void Draw()
        {
            if (data is not { } d) return;
            cards.Children.Clear();
            foreach (var (id, label, cls) in new[] { ("critical", "sev.critical", "st-bad"), ("high", "sev.high", "st-warn"), ("medium", "sev.medium", ""), ("low", "sev.low", ""), ("kev", "vu.kev", "st-bad") })
                cards.Children.Add(new Border { Margin = new Thickness(0, 0, 8, 0), Child = Ui.Col(0, Ui.Text(T(label), "muted", 11.5), Ui.Text(d["counts"].S(id), cls, 20)) }.Cls("vcard", _severity == id ? "on" : "").Clickable(() =>
                {
                    _severity = _severity == id ? "" : id;
                    Draw();
                }));
            var st = d["status"];
            status.Children.Clear();
            if (st.Truthy("error")) status.Children.Add(Ui.Text(st.S("error") + "   ", "st-bad"));
            status.Children.Add(Ui.Text(T("vu.coverage", ("mapped", d["coverage"].S("mapped")), ("total", d["coverage"].S("total"))) + " · "
                                        + (st.Truthy("fetched_at") ? T("vu.fetched", ("when", Fmt.Date(st.S("fetched_at")))) : T("vu.never")), "faint"));
            if (d["counts"].Num("hidden") > 0)
            {
                var hidden = Ui.Check(T("vu.show_hidden", ("n", d["counts"].S("hidden"))), ShowHiddenVulns, on => { ShowHiddenVulns = on; Draw(); }).Tip(T("vu.hidden_tip"));
                hidden.Margin = new Thickness(12, 0, 0, 0);
                status.Children.Add(hidden);
            }
            var items = d.Kids("items");
            var rows = items.Where(v => (ShowHiddenVulns || !v.Truthy("hidden")) && (_severity.Length == 0 || (_severity == "kev" ? v.Truthy("kev") : v.S("severity") == _severity))
                                        && Passes("vulns", v.S("cve"), v.S("software"), v.S("range"))).OrderBy(v => v.S("cve"), StringComparer.Ordinal).ToList();
            table.Show(rows, v => v.S("cve") == _vulnPicked);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T(items.Count > 0 ? "page.empty" : "vu.empty"));
            PageStatus(T("vu.count", ("n", rows.Count)));
        }
        PageStatus(T("u.loading"));
        _ = LoadPage(() => J.Obj(Service.Vulnerabilities()), d => { data = d; Draw(); });
        return Page(Ui.PageHead("warn", T("nav.vulns"), T("vu.sub"), Ui.Btn(T("vu.refresh"), () => _ = StartJob("vulns"), "sync"),
            Ui.Btn(T("page.export"), () => _ = Guard(() => SaveText("ADmiral-vulnerabilities.csv", Csv(cols.Select(c => c.Header), table.Shown.Select(v => cols.Select(c => c.Text(v) ?? ""))))), "export"),
            Ui.Btn(T("tb.details"), () => { if (_vulnPicked.Length > 0) OpenVuln(_vulnPicked); }, "details"), FilterBox("vulns", T("page.filter"), Draw)), Page(Ui.Col(0, cards, status), host));
    }

    internal void OpenVuln(string cve) => OpenWindow(new VulnWindow(this, [.. (_vulns?.Shown ?? []).Select(v => v.S("cve"))], cve));

    /// <summary>Install the newer library version on the affected computers (several at once), through the normal deployment.</summary>
    internal void FixDialog(JsonObject f, Action started)
    {
        var devices = f.Kids("devices");
        var files = f.Kids("files");
        var sel = devices.Select(x => x.S("guid")).ToHashSet();
        var file = files[0];
        var args = new ArgsField();
        args.For(file.S("path"));
        var pick = Pick(files.Select((x, i) => new Choice(i.ToString(System.Globalization.CultureInfo.InvariantCulture), x.S("name"))), "0", v =>
        {
            file = files[int.Parse(v, System.Globalization.CultureInfo.InvariantCulture)];
            args.For(file.S("path"));
        });
        var count = Ui.Text("", "faint");
        void Count() => count.Text = T("dp.selected", ("n", sel.Count));
        var list = new CheckList(g => (sel.Contains(g), false), (g, on) => { if (on) sel.Add(g); else sel.Remove(g); Count(); }, 260);
        list.Show([.. devices.Select(x => new CheckRow(x.S("guid"), x.S("name"), $"{x.S("version")} → {f.S("version")}"))]);
        void All(bool on)
        {
            sel.Clear();
            if (on) sel.UnionWith(list.Rows.Select(r => r.Id));
            list.Redraw();
            Count();
        }
        Count();
        var inventory = new CheckBox { Content = T("dp.refresh_inv") };
        Layer? layer = null;
        layer = Dialog(T("vu.fix_title", ("pkg", f.S("package_name")), ("ver", f.S("version"))), Ui.Col(8, Ui.Wrapped(T("vu.fix_hint"), "faint"), Ui.Field(T("dp.installer"), pick), args.View,
            Ui.Row(8, count, Ui.Btn(T("dp.all"), () => All(true)), Ui.Btn(T("dp.none"), () => All(false))), list.View, inventory),
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("dp.start"), () => _ = Guard(async () =>
            {
                if (sel.Count == 0)
                {
                    Toast(T("dp.pick_computers"), bad: true);
                    return;
                }
                var label = $"{f.S("package_name")} {f.S("version")} — {file.S("name")}";
                if (!await Confirm(T("dp.confirm", ("pkg", label), ("n", sel.Count)))) return;
                List<string> ids = [.. sel];
                string path = file.S("path"), switches = args.Text;
                layer!.Close();
                started();
                await Deploy(inventory.IsChecked == true, ids, () => Service.StartDeployment(f.S("package_id"), path, switches, ids));
            }), primary: true),
        ]);
    }
}

/// <summary>One program: its versions, the computers that have it, the vulnerabilities that match it.</summary>
internal sealed class SoftwareWindow : DetailWindow
{
    private static string _lastCat = "versions";
    private JsonObject? _d;

    public SoftwareWindow(MainWindow main, List<string> list, string key) : base(main, list, key, _lastCat)
    {
        AddSteps("sw.prev", "sw.next");
        AddSep();
        AddTool("uninstall", "delete", "un.btn", _ => Main.UninstallDialog(_d!, () => Layer?.Close()));
        AddSep();
        AddTool("close", "back", "cw.close", _ => Layer?.Close(), needsData: false);
    }

    protected override bool Loaded => _d is not null;
    protected override void Forget() => _d = null;
    protected override void CatChosen(string id) => _lastCat = id;

    public override async Task LoadAsync()
    {
        var key = Key;
        JsonObject? data = null;
        await Main.Guard(async () => data = await Task.Run(() => J.Obj(Main.Service.SoftwareDetail(key))));
        if (data is null || key != Key) return;
        var d = _d = data;
        var versions = d.Kids("all_versions").Count;
        DrawTitle("sw.title", "name", d.S("name"));
        DrawCats([
            ("versions", "apps", T("sw.cat.versions"), versions, false), ("devices", "computers", T("sw.cat.devices"), d.Int("devices"), false),
            ("vulns", "warn", T("sw.cat.vulns"), d.Kids("vulnerabilities").Count(v => !v.Truthy("hidden")), false),
        ]);
        DrawHead("apps", false, Ui.Text(d.S("name"), size: 15), Ui.Text(d.S("publisher"), "faint"), Ui.Text(d.Truthy("cpe") ? T("sw.cpe", ("cpe", d.S("cpe"))) : T("sw.no_cpe"), "faint"));
        Status.Text = T("sw.status", ("devices", d.S("devices")), ("versions", versions));
        DrawContent();
    }

    private sealed record Device(string Guid, string Name, string Version);

    protected override void DrawContent()
    {
        if (_d is not { } d) return;
        NewPage();
        Content.Content = new Border { Padding = new Thickness(12, 8, 12, 12), Child = Cat switch { "versions" => Versions(d), "devices" => Devices(d), _ => Vulns(d) } };
    }

    private Control Versions(JsonObject d)
    {
        var rows = d.Kids("all_versions");
        var max = Math.Max(1, rows.Select(v => v.Kids("devices").Count).DefaultIfEmpty(1).Max());
        return List(rows, true, F("t.version", "version"), new("sw.devices", v => v.Kids("devices").Count.ToString(Culture), Num: true),
                    new("sw.share", _ => "", v => Ui.Meter(100.0 * v.Kids("devices").Count / max, 110, 10), Key: v => v.Kids("devices").Count));
    }

    private Control Devices(JsonObject d) =>
        List<Device>([.. d.Kids("all_versions").SelectMany(v => v.Kids("devices").Select(x => new Device(x.S("guid"), x.S("name"), v.S("version"))))], true,
            new("t.computer", x => x.Name, x => Ui.Link(x.Name, () =>
            {
                Layer?.Close();
                Main.SetSection("devices");
                Main.OpenComputer(x.Guid);
            })), new("t.version", x => x.Version));

    private Control Vulns(JsonObject d)
    {
        var all = d.Kids("vulnerabilities");
        var rows = all.Where(v => Main.ShowHiddenVulns || !v.Truthy("hidden")).ToList();
        var cols = Main.VulnCols("cve", "score", "severity", "kev", "range", "devices").Select(c => c with { Header = "vucol." + c.Id }).ToArray();
        var table = d.Truthy("cpe") || rows.Count > 0 ? OpenList(rows, true, v => Main.OpenVuln(v.S("cve")), cols) : Ui.Empty(T("sw.no_cpe_help"));
        var hidden = all.Count(v => v.Truthy("hidden"));
        if (hidden == 0) return table;
        return new DockPanel
        {
            Children =
            {
                Ui.Check(T("vu.show_hidden", ("n", hidden)), Main.ShowHiddenVulns, on => { Main.ShowHiddenVulns = on; DrawContent(); }).Tip(T("vu.hidden_tip")).Docked(Dock.Top), table,
            },
        };
    }
}

/// <summary>One vulnerability: its data and the computers with an affected program version; installs a newer library version there.</summary>
internal sealed class VulnWindow : DetailWindow
{
    private JsonObject? _d;

    public VulnWindow(MainWindow main, List<string> list, string cve) : base(main, list, cve, "cve")
    {
        AddSteps("sw.prev", "sw.next");
        AddTool("copy", "copy", "tb.copy", b => _ = Main.Guard(() => Main.CopyText(Key, 1)));
        AddSep();
        AddTool("close", "back", "cw.close", _ => Layer?.Close(), needsData: false);
    }

    protected override bool Loaded => _d is not null;
    protected override void Forget() => _d = null;

    public override async Task LoadAsync()
    {
        var cve = Key;
        JsonObject? data = null;
        await Main.Guard(async () => data = await Task.Run(() => J.Obj(Main.Service.Vulnerability(cve))));
        if (data is null || cve != Key) return;
        var d = _d = data;
        DrawTitle("vu.title", "cve", d.S("cve"));
        DrawCats([("cve", "warn", T("vu.sec.cve"), -1, false)]);
        var name = Main.CveLink(d.S("cve"));
        name.FontSize = 15;
        DrawHead("warn", false, name, Ui.Row(8, MainWindow.Severity(d), MainWindow.Kev(d)), Ui.Text(T("vu.probably"), "faint"));
        Status.Text = T("vu.devices_n", ("n", d.S("devices")));
        DrawContent();
    }

    protected override void DrawContent()
    {
        if (_d is not { } d) return;
        var left = Ui.Col(0, Section("vu.sec.cve"), Field(T("vucol.score"), MainWindow.Score(d)), Field(T("vucol.severity"), Ui.Row(0, MainWindow.Severity(d))), Field(T("vucol.kev"), Fmt.YesNo(d.Truthy("kev"))),
            Field(T("vucol.published"), d.S("published")), Field(T("vucol.range"), d.S("range")), Field(T("vu.summary"), d.S("summary"), wrap: true), Field(T("vu.nvd"), Main.CveLink(d.S("cve"))));
        if (d.Truthy("hidden")) left.Children.Add(Field(T("vu.hidden"), MainWindow.HiddenReason(d)));
        var right = Ui.Col(0, Section("vu.sec.affected"));
        foreach (var a in d.Kids("affected"))
        {
            var box = Ui.Col(4);
            foreach (var v in a.Kids("versions"))
            {
                var line = new WrapPanel();
                var ver = Ui.Text(v.S("version") + " – ");
                ver.FontWeight = FontWeight.Bold;
                line.Children.Add(ver);
                var devices = v.Kids("devices");
                for (var i = 0; i < devices.Count; i++)
                {
                    var x = devices[i];
                    line.Children.Add(Ui.Row(0, Ui.Link(x.S("name"), () => Main.OpenComputer(x.S("guid"))), Ui.Text(i < devices.Count - 1 ? ", " : "")));       // closing the computer returns here
                }
                box.Children.Add(line);
            }
            foreach (var f in a.Kids("fixes"))
            {
                var label = T("vu.fix_btn", ("pkg", f.S("package_name")), ("ver", f.S("version")), ("n", f.Kids("devices").Count));
                var b = new Button { Content = new DockPanel { Children = { Ui.Icon("rocket").Docked(Dock.Left), new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(6, 0, 0, 0) } } } }.Cls("btn", "primary");
                b.HorizontalAlignment = HorizontalAlignment.Left;
                b.Click += (_, _) => Main.FixDialog(f, () => Layer?.Close());
                box.Children.Add(b);
            }
            right.Children.Add(Field(a.S("name"), box));
        }
        Content.Content = Form(left, right);
    }
}
