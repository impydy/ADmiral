using System.Globalization;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>Everything known about one computer: toolbar, categories, fields / tables (port of app.js "computer window").</summary>
internal sealed class ComputerWindow
{
    private static readonly (string Id, string Icon)[] Cats =
    [
        ("computer", "computer"), ("ad_groups", "group"), ("apps", "apps"), ("disks", "disk"), ("monitors", "monitor"), ("nics", "nic"), ("hotfixes", "patch"),
        ("services", "services"), ("local_admins", "admin"), ("local_users", "user"), ("local_groups", "group"), ("ad_users", "users"), ("logons", "log"),
        ("ports", "ping"), ("collections", "coll_stat"), ("tags", "tag"),
    ];

    // monitors report their maker as a 3-letter PnP id (EDID); the well-known ones by name
    private static readonly Dictionary<string, string> Vendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ACR"] = "Acer", ["AOC"] = "AOC", ["AUO"] = "AU Optronics", ["AUS"] = "ASUS", ["BNQ"] = "BenQ", ["BOE"] = "BOE", ["CMN"] = "Innolux", ["DEL"] = "Dell",
        ["EIZ"] = "EIZO", ["ENC"] = "EIZO", ["FUS"] = "Fujitsu", ["GSM"] = "LG", ["HPN"] = "HP", ["HWP"] = "HP", ["IVM"] = "iiyama", ["LEN"] = "Lenovo",
        ["LGD"] = "LG Display", ["MSI"] = "MSI", ["NEC"] = "NEC", ["PHL"] = "Philips", ["SAM"] = "Samsung", ["SDC"] = "Samsung Display", ["SHP"] = "Sharp",
        ["SNY"] = "Sony", ["VSC"] = "ViewSonic", ["MEI"] = "Panasonic", ["APP"] = "Apple", ["HKC"] = "HKC",
    };

    // WmiMonitorConnectionParams.VideoOutputTechnology
    private static readonly Dictionary<uint, string> Connections = new()
    {
        [0] = "VGA", [1] = "S-Video", [2] = "Composite", [3] = "Component", [4] = "DVI", [5] = "HDMI", [6] = "LVDS", [8] = "D-Jpn", [9] = "SDI", [10] = "DisplayPort",
        [11] = "DisplayPort (embedded)", [12] = "UDI", [13] = "UDI (embedded)", [14] = "SDTV", [15] = "Miracast", [16] = "Indirect (wired)", [17] = "Indirect (virtual)",
    };

    private const uint InternalPanel = 0x80000000;
    private static string _lastCat = "computer";

    private readonly MainWindow _main;
    private readonly List<string> _list;
    private readonly Dictionary<string, Button> _tools = [];
    private readonly TextBlock _title = Ui.Text(""), _status = Ui.Text("", size: 12.5);
    private readonly ListBox _cats = new ListBox().Cls("plain", "cats");
    private readonly ContentControl _head = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch };
    private readonly ContentControl _msg = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch };
    private readonly ContentControl _content = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
    private string _guid, _cat = _lastCat;
    private bool _drawing;
    private Comp? _c;

    public Border Root { get; }
    public Layer? Layer { get; set; }

    public ComputerWindow(MainWindow main, List<string> list, string guid)
    {
        _main = main;
        _list = list;
        _guid = guid;
        var x = new Button { Content = "✕" }.Cls("x");
        x.Click += (_, _) => Layer?.Close();
        Avalonia.Automation.AutomationProperties.SetName(x, T("d.close"));

        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 1 };
        void Add(string id, string icon, string label, Action<Button> click, bool needsData = true)
        {
            _tools[id] = Ui.ToolButton(icon, T(label), b => { if (_c is not null || !needsData) click(b); }).Cls("tight");
            bar.Children.Add(_tools[id]);
        }
        Add("scan", "scan", "cw.scan", b => _ = _main.StartJob("full", [_guid]));
        Add("ping", "ping", "m.scan_ping", b => _ = _main.StartJob("scan", [_guid]));
        Add("ra", "ra", "cw.ra", _ => Tool(() => _main.Service.RemoteAssist(_c!.Name)));
        Add("events", "log", "cw.events", _ => Tool(() => _main.Service.EventViewer(_c!.Host)));
        Add("mmc", "admin", "cw.mmc", _ => Tool(() => _main.Service.ComputerManagement(_c!.Host)));
        bar.Children.Add(Ui.ToolSep());
        Add("prev", "prev", "cw.prev", _ => Step(-1), needsData: false);
        Add("next", "next", "cw.next", _ => Step(1), needsData: false);
        bar.Children.Add(Ui.ToolSep());
        Add("power", "refresh", "m.power", b =>
        {
            var m = new MenuFlyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
            foreach (var i in _main.PowerItems([_guid])) m.Items.Add(i);
            m.ShowAt(b);
        });
        Add("allow", "block", "cw.toggle_disallow", b => _ = _main.SetAllowScan([_guid], !_c!.AllowScan));
        Add("copy", "copy", "tb.copy", b => _ = _main.Guard(() => _main.CopyText(_c!.Host, 1)));
        Add("print", "printer", "cw.print", _ => _main.Todo());
        bar.Children.Add(Ui.ToolSep());
        Add("close", "back", "cw.close", _ => Layer?.Close(), needsData: false);

        _cats.SelectionChanged += (_, _) =>
        {
            if (_drawing || _cats.SelectedItem is not ListBoxItem { Tag: string id }) return;
            _cat = _lastCat = id;
            DrawContent();
        };
        var body = new Grid { ColumnDefinitions = new ColumnDefinitions("230,*"), ColumnSpacing = 6, Margin = new Thickness(6) };
        body.Children.AddRange([_cats, Ui.Boxed(new DockPanel
        {
            Children = { Ui.Boxed(_head, "Panel", "BorderSoft", new Thickness(0, 0, 0, 1), new Thickness(12, 8)).Docked(Dock.Top), _msg.Docked(Dock.Bottom), _content },
        }).At(0, 1)]);
        Root = Ui.Boxed(new DockPanel
        {
            Children =
            {
                Ui.Boxed(new DockPanel { Children = { x.Docked(Dock.Right), _title } }, "Bar", "BorderSoft", new Thickness(0, 0, 0, 1), new Thickness(12, 6, 4, 6)).Docked(Dock.Top),
                Ui.Boxed(new ScrollViewer { Content = bar, HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled },
                         "Bar", lines: new Thickness(0, 0, 0, 1), padding: new Thickness(6, 4)).Docked(Dock.Top),
                Ui.Boxed(_status, "Win", lines: new Thickness(0, 1, 0, 0), padding: new Thickness(10, 3)).Docked(Dock.Bottom),
                body,
            },
        }, "Win", "Accent");
        Root.BoxShadow = BoxShadows.Parse("0 10 40 0 #66000000");
    }

    private void Tool(Action start) => _ = _main.Guard(() => Task.Run(start));

    public void Step(int d)
    {
        var i = _list.IndexOf(_guid) + d;
        if (i < 0 || i >= _list.Count) return;
        _guid = _list[i];
        _c = null;                        // nothing may act on the previous computer meanwhile
        _ = LoadAsync();
    }

    public async Task LoadAsync()
    {
        var guid = _guid;
        JsonObject? data = null;
        await _main.Guard(async () => data = await Task.Run(() => J.Obj(_main.Service.Computer(guid))));
        if (data is null || guid != _guid) return;
        _c = new Comp(data);
        Draw(_c);
    }

    private static List<JsonObject> Items(Comp c, string key) => [.. J.Rows(c.Data["items"] is JsonObject o ? o[key] : null)];
    private static List<JsonObject> Accounts(Comp c, bool local) => [.. Items(c, "user_accounts").Where(a => a.S("type") == "local" == local)];
    private static List<string> Texts(JsonNode? n) => [.. (n as JsonArray ?? []).Select(J.Text)];

    private static int Count(Comp c, string cat) => cat switch
    {
        "computer" => -1, "ad_groups" => Texts(c.Data["member_of"]).Count, "ports" => c.Ports.Count, "collections" => J.Rows(c.Data["fleets"]).Count(),
        "tags" => c.Tags.Count, "local_users" => Accounts(c, true).Count, "ad_users" => Accounts(c, false).Count, _ => Items(c, cat).Count,
    };

    private void Draw(Comp c)
    {
        var i = _list.IndexOf(_guid);
        _title.Text = T("cw.title", ("name", c.Name), ("i", i + 1), ("n", _list.Count));
        _tools["prev"].IsEnabled = i > 0;
        _tools["next"].IsEnabled = i < _list.Count - 1;
        _tools["scan"].IsEnabled = _tools["ping"].IsEnabled = !_main.State.JobRunning && c.AllowScan;
        _tools["events"].IsEnabled = _tools["mmc"].IsEnabled = c.Online == true;
        _tools["events"].Tip(T(c.Online == true ? "cw.events_tip" : "cw.events_offline"));
        _tools["mmc"].Tip(T(c.Online == true ? "cw.mmc_tip" : "cw.mmc_offline"));
        _tools["allow"].Content = Ui.ToolButton(c.AllowScan ? "block" : "scan", T(c.AllowScan ? "cw.toggle_disallow" : "cw.toggle_allow"), _ => { }).Content is Control inner ? Detach(inner) : null;

        _drawing = true;
        var cats = Cats.Select(x =>
        {
            var n = Count(c, x.Id);
            var dim = n == 0 && x.Id != "tags";
            var row = new DockPanel { Margin = new Thickness(8, 3) };
            if (n > 0) row.Children.Add(Ui.Text(n.ToString(Culture), "faint", 12).Docked(Dock.Right));
            var label = Ui.Text(T("cw.cat." + x.Id));
            if (dim) label.Res(TextBlock.ForegroundProperty, "Disabled");
            row.Children.Add(Ui.Row(7, Ui.Icon(x.Icon, 18, dim), label));
            return new ListBoxItem { Content = row, Tag = x.Id };
        }).ToList();
        _cats.ItemsSource = cats;
        _cats.SelectedItem = cats.Find(x => (string)x.Tag! == _cat);
        _drawing = false;

        var (cls, text) = c.ScanStatus(_main.State.Phase(c));
        _head.Content = new DockPanel
        {
            Children = { Ui.Row(12, Ui.Online(c), Ui.Text(text, cls)).Docked(Dock.Right), Ui.Row(10, Ui.Icon(c.IsServer ? "server" : "computer", 30, c.Online == false), Ui.Text(c.Name, size: 15)) },
        };
        var err = c.S("collect_error");
        _msg.Content = !c.AllowScan ? Ui.Callout(T("cw.scan_disabled"))
            : c.ScanState == "failed" ? Ui.Callout(T("cw.scan_failed", ("err", err)), "warn", bad: true)
            : c.ScanState == "partial" ? Ui.Callout(T("cw.partial", ("err", err)), "warn")
            : c.S("collected_at").Length == 0 ? Ui.Callout(T("cw.never")) : null;
        _status.Text = c.S("collected_at") is { Length: > 0 } at ? $"{T("f.success")}: {Fmt.Date(at)}" : "";
        DrawContent();
    }

    // the content of a throw-away button becomes the content of the real one
    private static Control Detach(Control c)
    {
        if (c.Parent is ContentControl p) p.Content = null;
        return c;
    }

    private void DrawContent()
    {
        if (_c is { } c) _content.Content = _cat == "computer" ? Fields(c) : new Border { Padding = new Thickness(12, 8, 12, 12), Child = CatPage(c) };
    }

    // ------------------------------------------------------------------ the "Computer" page
    private static ScrollViewer Fields(Comp c)
    {
        string S(string k) => c.S(k);
        string I(string k) => c.I(k);
        string D(string iso) => Fmt.Date(iso);
        string Yn(string k) => I(k).Length == 0 ? "" : Fmt.YesNo(c.Inv.Truthy(k));
        string Smb(string k) => I(k).Length == 0 ? c.Inv is null ? "" : T("v.unknown") : Yn(k);
        static string Or(params string[] v) => v.FirstOrDefault(x => x.Length > 0) ?? "";
        var sec = c.Data["security"];
        StackPanel left = new(), right = new();
        var at = left;
        void Head(string key) => at.Children.Add(Ui.Text(T(key), "fsec"));
        void F(string key, string value, string cls = "", string prefix = "", bool mono = false, bool wrap = false)
        {
            var label = new TextBlock { Text = prefix + T(key), TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }.Tip(T(key));
            var text = new SelectableTextBlock { Text = value, TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis }.Cls(mono ? "mono" : "").Tip(value);
            if (cls.Length > 0) text.Res(TextBlock.ForegroundProperty, cls switch { "st-ok" => "Ok", "st-bad" => "Bad", "st-warn" => "Warn", "muted" => "Muted", _ => "Faint" });
            Control shown = key == "f.online" ? Ui.Online(c) : text;
            var box = Ui.Boxed(shown, "Field", "FieldBorder", padding: new Thickness(6, 2));
            box.MinHeight = 23;
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("196,*"), ColumnSpacing = 8, Margin = new Thickness(0, 0, 0, 4) };
            row.Children.AddRange([label, box.At(0, 1)]);
            at.Children.Add(row);
        }
        Head("cw.general");
        F("f.name", c.Name); F("f.description", S("description")); F("f.host", S("dns_hostname")); F("f.added", D(S("added")));
        F("f.online", "");
        F("f.uptime", Fmt.Uptime(c.Data.Num("uptime_s"))); F("f.boot", D(I("last_boot"))); F("f.user", I("logged_on_user")); F("f.display_name", I("user_display_name"), prefix: "↳ ");
        F("f.ip", Or(I("ip_address"), S("ip"))); F("f.mac", I("mac_address"), mono: true); F("f.tz", I("time_zone"));
        Head("cw.os");
        F("f.os", c.OsShort); F("f.os_name", Or(I("os_caption"), S("os"))); F("f.os_version", Or(I("os_version"), S("os_version")));
        F("f.release", Or(string.Join(' ', new[] { I("os_display_version"), I("os_build") is { Length: > 0 } b ? $"({b})" : "" }.Where(v => v.Length > 0)), I("os_service_pack") is { Length: > 0 } sp and not "0" ? "SP" + sp : ""));
        F("f.installed", D(I("os_installed"))); F("f.os_serial", I("os_serial")); F("f.system_drive", I("system_drive")); F("f.arch", I("os_architecture")); F("f.ps", I("powershell_version"));
        F("f.smb1s", Smb("smb1_server")); F("f.smb1c", Smb("smb1_client")); F("f.ie", I("ie_version")); F("f.reboot", Yn("pending_reboot"));

        at = right;
        Head("cw.ad");
        F("f.parent", Or(string.Join('/', c.Ou.Split('/').Skip(1)), c.Ou)); F("f.description", S("description")); F("f.domain", Or(I("domain"), c.Ou.Split('/')[0]));
        F("f.dc", I("domain_controller")); F("f.location", S("location")); F("f.last_logon", D(S("last_logon"))); F("f.created", D(S("created")));
        F("f.account", T(c.Enabled ? "v.enabled" : "v.disabled")); F("f.dn", S("dn"), mono: true);
        Head("cw.system");
        F("f.manufacturer", I("manufacturer")); F("f.model", I("model")); F("f.memory", Fmt.Gb(c.Inv.Num("memory_gb")));
        F("f.cpu", I("cpu").Length == 0 ? "" : I("cpu") + (I("cpu_cores") is { Length: > 0 } cores and not "0" ? $" ({(c.Inv.Num("cpu_count") > 1 ? I("cpu_count") + "× " : "")}{cores} core)" : ""));
        F("f.chassis", I("chassis")); F("f.serial", I("serial")); F("f.bios_version", I("bios_version")); F("f.bios_manufacturer", I("bios_manufacturer")); F("f.asset", I("bios_asset_tag"));
        F("f.family", I("family")); F("f.version", I("product_version")); F("f.sku", I("sku"));
        Head("cw.updates");
        F("sec.state", c.SecurityState.Text, c.SecurityState.Class); F("sec.installed", sec.S("installed")); F("sec.latest", sec.S("latest"));
        F("sec.released", sec.S("released") is { Length: > 0 } rel ? $"{rel} ({sec.S("month")})" : ""); F("f.reboot", Yn("pending_reboot"));
        Head("cw.scanning");
        var (cls, status) = c.ScanStatus(null);
        F("f.allow_scan", Fmt.YesNo(c.AllowScan)); F("f.success", c.ScanState != "failed" || c.Inv is not null ? D(S("collected_at")) : ""); F("f.attempt", D(S("last_scan_attempt")));
        F("f.status", status, cls);
        if (S("collect_error").Length > 0) F("f.error", S("collect_error"), wrap: true);
        if (I("collected_via") == "file") F("f.via", T("v.via_file"));
        F("f.reach", D(S("scanned_at"))); F("f.ports", string.Join(", ", c.Ports.Select(p => $"{p} {Fmt.Ports.GetValueOrDefault(p)}".Trim())));

        var form = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 26, Margin = new Thickness(12, 0, 16, 14) };
        form.Children.AddRange([left, right.At(0, 1)]);
        return new ScrollViewer { Content = form };
    }

    // ------------------------------------------------------------------ the other pages
    private Control CatPage(Comp c)
    {
        switch (_cat)
        {
            case "ad_groups":
                return List(Texts(c.Data["member_of"]), false, new("t.group", g => g.Split(',')[0] is var n && n.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? n[3..] : n), new("t.dn", g => g));
            case "apps":
                return List(Items(c, "apps"), true, F("t.app", "name"), F("t.version", "version"), F("t.publisher", "publisher"), new("t.installed_on", a => InstallDate(a.S("installed"))), F("t.arch", "arch"));
            case "disks":
                var disks = List(Items(c, "disks"), false, F("t.drive", "drive"), F("t.label", "label"), F("t.fs", "file_system"), new("t.size", d => Fmt.Gb(d.Num("size_gb")), Num: true),
                    new("t.free", d => Fmt.Gb(d.Num("free_gb")), Num: true), new("t.used", d => Used(d) + "%", d => Ui.Row(6, Ui.Meter(Used(d), 110, 10, Used(d) > 90 ? "Bad" : "Accent"), Ui.Text(Used(d) + "%"))));
                return Bitlocker(c) is { } bl ? new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*"), Children = { disks, BitlockerHead().At(1), bl.At(2) } } : disks;
            case "nics":
                return List(Items(c, "nics"), false, F("t.adapter", "name"), F("t.ip", "ip"), F("t.mac", "mac"), F("t.gateway", "gateway"), F("t.dns", "dns"), new("t.dhcp", n => Fmt.YesNo(n.Bool("dhcp"))));
            case "hotfixes":
                return List(Items(c, "hotfixes"), true, F("t.kb", "id"), F("t.desc", "description"), F("t.installed_on", "installed_on"), F("t.installed_by", "installed_by"));
            case "services":
                return List(Items(c, "services"), true, F("t.service", "name"), F("t.display", "display_name"), F("t.state", "state"), F("t.start", "start_mode"), F("t.account", "account"));
            case "local_admins":
                return List(Items(c, "local_admins"), false, F("t.member", "name"), F("t.type", "type"), F("t.source", "source"));
            case "local_users":
                return List(Accounts(c, true), true, F("t.account", "name"), F("t.full_name", "full_name"), new("t.enabled", a => a.Bool("enabled") is { } e ? Fmt.YesNo(e) : ""),
                    new("t.last_use", a => Fmt.Date(a.S("last_use"))), F("t.profile", "profile"), F("t.sid", "sid"));
            case "ad_users":
                return List(Accounts(c, false), true, new("t.account", a => WithDomain(a, "name")), new("t.last_use", a => Fmt.Date(a.S("last_use"))), F("t.profile", "profile"), F("t.sid", "sid"));
            case "local_groups":
                return List(Items(c, "local_groups"), true, F("t.group", "name"), F("t.desc", "description"), new("t.member_count", g => g.S("member_count"), Num: true), F("t.members", "members"));
            case "monitors":
                return List(Items(c, "monitors"), false, new("t.monitor", MonitorName), new("t.manufacturer", m => Vendors.TryGetValue(m.S("manufacturer"), out var v) ? $"{v} ({m.S("manufacturer")})" : m.S("manufacturer")),
                    F("t.serial", "serial"), new("t.size_in", m => m.Truthy("size_in") ? $"{m.S("size_in")}\" ({m.S("width_cm")} × {m.S("height_cm")} cm)" : ""),
                    new("t.connection", Connection), new("t.made", m => m.Truthy("year") ? m.S("year") + (m.Truthy("week") ? $" / {m.S("week")}. {T("t.week")}" : "") : ""), F("t.product_code", "product_code"));
            case "logons":
                var rows = Items(c, "logons");
                var len = SessionLengths(rows);
                var hint = Ui.Text(T("cw.logons_hint"), "faint", wrap: TextWrapping.Wrap);
                hint.Margin = new Thickness(0, 6);
                return new DockPanel
                {
                    Children =
                    {
                        hint.Docked(Dock.Bottom),
                        List(rows, true, new("t.time", l => Fmt.Date(l.S("time"))), new("t.account", l => WithDomain(l, "user")), new("t.event", l => T("ev." + (l.S("event") is { Length: > 0 } e ? e : "logon"))),
                             new("t.logon_type", l => l.S("type").Length == 0 ? "" : T("lt." + l.S("type"))), new("t.session", l => len.TryGetValue(l, out var s) ? Fmt.Uptime(s) : ""), F("t.source_ip", "ip")),
                    },
                };
            case "ports":
                return List(c.Ports.Select(p => p.ToString(CultureInfo.InvariantCulture)).ToList(), false, new("t.port", p => p), new("t.service_name", p => Fmt.Ports.GetValueOrDefault(int.Parse(p, CultureInfo.InvariantCulture))));
            case "collections":
                var links = new StackPanel { Spacing = 6 };
                foreach (var f in J.Rows(c.Data["fleets"]))
                {
                    var link = Ui.Row(6, Ui.Icon("coll_dyn"), Ui.Text(f.S("name")).Res(TextBlock.ForegroundProperty, "Link"));
                    link.Background = Brushes.Transparent;
                    links.Children.Add(link.Clickable(() =>
                    {
                        Layer?.Close();
                        _main.Go("f:" + f.S("id"));
                    }));
                }
                return links.Children.Count > 0 ? links : Ui.Empty(T("tree.none"));
            default:
                return TagsPage(c);
        }
    }

    private static Col<JsonObject> F(string header, string key) => new(header, o => o.S(key));
    private static string WithDomain(JsonObject o, string name) => o.S("domain") is { Length: > 0 } d ? $"{d}\\{o.S(name)}" : o.S(name);
    private static string InstallDate(string d) => d.Length == 8 && d.All(char.IsAsciiDigit) ? $"{d[..4]}-{d[4..6]}-{d[6..]}" : d;
    private static double Used(JsonObject d) => d.Num("size_gb") is { } size and > 0 ? Math.Round(100 - (d.Num("free_gb") ?? 0) / size * 100) : 0;
    private static uint? Conn(JsonObject m) => m.Num("connection") is { } v ? unchecked((uint)(long)v) : null;
    private static string MonitorName(JsonObject m) => m.S("name") is { Length: > 0 } n ? n : Conn(m) == InternalPanel ? T("t.internal") : m.S("product_code");
    private static string Connection(JsonObject m) => Conn(m) is not { } v ? "" : v == InternalPanel ? T("t.internal") : Connections.GetValueOrDefault(v) ?? m.S("connection");

    /// <summary>A table (headers are text keys), with a filter box over the long ones.</summary>
    private static Control List<TRow>(IReadOnlyList<TRow> rows, bool filterable, params Col<TRow>[] cols) where TRow : class
    {
        if (rows.Count == 0) return Ui.Empty(T("cw.no_data"));
        var table = new Table<TRow>([.. cols.Select(c => c with { Header = T(c.Header) })]);
        table.Show(rows);
        if (!filterable) return table.View;
        var box = Ui.Search(T("cw.filter"), 260);
        var count = Ui.Text($"{rows.Count} / {rows.Count}", "faint");
        box.TextChanged += (_, _) =>
        {
            var q = (box.Text ?? "").Trim();
            var shown = q.Length == 0 ? rows : [.. rows.Where(r => cols.Any(c => (c.Text(r) ?? "").Contains(q, StringComparison.CurrentCultureIgnoreCase)))];
            count.Text = $"{shown.Count} / {rows.Count}";
            table.Show(shown);
        };
        var tools = Ui.Row(8, box, count);
        tools.Margin = new Thickness(0, 0, 0, 8);
        return new DockPanel { Children = { tools.Docked(Dock.Top), table.View } };
    }

    /// <summary>Seconds of each local / Remote Desktop / cached logon: up to the same user's next logoff, unless a new session
    /// of that user starts first (a second logon within 10 s is the same one: Windows writes one per token).</summary>
    internal static Dictionary<JsonObject, double> SessionLengths(IEnumerable<JsonObject> events)
    {
        static bool Fresh(JsonObject e) => e.S("event").Length == 0 && e.S("type") is "2" or "10" or "11";
        var outp = new Dictionary<JsonObject, double>(ReferenceEqualityComparer.Instance);
        foreach (var g in events.GroupBy(e => $"{e.S("guid")}|{e.S("domain")}\\{e.S("user")}".ToLowerInvariant()))
        {
            var rows = g.Select(e => (At: Fmt.Parse(e.S("time")), Row: e)).Where(r => r.At is not null).OrderBy(r => r.At).ToList();
            for (var i = 0; i < rows.Count; i++)
            {
                if (!Fresh(rows[i].Row)) continue;
                foreach (var next in rows.Skip(i + 1))
                {
                    var s = (next.At!.Value - rows[i].At!.Value).TotalSeconds;
                    if (next.Row.S("event") == "logoff") outp[rows[i].Row] = Math.Round(s);
                    else if (!Fresh(next.Row) || s <= 10) continue;
                    break;
                }
            }
        }
        return outp;
    }

    private StackPanel TagsPage(Comp c)
    {
        void Retag(string[]? add, string[]? remove) => _ = _main.Guard(async () =>
        {
            await Task.Run(() => _main.Service.Tag([c.Guid], add, remove));
            await _main.Reload();
            await LoadAsync();
        });
        var chips = new WrapPanel();
        foreach (var tag in c.Tags)
        {
            var x = new Button { Content = "×" }.Cls("flat").Tip(T("d.remove"));
            x.Click += (_, _) => Retag(null, [tag]);
            chips.Children.Add(Ui.Row(0, Ui.Chip(tag), x));
        }
        if (c.Tags.Count == 0) chips.Children.Add(Ui.Text(T("tag.none"), "muted"));
        var box = _main.TagBox();
        box.Width = 240;
        box.PlaceholderText = T("tag.add");
        void Add()
        {
            if ((box.Text ?? "").Trim() is { Length: > 0 } tag) Retag([tag], null);
        }
        return Ui.Col(10, chips, Ui.Row(6, box, Ui.Btn(T("d.add"), Add)));
    }

    // ------------------------------------------------------------------ BitLocker
    private static StackPanel BitlockerHead()
    {
        var h = Ui.Row(6, Ui.Icon("shield"), Ui.Text("BitLocker", "fsec"));
        h.Margin = new Thickness(0, 6, 0, 0);
        return h;
    }

    private Control? Bitlocker(Comp c)
    {
        var vols = Items(c, "bitlocker");
        var keys = J.Rows(c.Data["bitlocker_keys"]).ToList();
        if (vols.Count == 0) return null;
        string Status(JsonObject v) => (Has("bl.st." + v.S("status")) ? T("bl.st." + v.S("status")) : v.S("status")) + (v.Num("percent") < 100 && v.S("status") != "FullyDecrypted" ? $" ({v.S("percent")}%)" : "");
        Control Keys(JsonObject v)
        {
            var row = Ui.Row(4);
            foreach (var k in keys.Where(k => k.S("drive") == v.S("drive")))
            {
                var b = Ui.Btn(T("bl.show_key"), () => RevealKey(c, k.S("id"), k.S("drive"))).Tip(T("bl.key_tip", ("id", k.S("id")), ("when", Fmt.Date(k.S("collected_at")))));
                b.Padding = new Thickness(8, 0);
                row.Children.Add(b);
            }
            if (row.Children.Count == 0 && v.S("protection") == "On") row.Children.Add(Ui.Text(T("bl.no_key"), "faint"));
            return row;
        }
        return List(vols, false, F("t.drive", "drive"),
            new("bl.protection", v => T(v.S("protection") switch { "On" => "bl.on", "Off" => "bl.off", _ => "v.unknown" }),
                v => Ui.Text(T(v.S("protection") switch { "On" => "bl.on", "Off" => "bl.off", _ => "v.unknown" }), v.S("protection") switch { "On" => "st-ok", "Off" => "st-warn", _ => "faint" })),
            new("bl.status", Status), new("bl.method", v => v.S("method") == "None" ? "" : v.S("method")), F("bl.protectors", "protectors"), new("bl.recovery", _ => "", Keys));
    }

    /// <summary>A stored recovery key, only after the administrator's password was entered again (checked, counted and logged by
    /// the service). It is shown in this dialog only and hidden after two minutes or when the dialog closes.</summary>
    private void RevealKey(Comp c, string id, string drive)
    {
        var pw = new TextBox { PasswordChar = '●' };
        var field = Ui.Field(T("bl.password"), pw);
        var host = new ContentControl();
        var body = Ui.Col(10, Ui.Callout(T("bl.reauth"), "shield"), field);
        if (_main.Service.IsDemo) body.Children.Add(Ui.Text(T("bl.demo_hint"), "faint"));
        body.Children.Add(host);
        DispatcherTimer? timer = null;
        void Wipe()
        {
            timer?.Stop();
            if (host.Content is not null) host.Content = Ui.Text(T("bl.hidden"), "faint");
        }
        Button? show = null;
        Layer? layer = null;
        void Go() => _ = _main.Guard(async () =>
        {
            var password = pw.Text ?? "";
            pw.Text = "";
            if (password.Length == 0) return;
            JsonObject r;
            try
            {
                r = J.Obj(await Task.Run(() => _main.Service.RevealBitlockerKey(c.Guid, id, password)));
            }
            catch (Exception exc) when (exc is not OutOfMemoryException)
            {
                host.Content = Ui.Callout(MainWindow.ErrorText(exc), "warn", bad: true);
                return;
            }
            if (layer!.View.Parent is null) return;                 // closed meanwhile: never show it
            show!.IsVisible = field.IsVisible = false;
            var key = r.S("key");
            host.Content = Ui.Col(8, new SelectableTextBlock { Text = key, TextWrapping = TextWrapping.Wrap }.Cls("mono"),
                Ui.Text(T("bl.key_meta", ("id", r.S("id")), ("when", Fmt.Date(r.S("collected_at")))), "faint", wrap: TextWrapping.Wrap),
                Ui.Row(8, Ui.Btn(T("d.copy"), () => _ = _main.Guard(() => _main.CopyText(key, 1)), "copy"), Ui.Text(T("bl.logged"), "faint")));
            timer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(2) };
            timer.Tick += (_, _) => Wipe();
            timer.Start();
        });
        pw.OnEnter(Go);
        show = Ui.Btn(T("bl.show"), Go, primary: true);
        layer = _main.Dialog(T("bl.title", ("name", c.Name), ("drive", drive)), body, [Ui.Btn(T("d.close"), () => layer!.Close()), show], onClose: Wipe);
        Dispatcher.UIThread.Post(() => pw.Focus(), DispatcherPriority.Loaded);
    }
}
