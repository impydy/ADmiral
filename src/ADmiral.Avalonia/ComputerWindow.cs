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

/// <summary>Everything known about one computer: toolbar, categories, fields / tables.</summary>
internal sealed class ComputerWindow : DetailWindow
{
    private static readonly (string Id, string Icon)[] Cats =
    [
        ("computer", "computer"), ("ad_groups", "group"), ("apps", "apps"), ("health", "hardware"), ("disks", "disk"), ("usb", "usb"), ("monitors", "monitor"), ("nics", "nic"), ("hotfixes", "patch"),
        ("services", "services"), ("startup", "next"), ("tasks", "report"), ("certificates", "shield"), ("local_admins", "admin"), ("local_users", "user"), ("local_groups", "group"), ("ad_users", "users"), ("logons", "log"),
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

    private Comp? _c;

    public ComputerWindow(MainWindow main, List<string> list, string guid) : base(main, list, guid, _lastCat)
    {
        AddTool("scan", "scan", "cw.scan", b => _ = Main.StartJob("full", [Key]));
        AddTool("ping", "ping", "cw.ping", b => _ = Main.StartJob("scan", [Key]));
        Tools["ping"].Tip(T("m.scan_ping"));
        AddTool("ra", "ra", "cw.ra", _ => Tool(() => Main.Service.RemoteAssist(_c!.Name)));
        AddTool("cmrc", "remote", "cw.cmrc", _ => Tool(() => Main.Service.RemoteControl(_c!.Host)));
        Tools["cmrc"].Tip(T("cw.cmrc_tip"));
        AddTool("events", "log", "cw.events", _ => Tool(() => Main.Service.EventViewer(_c!.Host)));
        AddTool("mmc", "admin", "cw.mmc", _ => Tool(() => Main.Service.ComputerManagement(_c!.Host)));
        AddSep();
        AddSteps("cw.prev", "cw.next");
        AddSep();
        AddTool("power", "refresh", "m.power", b =>
        {
            var m = new MenuFlyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
            foreach (var i in Main.PowerItems([Key])) m.Items.Add(i);
            m.ShowAt(b);
        });
        AddTool("allow", "block", "cw.toggle_disallow", b => _ = Main.SetAllowScan([Key], !_c!.AllowScan));
        AddTool("copy", "copy", "tb.copy", b => _ = Main.Guard(() => Main.CopyText(_c!.Host, 1)));
        AddTool("print", "printer", "cw.print", b => PrintShown());
        AddSep();
        AddTool("close", "back", "cw.close", _ => Layer?.Close(), needsData: false);
    }

    protected override bool Loaded => _c is not null;
    protected override void Forget() => _c = null;
    protected override void CatChosen(string id) => _lastCat = id;

    private void Tool(Action start) => _ = Main.Guard(() => Task.Run(start));

    public override async Task LoadAsync()
    {
        var guid = Key;
        JsonObject? data = null;
        await Main.Guard(async () => data = await Task.Run(() => J.Obj(Main.Service.Computer(guid))));
        if (data is null || guid != Key) return;
        _c = new Comp(data);
        Draw(_c);
    }

    private static List<JsonObject> Items(Comp c, string key) => [.. J.Rows(c.Data["items"] is JsonObject o ? o[key] : null)];
    private static List<JsonObject> Accounts(Comp c, bool local) => [.. Items(c, "user_accounts").Where(a => a.S("type") == "local" == local)];
    private static List<string> Texts(JsonNode? n) => [.. (n as JsonArray ?? []).Select(J.Text)];

    private static int Count(Comp c, string cat) => cat switch
    {
        "computer" => -1, "ad_groups" => Texts(c.Data["member_of"]).Count, "ports" => c.Ports.Count, "collections" => J.Rows(c.Data["fleets"]).Count(), "usb" => J.Rows(c.Data["usb"]).Count(),
        "tags" => c.Tags.Count, "local_users" => Accounts(c, true).Count, "ad_users" => Accounts(c, false).Count,
        "health" => c.Data["hardware"].Kids("findings").Count, _ => Items(c, cat).Count,
    };

    private void Draw(Comp c)
    {
        DrawTitle("cw.title", "name", c.Name);
        Tools["scan"].IsEnabled = Tools["ping"].IsEnabled = !Main.State.JobRunning && c.AllowScan;
        Tools["events"].IsEnabled = Tools["mmc"].IsEnabled = c.Online == true;
        Tools["events"].Tip(T(c.Online == true ? "cw.events_tip" : "cw.events_offline"));
        Tools["mmc"].Tip(T(c.Online == true ? "cw.mmc_tip" : "cw.mmc_offline"));
        Tools["allow"].Content = Ui.ToolButton(c.AllowScan ? "block" : "scan", T(c.AllowScan ? "cw.toggle_disallow" : "cw.toggle_allow"), _ => { }).Content is Control inner ? Detach(inner) : null;

        DrawCats(Cats.Select(x => (x.Id, x.Icon, T("cw.cat." + x.Id), Count(c, x.Id), x.Id == "tags")));

        var (cls, text) = c.ScanStatus(Main.State.Phase(c));
        DrawHead(c.IsServer ? "server" : "computer", c.Online == false, Ui.Text(c.Name, size: 15), null, Ui.Row(12, Ui.Online(c), Ui.Text(text, cls)));
        var err = c.S("collect_error");
        Message.Content = !c.AllowScan ? Ui.Callout(T("cw.scan_disabled"))
            : c.ScanState == "failed" ? Ui.Callout(T("cw.scan_failed", ("err", err)), "warn", bad: true)
            : c.ScanState == "partial" ? Ui.Callout(T("cw.partial", ("err", err)), "warn")
            : c.S("collected_at").Length == 0 ? Ui.Callout(T("cw.never")) : null;
        Status.Text = c.S("collected_at") is { Length: > 0 } at ? $"{T("f.success")}: {Fmt.Date(at)}" : "";
        DrawContent();
    }

    // the content of a throw-away button becomes the content of the real one
    private static Control Detach(Control c)
    {
        if (c.Parent is ContentControl p) p.Content = null;
        return c;
    }

    protected override void DrawContent()
    {
        NewPage();
        if (_c is { } c) Content.Content = Cat == "computer" ? Fields(c) : new Border { Padding = new Thickness(12, 8, 12, 12), Child = CatPage(c) };
    }

    public override void PrintShown() => _ = Main.Guard(Print);

    /// <summary>The shown page as a PDF, opened in the program Windows opens PDF files with: it is printed (or kept) from there.</summary>
    private async Task Print()
    {
        if (_c is not { } c) return;
        string[] sub =
        [
            string.Join(" · ", new[] { c.S("dns_hostname"), string.Join('/', c.Ou.Split('/').Skip(1)), c.S("description") }.Where(x => x.Length > 0)),
            $"{T("f.online")}: {Fmt.YesNo(c.Online)} · {T("col.scan_status")}: {c.ScanStatus(null).Text}" + (c.S("collected_at") is { Length: > 0 } at ? $" · {T("col.scanned")}: {Fmt.Date(at)}" : ""),
            Filter.Length > 0 ? T("pr.filtered", ("q", Filter)) : "",
        ];
        List<PrintContent> parts = [.. Printable.Select(p => p())];
        string title = T("cw.cat." + Cat), when = T("pr.printed", ("when", Fmt.Date(DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture))));
        await Main.OpenPdf(c.Name, await Task.Run(() => PrintPdf.Render(c.Name, title, sub, when, parts)));
    }

    // ------------------------------------------------------------------ the "Computer" page
    private ScrollViewer Fields(Comp c)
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
        List<string[]> print = [];
        Printable.Add(() => new PrintContent(null, print));
        void Head(string key)
        {
            at.Children.Add(Section(key));
            print.Add([T(key)]);
        }
        void F(string key, string value, string cls = "", string prefix = "", bool mono = false, bool wrap = false)
        {
            print.Add([(prefix.Length > 0 ? "- " : "") + T(key), key == "f.online" ? Fmt.YesNo(c.Online) : value]);
            at.Children.Add(key == "f.online" ? Field(T(key), Ui.Online(c)) : Field(prefix + T(key), value, cls, mono, wrap));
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

        return Form(left, right);
    }

    // ------------------------------------------------------------------ the other pages
    private Control CatPage(Comp c)
    {
        switch (Cat)
        {
            case "ad_groups":
                return List(Texts(c.Data["member_of"]), false, new("t.group", GroupName), new("t.dn", g => g));
            case "apps":
                return List(Items(c, "apps"), true, F("t.app", "name"), F("t.version", "version"), F("t.publisher", "publisher"), new("t.installed_on", a => InstallDate(a.S("installed"))), F("t.arch", "arch"));
            case "disks":
                var disks = List(Items(c, "disks"), false, F("t.drive", "drive"), F("t.label", "label"), F("t.fs", "file_system"), new("t.size", d => Fmt.Gb(d.Num("size_gb")), Num: true),
                    new("t.free", d => Fmt.Gb(d.Num("free_gb")), Num: true), new("t.used", d => Used(d) + "%", d => Ui.Row(6, Ui.Meter(Used(d), 110, 10, Used(d) > 90 ? "Bad" : "Accent"), Ui.Text(Used(d) + "%"))));
                return Bitlocker(c) is { } bl ? new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*"), Children = { disks, BitlockerHead().At(1), bl.At(2) } } : disks;
            case "usb":
                return List(J.Rows(c.Data["usb"]).ToList(), true, new("usb.col.model", MainWindow.UsbModel), F("usb.col.serial", "serial"),
                    new("usb.col.first", d => Fmt.Date(d.S("first_install")), Key: d => d.S("first_install")), new("usb.col.last_arrival", d => Fmt.Date(d.S("last_arrival")), Key: d => d.S("last_arrival")),
                    new("usb.col.removed", d => d.Num("connected") == 1 ? T("usb.connected") : Fmt.Date(d.S("last_removal")), Key: d => d.S("last_removal")));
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
                        List(rows, true, new("t.time", l => Fmt.Date(l.S("time"))), new("t.account", l => WithDomain(l, "user")), new("t.event", LogonEvent),
                             new("t.logon_type", LogonType), new("t.session", l => len.TryGetValue(l, out var s) ? Fmt.Uptime(s) : ""), F("t.source_ip", "ip")),
                    },
                };
            case "health":
                return HealthPage(c);
            case "startup":
                return List(Items(c, "startup"), true, F("t.name", "name"), F("t.command", "command"), F("t.location", "location"), F("t.user", "user"));
            case "tasks":
                return List(Items(c, "tasks"), true, F("t.task", "name"), F("t.folder", "path"), F("t.state", "state"), F("t.run_as", "run_as"),
                    new("t.highest", t => t.Bool("highest") is { } h ? Fmt.YesNo(h) : ""), F("t.action", "action"), new("t.last_run", t => Fmt.Date(t.S("last_run"))),
                    new("t.next_run", t => Fmt.Date(t.S("next_run"))), new("t.last_result", TaskResult), F("t.author", "author"));
            case "certificates":
                return List(Items(c, "certificates"), true, new("t.subject", x => x.S("subject")), new("t.expires", x => Fmt.Date(x.S("not_after")), CertExpiry),
                    F("t.issuer", "issuer"), F("t.store", "store"), new("t.private_key", x => x.Bool("private_key") is { } k ? Fmt.YesNo(k) : ""), F("t.usage", "usage"),
                    F("t.friendly", "name"), F("t.thumbprint", "thumbprint"));
            case "ports":
                return List(c.Ports.Select(p => p.ToString(CultureInfo.InvariantCulture)).ToList(), false, new("t.port", p => p), new("t.service_name", p => Fmt.Ports.GetValueOrDefault(int.Parse(p, CultureInfo.InvariantCulture))));
            case "collections":
                var links = new StackPanel { Spacing = 6 };
                Printable.Add(() => new PrintContent([T("cw.cat.collections")], [.. J.Rows(c.Data["fleets"]).Select(f => new[] { f.S("name") })]));
                foreach (var f in J.Rows(c.Data["fleets"]))
                {
                    var link = Ui.Row(6, Ui.Icon("coll_dyn"), Ui.Text(f.S("name")).Res(TextBlock.ForegroundProperty, "Link"));
                    link.Background = Brushes.Transparent;
                    links.Children.Add(link.Clickable(() =>
                    {
                        Layer?.Close();
                        Main.Go("f:" + f.S("id"));
                    }));
                }
                return links.Children.Count > 0 ? links : Ui.Empty(T("tree.none"));
            default:
                return TagsPage(c);
        }
    }

    // ------------------------------------------------------------------ hardware health and lifecycle
    /// <summary>A task's last result: 0 is fine, 0x41301 still running; others as hex (Windows shows them so).</summary>
    internal static string TaskResult(JsonObject t) => t.Num("last_result") is not { } r ? "" : r == 0 ? "0 (OK)"
        : "0x" + unchecked((uint)(long)r).ToString("X", CultureInfo.InvariantCulture) + ((long)r == 0x41301 ? $" ({T("t.task_running")})" : "");

    private static Control CertExpiry(JsonObject x)
    {
        var end = Fmt.Parse(x.S("not_after"));
        var cls = end is not { } e ? "faint" : e < DateTimeOffset.UtcNow ? "st-bad" : e < DateTimeOffset.UtcNow.AddDays(30) ? "st-warn" : "";
        return Ui.Text(Fmt.Date(x.S("not_after")), cls);
    }

    /// <summary>One finding of the hardware check as text.</summary>
    internal static string FindingText(JsonObject f) =>
        T("hw.f." + f.S("code"), [.. (f["values"] as JsonObject ?? []).Select(kv => (kv.Key, (object?)J.Text(kv.Value)))]);

    internal static string AgeText(JsonNode? hw) => hw.Num("age_years") is not { } y ? hw.S("age_source") == "virtual" ? T("hw.virtual") : ""
        : T("hw.age_years", ("y", Fmt.Dec(y, 1))) + (hw.S("age_source") == "bios" ? $" ({T("hw.from_bios")})" : "");

    private Control HealthPage(Comp c)
    {
        var hw = c.Data["hardware"];
        var findings = hw.Kids("findings");
        var top = Ui.Col(6);
        Printable.Add(() => new PrintContent([T("cw.cat.health")], [.. findings.Select(f => new[] { FindingText(f) })]));
        if (findings.Count == 0) top.Children.Add(Ui.Callout(T(c.Inv is null ? "cw.never" : "hw.all_ok"), c.Inv is null ? "info" : "shield"));
        foreach (var f in findings) top.Children.Add(Ui.Callout(FindingText(f), "warn", bad: f.S("level") == "bad"));

        var dates = Ui.Col(0, Section("hw.lifecycle"), Field(T("f.purchase"), Fmt.Day(c.S("purchase_date"))), Field(T("f.warranty_end"), Fmt.Day(c.S("warranty_end")),
                hw.S("warranty") switch { "expired" => "st-bad", "soon" => "st-warn", _ => "" }),
            Field(T("f.age"), AgeText(hw), hw.Truthy("replace") ? "st-warn" : ""), Field(T("f.bios_date"), Fmt.Day(c.I("bios_date"))));
        var edit = Ui.Btn(T("hw.edit_dates"), () => EditDates(c), "edit");
        edit.HorizontalAlignment = HorizontalAlignment.Left;
        dates.Children.Add(edit);
        dates.MaxWidth = 560;
        dates.HorizontalAlignment = HorizontalAlignment.Left;
        dates.Margin = new Thickness(0, 8, 0, 0);
        top.Children.Add(dates);

        static string Pct(JsonObject b) => b.Num("design_mwh") is { } d && d > 0 && b.Num("full_mwh") is { } f && f > 0 ? Fmt.Dec(Math.Min(100, f / d * 100), 0) + "%" : "";
        var disks = List(Items(c, "physical_disks"), false, F("t.disk", "name"), F("t.media", "media"), F("t.bus", "bus"), new("t.size", d => Fmt.Gb(d.Num("size_gb")), Num: true),
            new("t.health", DiskHealth, d => Ui.Text(DiskHealth(d), d.S("health") switch { "Healthy" => "st-ok", "Warning" => "st-warn", "" => "faint", _ => "st-bad" })),
            new("t.wear", d => d.Truthy("wear") || d.S("wear") == "0" ? d.S("wear") + "%" : "", Num: true), new("t.temp", d => d.Truthy("temperature") ? d.S("temperature") + " °C" : "", Num: true),
            new("t.power_on", d => d.Truthy("power_on_hours") ? d.S("power_on_hours") + " h" : "", Num: true), F("t.read_errors", "read_errors"), F("t.serial", "serial"), F("t.firmware", "firmware"));
        var grid = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,Auto,Auto") };
        static Control Head(string key, string icon)
        {
            var h = Ui.Row(6, Ui.Icon(icon), Ui.Text(T(key), "fsec"));
            h.Margin = new Thickness(0, 10, 0, 2);
            return h;
        }
        grid.Children.AddRange([top, Head("hw.physical_disks", "disk").At(1), disks.At(2)]);
        if (Items(c, "batteries") is { Count: > 0 } batteries)
            grid.Children.AddRange([Head("hw.batteries", "hardware").At(3),
                List(batteries, false, F("t.battery", "name"), F("t.manufacturer", "manufacturer"), new("t.design", b => b.Truthy("design_mwh") ? $"{b.S("design_mwh")} mWh" : "", Num: true),
                    new("t.full", b => b.Truthy("full_mwh") ? $"{b.S("full_mwh")} mWh" : "", Num: true), new("t.capacity", Pct, Num: true), F("t.cycles", "cycles"), F("t.serial", "serial")).At(4)]);
        return new ScrollViewer { Content = grid };
    }

    /// <summary>Windows Storage's health word in the program's language (anything else as it came).</summary>
    private static string DiskHealth(JsonObject d) => d.S("health") switch { "Healthy" => T("hw.disk.ok"), "Warning" => T("hw.disk.warn"), "Unhealthy" => T("hw.disk.bad"), var h => h };

    /// <summary>The purchase date and warranty end, entered by hand (yyyy-MM-dd; empty clears it).</summary>
    private void EditDates(Comp c)
    {
        TextBox purchase = new() { Text = c.S("purchase_date"), PlaceholderText = "yyyy-mm-dd", Width = 160 }, warranty = new() { Text = c.S("warranty_end"), PlaceholderText = "yyyy-mm-dd", Width = 160 };
        Layer? layer = null;
        void Save() => _ = Main.Guard(async () =>
        {
            string p = purchase.Text ?? "", w = warranty.Text ?? "";
            await Task.Run(() => Main.Service.SetLifecycle([c.Guid], p, w));
            layer!.Close();
            await LoadAsync();
        });
        var body = Ui.Col(10, Ui.Field(T("f.purchase"), purchase), Ui.Field(T("f.warranty_end"), warranty), Ui.Wrapped(T("hw.dates_hint"), "faint"));
        layer = Main.Dialog(T("hw.edit_title", ("name", c.Name)), body, [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("d.save"), Save, primary: true)], width: 460);
    }

    internal static string GroupName(string dn) => dn.Split(',')[0] is var n && n.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? n[3..] : n;
    private static string WithDomain(JsonObject o, string name) => o.S("domain") is { Length: > 0 } d ? $"{d}\\{o.S(name)}" : o.S(name);
    private static string InstallDate(string d) => d.Length == 8 && d.All(char.IsAsciiDigit) ? $"{d[..4]}-{d[4..6]}-{d[6..]}" : d;
    private static double Used(JsonObject d) => d.Num("size_gb") is { } size and > 0 ? Math.Round(100 - (d.Num("free_gb") ?? 0) / size * 100) : 0;
    private static uint? Conn(JsonObject m) => m.Num("connection") is { } v ? unchecked((uint)(long)v) : null;
    private static string MonitorName(JsonObject m) => m.S("name") is { Length: > 0 } n ? n : Conn(m) == InternalPanel ? T("t.internal") : m.S("product_code");
    private static string Connection(JsonObject m) => Conn(m) is not { } v ? "" : v == InternalPanel ? T("t.internal") : Connections.GetValueOrDefault(v) ?? m.S("connection");

    /// <summary>A logon history row: a logon (no "event") or a session event (logoff, lock, disconnect, reconnect).</summary>
    internal static string LogonEvent(JsonObject l) => T("ev." + (l.S("event") is { Length: > 0 } e ? e : "logon"));
    internal static string LogonType(JsonObject l) => l.S("type").Length == 0 ? "" : T("lt." + l.S("type"));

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
        void Retag(string[]? add, string[]? remove) => _ = Main.Guard(async () =>
        {
            await Task.Run(() => Main.Service.Tag([c.Guid], add, remove));
            await Main.Reload();
            await LoadAsync();
        });
        Printable.Add(() => new PrintContent([T("cw.cat.tags")], [.. c.Tags.Select(t => new[] { t })]));
        var chips = new WrapPanel();
        foreach (var tag in c.Tags)
        {
            var x = new Button { Content = "×" }.Cls("flat").Tip(T("d.remove"));
            x.Click += (_, _) => Retag(null, [tag]);
            chips.Children.Add(Ui.Row(0, Ui.Chip(tag), x));
        }
        if (c.Tags.Count == 0) chips.Children.Add(Ui.Text(T("tag.none"), "muted"));
        var box = Main.TagBox();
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
        if (Main.Service.IsDemo) body.Children.Add(Ui.Text(T("bl.demo_hint"), "faint"));
        body.Children.Add(host);
        DispatcherTimer? timer = null;
        void Wipe()
        {
            timer?.Stop();
            if (host.Content is not null) host.Content = Ui.Text(T("bl.hidden"), "faint");
        }
        Button? show = null;
        Layer? layer = null;
        void Go() => _ = Main.Guard(async () =>
        {
            var password = pw.Text ?? "";
            pw.Text = "";
            if (password.Length == 0) return;
            JsonObject r;
            try
            {
                r = J.Obj(await Task.Run(() => Main.Service.RevealBitlockerKey(c.Guid, id, password)));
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
                Ui.Row(8, Ui.Btn(T("d.copy"), () => _ = Main.Guard(() => Main.CopyText(key, 1)), "copy"), Ui.Text(T("bl.logged"), "faint")));
            timer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(2) };
            timer.Tick += (_, _) => Wipe();
            timer.Start();
        });
        pw.OnEnter(Go);
        show = Ui.Btn(T("bl.show"), Go, primary: true);
        layer = Main.Dialog(T("bl.title", ("name", c.Name), ("drive", drive)), body, [Ui.Btn(T("d.close"), () => layer!.Close()), show], onClose: Wipe);
        Dispatcher.UIThread.Post(() => pw.Focus(), DispatcherPriority.Loaded);
    }
}
