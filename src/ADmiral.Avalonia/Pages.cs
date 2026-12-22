using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// The pages right of the rail: overview and devices (grid, collection lists, activity log).
internal sealed partial class MainWindow
{
    private Table<Comp>? _grid;
    private TextBox? _pageFilter;
    private List<Comp> _list = [];
    private bool _fillingGrid;

    private void RenderPage()
    {
        _grid = null;
        _pageFilter = null;
        _pageStatus = null;
        _list = [];
        _pageNo++;
        _page.Content = State.Section switch
        {
            "overview" => OverviewPage(),
            "devices" => DevicesPage(),
            "settings" => OpenSettings(),
            "users" => UsersPage(),
            "printers" => PrintersPage(),
            "usb" => UsbPage(),
            "software" => SoftwarePage(),
            "vulns" => VulnsPage(),
            "winupdates" => WinUpdatesPage(),
            "deployments" => DeploymentsPage(),
            "schedules" => SchedulesPage(),
            "reports" => ReportsPage(),
            "hardware" => HardwarePage(),
            "chains" => ChainsPage(),
            "packages" => PackagesPage(),
            "remote" => RemotePage(),
            "message" => MessagePage(),
            _ => OverviewPage(),
        };
        UpdateStatus();
        UpdateToolbar();
    }

    // ------------------------------------------------------------------ parts of the pages
    private readonly Dictionary<string, string> _filters = [];
    private string? _pageStatus;
    private int _pageNo;

    /// <summary>The text at the left of the status bar while this page is open.</summary>
    private void PageStatus(string text)
    {
        _pageStatus = text;
        UpdateStatus();
    }

    /// <summary>A container whose content fills it.</summary>
    public static ContentControl Host(Control? content = null) =>
        new() { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch, Content = content };

    /// <summary>Load in the background, then draw - unless another page (or a newer drawing of this one) took over.</summary>
    private async Task LoadPage<TData>(Func<TData> load, Action<TData> draw)
    {
        var no = _pageNo;
        await Guard(async () =>
        {
            var data = await Task.Run(load);
            if (no == _pageNo) draw(data);
        });
    }

    /// <summary>A text box whose text is kept for the session; <paramref name="changed"/> follows the typing with a short delay.</summary>
    private TextBox FilterBox(string id, string placeholder, Action changed, double width = 240)
    {
        var box = Ui.Search(placeholder, width);
        box.Text = _filters.GetValueOrDefault(id, "");
        var wait = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        wait.Tick += (_, _) =>
        {
            wait.Stop();
            changed();
        };
        box.TextChanged += (_, _) =>
        {
            if (_filters.GetValueOrDefault(id, "") == (box.Text ?? "")) return;
            _filters[id] = box.Text ?? "";
            wait.Stop();
            wait.Start();
        };
        return _pageFilter = box;
    }

    private bool Passes(string filter, params string?[] fields)
    {
        var q = _filters.GetValueOrDefault(filter, "").Trim();
        return q.Length == 0 || string.Join(' ', fields).Contains(q, StringComparison.CurrentCultureIgnoreCase);
    }

    /// <summary>A table whose sorting is remembered under <paramref name="store"/>.</summary>
    private (string, int)? StoredSort(string store, string key, int dir = 1) => State.Store.Get(store, new SortBy(key, dir)) is var s ? (s.Key, s.Dir) : null;

    /// <summary>CSV for Excel: BOM, semicolons, CRLF; no cell can start a formula.</summary>
    private static string Csv(IEnumerable<string> header, IEnumerable<IEnumerable<string>> rows) =>
        "\uFEFF" + string.Join("\r\n", rows.Prepend(header).Select(r => string.Join(';', r.Select(Report.CsvField)))) + "\r\n";

    private static DockPanel Page(Control head, Control body) => new() { Children = { head.Docked(Dock.Top), body } };

    // ------------------------------------------------------------------ overview
    private DockPanel OverviewPage()
    {
        var host = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        _ = Guard(async () => host.Content = OverviewBody(J.Obj(await Task.Run(Service.Summary))));
        return Page(Ui.PageHead("home", T("tree.welcome")), Ui.Boxed(host, padding: new Thickness(20, 12)));
    }

    /// <summary>Everything fits the window: the lists at the bottom show as many rows as there is room for.</summary>
    private Panel OverviewBody(JsonObject s)
    {
        var body = new StackPanel();
        var lead = Ui.Text(T("w.sub"), "muted").Tip(T("w.sub"));
        lead.TextTrimming = TextTrimming.CharacterEllipsis;
        body.Children.Add(new DockPanel
        {
            Margin = new Thickness(0, 0, 0, 10),
            Children = { new SvgView(Svg.File("logo.svg"), 44) { Margin = new Thickness(0, 0, 12, 0) }.Docked(Dock.Left), new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { Ui.Text(T("w.title"), size: 18), lead } } },
        });
        double N(string k) => s.Num(k) ?? 0;
        var total = N("total");
        if (total == 0)
        {
            for (var i = 1; i <= 3; i++)
            {
                var step = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(8, 0, 0, 4) }.Cls("muted");
                Rich(step, $"{i}. " + T("w.step" + i));
                body.Children.Add(step);
            }
            var go = Ui.Btn(T("w.sync_now"), () => _ = OuPickerDialog(), "sync", primary: true);
            go.HorizontalAlignment = HorizontalAlignment.Left;
            go.Margin = new Thickness(0, 14);
            body.Children.Add(go);
            return body;
        }
        var tiles = new TileGrid { Columns = 5, Gap = 6, Margin = new Thickness(0, 0, 0, 10) };
        foreach (var (key, label, node) in new[]
                 {
                     ("total", "computers", "all"), ("online", "online", "b:online"), ("offline", "offline", "b:offline"), ("unscanned", "unscanned", "b:unscanned"),
                     ("inventoried", "inventoried", "all"), ("scan_failed", "failed", "b:failed"), ("stale", "stale", "b:stale"),
                     ("pending_reboot", "reboot", "b:reboot"), ("low_disk", "lowdisk", "b:lowdisk"), ("smb1", "smb1", "b:smb1"),
                 })
        {
            var number = Ui.Text(s.S(key), size: 17);
            number.Margin = new Thickness(0, 0, 6, 0);
            var name = Ui.Text(T("w." + label), "muted", 11.5).Tip(T("w." + label));
            name.TextTrimming = TextTrimming.CharacterEllipsis;
            tiles.Children.Add(new Border { Child = new DockPanel { Children = { number.Docked(Dock.Left), name } }, Padding = new Thickness(7, 3) }.Cls("tile").Clickable(() => Go(node)));
        }
        body.Children.Add(tiles);

        string When(string k) => s.S(k) is { Length: > 0 } d ? Fmt.Date(d) : T("v.never");
        body.Children.Add(Ui.Text(T("w.last", ("a", When("last_ad_sync")), ("b", When("last_scan"))), "muted"));
        var health = new Grid { Height = 10 };
        var col = 0;
        foreach (var (key, color) in new[] { ("online", "Ok"), ("offline", "Bad"), ("unscanned", "Faint") })
        {
            health.ColumnDefinitions.Add(new ColumnDefinition(N(key), GridUnitType.Star));
            health.Children.Add(new Border().Res(Border.BackgroundProperty, color).At(0, col++));
        }
        var line = Ui.Boxed(health);
        line.Margin = new Thickness(0, 4, 0, 0);
        body.Children.Add(line);

        var boxes = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 12 };
        boxes.Children.Add(Bars(T("w.by_os"), s["by_os"], l => "os:" + l));
        var dom = State.DomainName;
        boxes.Children.Add(Bars(T("w.by_ou"), s["by_ou"], l => l == "(root)" ? "ad" : $"ou:{dom}/{l}").At(0, 1));
        return new OverviewPanel(body, Service.Settings.ActivityMap ? ActivityBox() : null, boxes);
    }

    private Border Bars(string title, JsonNode? items, Func<string, string> node)
    {
        var rows = (items as JsonArray ?? []).OfType<JsonArray>().Select(a => (Label: J.Text(a[0]), N: (int)a[1]!)).Take(10).ToList();
        var max = Math.Max(1, rows.Select(r => r.N).DefaultIfEmpty(1).Max());
        var list = new FitRows { Spacing = 5, Margin = new Thickness(10, 8) };
        foreach (var (label, n) in rows)
        {
            var name = new TextBlock { Text = label, TextTrimming = TextTrimming.CharacterEllipsis }.Cls("bl").Tip(label);
            var fill = new Grid { ColumnDefinitions = { new ColumnDefinition(n, GridUnitType.Star), new ColumnDefinition(max - n, GridUnitType.Star) } };
            fill.Children.Add(new Border().Res(Border.BackgroundProperty, "Accent"));
            var bar = Ui.Boxed(fill, "Panel2", "BorderSoft");
            bar.Height = 10;
            var num = Ui.Text(n.ToString(Culture), "muted");
            num.TextAlignment = TextAlignment.Right;
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,2*,40"), ColumnSpacing = 8, Background = Brushes.Transparent }.Cls("bar-row");
            row.Children.AddRange([name, bar.At(0, 1), num.At(0, 2)]);
            list.Children.Add(row.Clickable(() => Go(node(label))));
        }
        var head = Ui.Text(title);
        head.FontWeight = FontWeight.SemiBold;
        return Ui.Boxed(Page(Ui.Boxed(head, "Head", lines: new Thickness(0, 0, 0, 1), padding: new Thickness(10, 6)), list));
    }

    // ------------------------------------------------------------------ devices
    private Control DevicesPage()
    {
        var id = State.Node;
        if (AppState.Find(_nodes, id) is not { } node)
        {
            State.Node = id = "all";                       // e.g. a deleted collection
            DrawTree();
            node = _nodes[0];
        }
        if (id == "log") return LogPage();
        if (node.IsGroup) return CollectionsPage(node);

        var fleet = State.CurrentFleet;
        var sub = fleet is not null ? T(fleet.S("kind") == "dynamic" ? "v.dynamic" : "v.static") + (fleet.S("description") is { Length: > 0 } d ? " · " + d : "")
            : id.StartsWith("t:", StringComparison.Ordinal) ? T("page.tag") : id == "ad" || id.StartsWith("ou:", StringComparison.Ordinal) ? T("page.ou") : id == "all" ? "" : T("page.builtin");
        _pageFilter = Ui.Search(T("page.filter"), 240);
        _pageFilter.Text = State.Filter;
        var buttons = new List<Control> { Ui.Btn(T("page.scan"), () => _ = ScanSelection("full"), "scan") };
        if (fleet is not null)
            buttons.AddRange([Ui.Btn(T("page.edit"), EditCollection, "edit"), Ui.Btn(T("page.export"), ExportDialog, "export"), Ui.Btn(T("page.group"), GroupCompareDialog, "group")]);
        else
            buttons.AddRange([Ui.Btn(T("page.view_details"), OpenSelected, "details"), Ui.Btn(T("page.export"), ExportDialog, "export")]);
        var savedBtn = new Button { Content = Ui.Row(6, Ui.Icon("filter"), Ui.Text(T("ss.btn"))) };
        savedBtn.Click += (_, _) => SavedMenu(savedBtn);
        buttons.Add(savedBtn);
        buttons.Add(_pageFilter);

        var host = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
        var wait = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        wait.Tick += (_, _) =>
        {
            wait.Stop();
            if (_grid is not null) FillGrid(host);
        };
        _pageFilter.TextChanged += (_, _) =>
        {
            if (State.Filter == (_pageFilter?.Text ?? "")) return;
            State.Filter = _pageFilter?.Text ?? "";
            wait.Stop();
            wait.Start();
        };
        BuildGrid();
        FillGrid(host);
        return Page(Ui.PageHead(node.Icon, node.Label, sub, [.. buttons]), host);
    }

    private void BuildGrid()
    {
        var cols = new List<Col<Comp>> { new("", _ => "", RemoteAssistCell) };
        cols.AddRange(ComputerColumns.Visible(State.Columns).Select(c => new Col<Comp>(T("col." + c.Id), c.Text, CellFor(c.Id), c.Num, c.Id)));
        _grid = new Table<Comp>(cols, (State.Sort.Key, State.Sort.Dir), ColumnsDialog)
        {
            Open = c => OpenComputer(c.Guid),
            SortRequested = key =>
            {
                State.Sort = new SortBy(key, State.Sort.Key == key ? -State.Sort.Dir : 1);
                State.Store.Set("sort", State.Sort);
                _grid!.ShowSort((State.Sort.Key, State.Sort.Dir));
                ShowRows();
            },
        };
        var view = _grid.View;
        view.SelectionChanged += (_, _) =>
        {
            if (_fillingGrid) return;
            State.Selected.Clear();
            foreach (Comp c in view.SelectedItems) State.Selected.Add(c.Guid);
            UpdateStatus();
            UpdateToolbar();
        };
        view.AddHandler(ContextRequestedEvent, (_, e) =>
        {
            if ((e.Source as Visual)?.FindAncestorOfType<DataGridRow>(includeSelf: true)?.DataContext is not Comp c) return;
            e.Handled = true;
            if (!State.Selected.Contains(c.Guid)) view.SelectedItem = c;
            ComputerMenu().ShowAt(view, showAtPointer: true);
        }, RoutingStrategies.Bubble);
    }

    private void FillGrid(ContentControl host)
    {
        ShowRows();
        host.Content = _list.Count > 0 ? _grid!.View : Ui.Empty(T(State.Computers.Count > 0 ? "page.empty" : "page.empty_all"));
    }

    private void ShowRows()
    {
        _list = State.List();
        _fillingGrid = true;
        _grid!.Show(_list);
        _grid.View.SelectedItems.Clear();
        foreach (var c in _list) if (State.Selected.Contains(c.Guid)) _grid.View.SelectedItems.Add(c);
        _fillingGrid = false;
        UpdateStatus();
        UpdateToolbar();
    }

    /// <summary>A running job: only the status cells change, the scroll position and the selection stay.</summary>
    private void PatchScanStatus() => _grid?.Refresh("scan_status");

    private Button RemoteAssistCell(Comp c)
    {
        var b = new Button { Content = Ui.Icon("ra"), Margin = new Thickness(-6, 0) }.Cls("flat").Tip(T("ra.tip", ("name", c.Name)));
        b.Click += (_, _) => _ = Guard(() => Task.Run(() => Service.RemoteAssist(c.Name)));
        return b;
    }

    private Func<Comp, Control>? CellFor(string id) => id switch
    {
        "name" => c => Ui.Row(6, Ui.Icon(c.IsServer ? "server" : "computer", 16, c.Online == false || !c.Enabled), Ui.Text(c.Name)),
        "online" => Ui.Online,
        "scan_status" => row =>
        {
            var c = State.ByGuid.GetValueOrDefault(row.Guid) ?? row;             // the newest data, also while a job runs
            var (cls, text) = c.ScanStatus(State.Phase(c));
            return Ui.Text(text, cls).Tip(c.S("collect_error"));
        },
        "security" => c => Ui.Text(c.SecurityState.Text, c.SecurityState.Class).Tip(SecurityTip(c)),
        "last_logon" => c => Ui.Text(c.S("last_logon") is { Length: > 0 } d ? Fmt.Date(d) : T("v.never"), c.S("last_logon").Length == 0 ? "faint" : c.Data.Truthy("stale") ? "st-warn" : ""),
        "reboot" => c => Ui.Text(c.I("pending_reboot").Length == 0 ? "" : Fmt.YesNo(c.Inv.Truthy("pending_reboot")), c.Inv.Truthy("pending_reboot") ? "st-warn" : ""),
        "tags" => c => Ui.Row(0, [.. c.Tags.Select(t => Ui.Chip(t))]),
        _ => null,
    };

    private static string SecurityTip(Comp c)
    {
        var s = c.Data["security"];
        return s.S("installed").Length == 0 ? "" : $"{T("sec.installed")}: {s.S("installed")} · {T("sec.latest")}: {s.S("latest")} ({s.S("released")})";
    }

    private MenuFlyout ComputerMenu()
    {
        var ids = State.Selected.ToList();
        var blocked = ids.Any(g => State.ByGuid.GetValueOrDefault(g)?.AllowScan == false);
        var m = new MenuFlyout();
        void Add(string key, string? icon, Action action, KeyGesture? gesture = null) => m.Items.Add(Ui.Item(T(key), icon, action, key: gesture));
        void Sep() => m.Items.Add(new Separator());
        Add("m.details", "details", OpenSelected, new KeyGesture(Key.Enter));
        Sep();
        Add("m.scan_full", "scan", () => _ = ScanSelection("full"));
        Add("m.scan_ping", "ping", () => _ = ScanSelection("scan"));
        Add("m.scan_inv", "details", () => _ = ScanSelection("collect"));
        Sep();
        var power = new MenuItem { Header = T("m.power"), Icon = Ui.Icon("refresh") };
        foreach (var i in PowerItems(ids)) power.Items.Add(i);
        m.Items.Add(power);
        Sep();
        Add("m.add_tag", "tag", () => TagDialog(true));
        Add("m.remove_tag", null, () => TagDialog(false));
        Add("m.add_to_coll", "coll_stat", AddToCollectionDialog);
        if (State.CurrentFleet is { } f && f.S("kind") == "static") Add("m.remove_from_coll", null, () => _ = RemoveFromCollection(f, ids));
        Sep();
        if (blocked) Add("m.allow_scan", "scan", () => _ = SetAllowScan(ids, true));
        else Add("m.disallow_scan", "block", () => _ = SetAllowScan(ids, false));
        Sep();
        Add("m.remove_computers", "block", () => _ = RemoveComputers(ids), new KeyGesture(Key.Delete));
        Sep();
        Add("m.copy_names", "copy", () => _ = CopyNames(), new KeyGesture(Key.C, KeyModifiers.Control));
        return m;
    }

    // ------------------------------------------------------------------ collection list, log
    private DockPanel CollectionsPage(TreeNode node)
    {
        JsonObject? FleetOf(TreeNode n) => n.Id.StartsWith("f:", StringComparison.Ordinal) ? State.Fleets.FirstOrDefault(f => "f:" + f.S("id") == n.Id) : null;
        var buttons = node.Id is "my" or "lib" ? [Ui.Btn(T("m.new_coll").Replace("…", "", StringComparison.Ordinal), NewCollection, "coll_dyn")] : Array.Empty<Control>();
        var count = T("sb.count", ("n", "")).Trim();
        var table = new Table<TreeNode>(
        [
            new(T("col.name"), n => n.Label, n => Ui.Row(6, Ui.Icon(n.Icon), Ui.Text(n.Label))),
            new(T("coll.type"), n => FleetOf(n) is { } f ? T(f.S("kind") == "dynamic" ? "v.dynamic" : "v.static") : n.IsGroup ? "" : T("page.builtin")),
            new(count.Length > 0 ? count : "#", n => n.Count?.ToString(Culture), Num: true),
            new(T("col.description"), n => FleetOf(n)?.S("description")),
        ]) { Open = n => Go(n.Id) };
        table.Show(node.Children);
        return Page(Ui.PageHead(node.Icon, node.Label, "", buttons), node.Children.Count > 0 ? table.View : Ui.Empty(T("tree.none")));
    }

    private DockPanel LogPage()
    {
        var host = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
        void Load() => _ = Guard(async () =>
        {
            var items = await Task.Run(() => J.Rows(J.Of(Service.Activity())).ToList());
            var table = new Table<JsonObject>(
            [
                new(T("log.time"), a => Fmt.Date(a.S("ts"))),
                new(T("log.action"), a => Has("act." + a.S("action")) ? T("act." + a.S("action")) : a.S("action")),
                new(T("log.detail"), a => a.S("detail")),
            ]);
            table.View.Columns[^1].MaxWidth = double.PositiveInfinity;
            table.Show(items);
            host.Content = items.Count > 0 ? table.View : Ui.Empty(T("log.empty"));
        });
        Load();
        return Page(Ui.PageHead("log", T("tree.log"), "", Ui.Btn(T("m.refresh"), Load, "refresh")), host);
    }
}

/// <summary>The overview page below each other without scrolling: the head as high as it is, the activity box, and the lists in
/// the rest (none when not even a few rows fit).</summary>
internal sealed class OverviewPanel : Panel
{
    private const double Gap = 12, ListRoom = 130, LeastList = 90, MapRoom = 310;
    private readonly Control _head, _lists;
    private readonly Control? _map;

    public OverviewPanel(Control head, Control? map, Control lists)
    {
        (_head, _map, _lists) = (head, map, lists);
        lists.ClipToBounds = true;                                           // not the page: rounding may put a border 1 px outside
        Children.AddRange(map is null ? [head, lists] : [head, map, lists]);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        double w = availableSize.Width, all = availableSize.Height;
        _head.Measure(new Size(w, double.PositiveInfinity));
        var y = _head.DesiredSize.Height + Gap;
        if (_map is not null)
        {
            var rest = Math.Max(0, all - y);
            _map.Measure(new Size(w, Math.Min(rest, Math.Max(MapRoom, rest - ListRoom - Gap))));       // a long comparison leaves the lists some room
            y += _map.DesiredSize.Height + Gap;
        }
        _lists.Measure(new Size(w, all - y is var left && left >= LeastList ? left : 0));
        return new Size(double.IsInfinity(w) ? _head.DesiredSize.Width : w, Math.Min(all, y + _lists.DesiredSize.Height));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        double y = 0;
        foreach (var c in Children)
        {
            var h = Math.Min(c.DesiredSize.Height, Math.Max(0, finalSize.Height - y));
            if (c == _lists && finalSize.Height - y < LeastList) h = 0;
            c.Arrange(new Rect(0, y, finalSize.Width, h));
            y += h + Gap;
        }
        return finalSize;
    }
}

/// <summary>The first child at the left and the second at the right, or below it when both do not fit in one line.</summary>
internal sealed class TwoSides : Panel
{
    private const double Gap = 12, LineGap = 6;

    private bool OneLine(double width) => Children[0].DesiredSize.Width + Gap + Children[1].DesiredSize.Width <= width;

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var c in Children) c.Measure(new Size(availableSize.Width, double.PositiveInfinity));
        Size a = Children[0].DesiredSize, b = Children[1].DesiredSize;
        return OneLine(availableSize.Width) ? new Size(a.Width + Gap + b.Width, Math.Max(a.Height, b.Height)) : new Size(Math.Max(a.Width, b.Width), a.Height + LineGap + b.Height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Size a = Children[0].DesiredSize, b = Children[1].DesiredSize;
        var one = OneLine(finalSize.Width);
        Children[0].Arrange(new Rect(0, 0, a.Width, one ? finalSize.Height : a.Height));
        Children[1].Arrange(new Rect(Math.Max(0, finalSize.Width - b.Width), one ? 0 : a.Height + LineGap, b.Width, one ? finalSize.Height : b.Height));
        return finalSize;
    }
}

/// <summary>A column that shows only the children that fit as a whole.</summary>
internal sealed class FitRows : Panel
{
    public double Spacing { get; init; }
    internal int Shown { get; private set; }

    public FitRows() => ClipToBounds = true;

    private double Fit(double height)
    {
        double y = 0;
        Shown = 0;
        foreach (var c in Children)
        {
            var end = y + (Shown > 0 ? Spacing : 0) + c.DesiredSize.Height;
            if (end > height + 0.5) break;
            y = end;
            Shown++;
        }
        return y;
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var c in Children) c.Measure(new Size(availableSize.Width, double.PositiveInfinity));
        return new Size(Children.Select(c => c.DesiredSize.Width).DefaultIfEmpty(0).Max(), Fit(availableSize.Height));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Fit(finalSize.Height);
        double y = 0;
        for (var i = 0; i < Children.Count; i++)
        {
            var c = Children[i];
            c.Focusable = i < Shown;                                        // Tab does not stop on a row nobody sees
            c.Arrange(i < Shown ? new Rect(0, y, finalSize.Width, c.DesiredSize.Height) : new Rect(0, finalSize.Height + 1000, finalSize.Width, c.DesiredSize.Height));
            y += c.DesiredSize.Height + Spacing;
        }
        return finalSize;
    }
}

/// <summary>CSS grid's repeat(auto-fill, minmax(MinTile, 1fr)): as many equal columns as fit.</summary>
internal sealed class TileGrid : Panel
{
    public double MinTile { get; init; } = 150;
    /// <summary>Always this many columns; 0 = as many as fit.</summary>
    public int Columns { get; init; }
    public double Gap { get; init; } = 8;

    private (int Cols, double Width) Layout(double width)
    {
        if (double.IsInfinity(width)) width = 1000;
        var n = Columns > 0 ? Columns : Math.Max(1, (int)((width + Gap) / (MinTile + Gap)));
        if (Columns == 0 && MinTile > 200) n = Math.Min(n, Math.Max(1, Children.Count));          // big boxes fill the row (auto-fit)
        return (n, (width - Gap * (n - 1)) / n);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var (n, w) = Layout(availableSize.Width);
        foreach (var c in Children) c.Measure(new Size(w, double.PositiveInfinity));
        var h = Children.Chunk(n).Sum(r => r.Max(c => c.DesiredSize.Height) + Gap) - Gap;
        return new Size(w * n + Gap * (n - 1), Math.Max(0, h));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var (n, w) = Layout(finalSize.Width);
        double y = 0;
        foreach (var row in Children.Chunk(n))
        {
            var h = row.Max(c => c.DesiredSize.Height);
            for (var i = 0; i < row.Length; i++) 
            {
                // whole pixels: rounded separately, position and width could put the last border outside
                double x0 = Math.Floor(i * (w + Gap)), x1 = Math.Floor(i * (w + Gap) + w + 0.01);
                row[i].Arrange(new Rect(x0, y, x1 - x0, h));
            }
            y += h + Gap;
        }
        return finalSize;
    }
}
