#pragma warning disable CA1001 // _closed lives as long as the window
#pragma warning disable CA1873 // log arguments are cheap here
using ADmiral.Core;
using ADmiral.Desktop;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using Avalonia.Threading;
using Microsoft.Extensions.Logging;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>The main window, laid out like index.html: rail | toolbar, tree + page, status bar; the computer window,
/// dialogs and messages are layers above it.</summary>
internal sealed partial class MainWindow : Window
{
    private static readonly (string Title, (string Id, string Icon)[] Items)[] RailGroups =
    [
        ("rail.inventory", [("devices", "computers"), ("users", "users"), ("printers", "printer"), ("usb", "usb"), ("hardware", "hardware"), ("-", ""), ("software", "apps"), ("vulns", "shield"), ("winupdates", "patch")]),
        ("rail.actions", [("deployments", "rocket"), ("schedules", "sync"), ("reports", "report"), ("chains", "package"), ("packages", "library")]),
        ("rail.tools", [("remote", "ra"), ("message", "message")]),
    ];

    private readonly Border _rail = new Border { BorderThickness = new Thickness(0, 0, 1, 0) }.Res(Border.BackgroundProperty, "Panel2").Res(Border.BorderBrushProperty, "Border");
    private readonly Border _toolbar = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(6, 4) }.Res(Border.BackgroundProperty, "Bar").Res(Border.BorderBrushProperty, "Border");
    private readonly Grid _workspace = new() { Margin = new Thickness(6, 6, 6, 0) };
    private readonly ColumnDefinition _treeCol = new(GridLength.Auto) { MinWidth = 140 }, _splitCol = new(5, GridUnitType.Pixel);
    private readonly DockPanel _treePane = new();
    private readonly GridSplitter _splitter = new() { Background = Brushes.Transparent, ResizeDirection = GridResizeDirection.Columns, MinWidth = 5 };
    private readonly TextBox _treeFilter = new() { Margin = new Thickness(0, 0, 0, 4) };
    private readonly ListBox _tree = new ListBox().Cls("plain");
    private readonly ContentControl _page = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
    private readonly TextBlock _sbLeft = new(), _sbRight = new() { TextDecorations = TextDecorations.Underline };
    private readonly ContentControl _sbMid = new() { VerticalContentAlignment = VerticalAlignment.Center };
    private readonly Panel _layers = new();
    private readonly StackPanel _toasts = new() { Spacing = 6, Margin = new Thickness(0, 0, 14, 34), HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Bottom };
    private readonly Dictionary<string, Button> _tools = [];
    private readonly CancellationTokenSource _closed = new();
    private readonly bool _uiTest;
    private List<TreeNode> _nodes = [];
    private readonly ContentControl _settingsNav = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
    private SettingsPage? _settings;
    private const double CaptionHeight = 32;
    private bool _drawingTree, _forceClose;

    public AppState State { get; }
    public AdmiralService Service => State.Service;

    /// <summary>Completed when the first load finished (tests).</summary>
    public Task Ready { get; private set; } = Task.CompletedTask;

    public MainWindow(AppState state, bool uiTest = false)
    {
        State = state;
        _uiTest = uiTest;
        Title = DesktopLogic.AppName;
        Width = 1360;
        Height = 880;
        MinWidth = 960;
        MinHeight = 620;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        using (var ico = typeof(MainWindow).Assembly.GetManifestResourceStream("admiral.ico")!) Icon = new WindowIcon(ico);
        App.ApplyTheme(Service.Settings.Theme);

        _workspace.ColumnDefinitions.AddRange([_treeCol, _splitCol, new ColumnDefinition(1, GridUnitType.Star)]);
        _treePane.Children.AddRange([_treeFilter.Docked(Dock.Top), _tree, _settingsNav]);
        _workspace.Children.AddRange([_treePane.At(), _splitter.At(0, 1), _page.At(0, 2)]);

        var sb = new DockPanel { Margin = new Thickness(10, 3), MinHeight = 18 };
        var log = new Border { Child = _sbRight, Background = Brushes.Transparent }.Clickable(() => Go("log")).Docked(Dock.Right);
        _sbRight.Res(TextBlock.ForegroundProperty, "Link");
        _sbLeft.Margin = new Thickness(0, 0, 12, 0);
        sb.Children.AddRange([_sbLeft.Docked(Dock.Left), log, _sbMid]);
        foreach (var t in new[] { _sbLeft, _sbRight }) t.FontSize = 12.5;

        var app = new Grid { RowDefinitions = new RowDefinitions("Auto,*,Auto") };
        app.Children.AddRange([_toolbar.At(0), _workspace.At(1),
            new Border { Child = sb, BorderThickness = new Thickness(0, 1, 0, 0) }.Res(Border.BackgroundProperty, "Win").Res(Border.BorderBrushProperty, "Border").At(2)]);
        var shell = new DockPanel { Children = { _rail.Docked(Dock.Left), app } };
        Control page = new Panel { Children = { shell, _layers, _toasts } };
        Content = OperatingSystem.IsWindows() ? new DockPanel { Children = { Caption().Docked(Dock.Top), page } } : page;

        BindTree();
        AddHandler(KeyDownEvent, OnKey, RoutingStrategies.Tunnel);
        SizeChanged += (_, _) => { if (_treeCol.Width.IsAuto) _treeCol.MaxWidth = Math.Max(160, _workspace.Bounds.Width * 0.45); };
        ActualThemeVariantChanged += (_, _) => TitleBar();
        Closing += OnClosing;
        Closed += (_, _) =>
        {
            _closed.Cancel();
            DeletePrinted();
        };
        Opened += (_, _) =>
        {
            TitleBar();
            Ready = BootAsync();
        };
        Service.ExitAfterUpdate = ExitForUpdate;
    }

    private async Task BootAsync()
    {
        RenderAll();
        var loaded = await Guard(State.LoadAsync);
        if (AppState.Find(State.BuildTree(), State.Node) is null) State.Node = "all";
        if (State.Section == "devices") State.Select(State.Node);
        RenderAll();
        if (_uiTest)
        {
            Log.Logger.LogInformation("ui-test result: ok={Ok}", loaded);
            _forceClose = true;
            (Application.Current?.ApplicationLifetime as Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime)?.Shutdown(loaded ? 0 : 1);
            return;
        }
        if (Service.Jobs.List().FirstOrDefault(j => j.Status == "running") is { } running) _ = Follow(running.Id);
        _ = UpdatePromptAsync();
        _ = UsbAlerts();                     // found by the background service while the window was closed
    }

    public void RenderAll()
    {
        _treeFilter.PlaceholderText = T("tree.filter");
        _splitter.Tip(T("tree.splitter"));
        RenderRail();
        RenderToolbar();
        ApplySection();
        RenderPage();
    }

    // ------------------------------------------------------------------ running things
    /// <summary>Run <paramref name="work"/>; a failure becomes a red message (and, when unexpected, a log entry).</summary>
    public async Task<bool> Guard(Func<Task> work)
    {
        try
        {
            await work();
            return true;
        }
        catch (Exception exc) when (exc is not OutOfMemoryException)
        {
            Toast(ErrorText(exc), bad: true);
            return false;
        }
    }

    internal static string ErrorText(Exception exc)
    {
        if (exc is ArgumentException { ParamName: { } p } a) return a.Message.Replace($" (Parameter '{p}')", "", StringComparison.Ordinal);
        if (exc is ArgumentException or NotFound or JobBusy or RetryServiceError or RuleError or PackageError or PacError or PrinterError or SnmpError)
            return exc.Message;
        Log.Logger.LogError(exc, "Window: unexpected {Type}", exc.GetType().Name);
        return $"{exc.GetType().Name}: {Diag.Redact(exc.Message)}";
    }

    public void Toast(string text, bool bad = false)
    {
        var t = Ui.Boxed(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }, lines: new Thickness(1), padding: new Thickness(12, 8));
        var box = new Border { BorderThickness = new Thickness(4, 0, 0, 0), MaxWidth = 420, Child = t, HorizontalAlignment = HorizontalAlignment.Right, BoxShadow = BoxShadows.Parse("2 3 10 0 #40000000") }
            .Res(Border.BorderBrushProperty, bad ? "Bad" : "Accent");
        _toasts.Children.Add(box);
        DispatcherTimer.RunOnce(() => _toasts.Children.Remove(box), TimeSpan.FromSeconds(bad ? 8 : 4));
    }

    /// <summary>A message that stays until the returned action is called.</summary>
    private Action Busy(string text)
    {
        var box = Ui.Boxed(Ui.Text(text, "st-run"), padding: new Thickness(12, 8));
        box.HorizontalAlignment = HorizontalAlignment.Right;
        _toasts.Children.Add(box);
        return () => _toasts.Children.Remove(box);
    }

    public Task SetClipboard(string text) => Clipboard?.SetTextAsync(text) ?? Task.CompletedTask;

    /// <summary>Ask where to save, then write; the chosen path (null = cancelled).</summary>
    public async Task<string?> SaveFile(string name, byte[] content)
    {
        var safe = DesktopLogic.SafeFileName(name);
        var ext = Path.GetExtension(safe);
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            SuggestedFileName = safe, DefaultExtension = ext.TrimStart('.'), ShowOverwritePrompt = true,
            FileTypeChoices = ext.Length > 0 ? [new FilePickerFileType("*" + ext) { Patterns = ["*" + ext] }] : null,
            SuggestedStartLocation = await StorageProvider.TryGetWellKnownFolderAsync(WellKnownFolder.Documents),
        });
        if (file is null) return null;
        await using (var to = await file.OpenWriteAsync())
        {
            if (to.CanSeek) to.SetLength(0);                // nothing of a longer old file stays behind
            await to.WriteAsync(content);
        }
        return file.TryGetLocalPath() ?? file.Name;
    }

    /// <summary>False: cancelled.</summary>
    public async Task<bool> SaveText(string name, string text)
    {
        if (await SaveFile(name, new System.Text.UTF8Encoding(false).GetBytes(text)) is not { } path) return false;
        Toast(T("exp.saved", ("path", path)));
        return true;
    }

    private readonly List<string> _printed = [];

    /// <summary>Write a PDF into an own temporary folder of this user and open it; the folders are removed when the window closes.</summary>
    public async Task OpenPdf(string name, byte[] pdf)
    {
        var dir = Directory.CreateTempSubdirectory("admiral-print-").FullName;
        _printed.Add(dir);
        var path = Path.Combine(dir, DesktopLogic.SafeFileName(name + ".pdf"));
        await File.WriteAllBytesAsync(path, pdf);
        if (!_uiTest && !await Launcher.LaunchFileInfoAsync(new FileInfo(path))) Toast(T("av.no_pdf"), bad: true);
    }

    private void DeletePrinted()
    {
        foreach (var dir in _printed)
        {
            try { Directory.Delete(dir, true); }
            catch (Exception exc) when (exc is IOException or UnauthorizedAccessException) { }          // still open in the viewer
        }
    }

    public Task OpenFolder(string path)
    {
        if (!Directory.Exists(path)) return Task.CompletedTask;
        if (!OperatingSystem.IsWindows()) return Launcher.LaunchDirectoryInfoAsync(new DirectoryInfo(path));
        Shell.OpenFolder(path);
        return Task.CompletedTask;
    }

    public async Task CopyText(string text, int n)
    {
        await SetClipboard(text);
        Toast(T("copied", ("n", n)));
    }

    public async Task Reload()
    {
        await Guard(State.LoadAsync);
        DrawTree();
        if (State.Section == "settings" && _settings is not null) _settings.RefreshStatus();      // keep what is being typed
        else RenderPage();
    }

    /// <summary>Start a job and follow it in the status bar. <paramref name="ids"/> null = every computer; an empty list is
    /// refused here, because the service would take it for "every computer" too.</summary>
    public async Task StartJob(string kind, IReadOnlyList<string>? ids = null, long? fleetId = null, string? baseDn = null, IReadOnlyList<AdScope>? scopes = null)
    {
        if (ids is { Count: 0 })
        {
            Toast(T("page.empty"), bad: true);
            return;
        }
        JobInfo? job = null;
        await Guard(async () => job = await Task.Run(() => ServiceJobs.Start(Service, kind, fleetId, ids, baseDn, scopes: scopes)));
        if (job is not null) await Follow(job.Id);
    }

    public async Task Follow(int id)
    {
        var lastDone = -1;
        var lastLoad = DateTime.MinValue;
        while (!_closed.IsCancellationRequested)
        {
            if (Service.Jobs.Get(id) is not { } job) break;
            State.Job = job;
            UpdateStatus();
            UpdateToolbar();
            if (job.Status != "running")
            {
                var label = T("job." + job.Kind);
                if (job.Status == "error") Toast(T("job.failed", ("label", label), ("err", job.Error)), bad: true);
                else Toast($"{label}: {ResultText(job)}");
                if (job.Kind is "collect" or "full") _ = UsbAlerts();
                break;
            }
            // live results: read the list again (at most every 2 s) when more computers have finished
            if (job.Done != lastDone && DateTime.UtcNow - lastLoad > TimeSpan.FromSeconds(2))
            {
                lastDone = job.Done;
                lastLoad = DateTime.UtcNow;
                await Guard(State.LoadAsync);
            }
            PatchScanStatus();
            await Task.Delay(500);
        }
        if (_closed.IsCancellationRequested) return;
        State.Job = null;
        await Reload();
        if (_computer is not null) await _computer.LoadAsync();
    }

    internal static string ResultText(JobInfo job)
    {
        var r = J.Obj(job.Result);
        if (r.Count == 0) return "OK";
        if (job.Kind is "collect" or "full" && !r.Truthy("attempted") && !r.Truthy("online")) return T("res.nothing");
        return T("res." + job.Kind, [.. r.Select(kv => (kv.Key, (object?)J.Text(kv.Value)))]);
    }

    // ------------------------------------------------------------------ rail
    private void RenderRail()
    {
        var folded = State.Store.Get("rail.collapsed", false);
        Control Item(string icon, string label, bool on, Action click)
        {
            var img = Ui.Icon(icon, folded ? 24 : 18);
            var b = new Border { Child = folded ? img : Ui.Row(9, img, Ui.Text(label)), Margin = new Thickness(0, 0, 0, 1) }.Cls("rail-it", on ? "on" : "");
            if (folded) b.Padding = new Thickness(0, 8);
            Avalonia.Automation.AutomationProperties.SetName(b, label);
            return b.Tip(folded ? label : null).Clickable(click);
        }
        Control Section(string id, string icon) => Item(icon, T("nav." + id), State.Section == id, () => SetSection(id));
        Border Line(Thickness margin) => new Border { Height = 1, Margin = margin }.Res(Border.BackgroundProperty, "Border");

        var chevron = Ui.Icon("chevron");
        if (!folded) chevron.RenderTransform = new RotateTransform(180);
        var fold = new Button { Content = chevron, Width = 24, Height = 24, Padding = default, HorizontalContentAlignment = HorizontalAlignment.Center }.Cls("flat").Tip(T(folded ? "rail.expand" : "rail.collapse"));
        fold.Click += (_, _) =>
        {
            State.Store.Set("rail.collapsed", !folded);
            RenderRail();
        };
        var ver = Ui.Text(Diag.Version, "faint", 11);
        ver.VerticalAlignment = VerticalAlignment.Bottom;
        ver.Margin = new Thickness(0, 0, 0, 2);
        var logo = new SvgView(Svg.File("favicon.svg"), folded ? 28 : 24).Tip(folded ? "ADmiral " + Diag.Version : null);
        Control brand = folded
            ? new StackPanel { Spacing = 8, Margin = new Thickness(0, 2, 0, 8), Children = { logo, fold } }
            : new DockPanel { Margin = new Thickness(8, 2, 8, 10), Children = { fold.Docked(Dock.Right), Ui.Row(8, logo, Ui.Text("ADmiral", size: 15), ver) } };

        var search = Item("scan", T("qs.rail"), false, QuickSearch);
        var top = new StackPanel { Children = { brand, search, Line(new Thickness(6, 7)), Section("overview", "home") } };
        foreach (var (title, items) in RailGroups)
        {
            if (folded) top.Children.Add(Line(new Thickness(6, 8)));
            else
            {
                var h = Ui.Text(T(title), "faint", 11);
                h.Margin = new Thickness(8, 12, 8, 3);
                top.Children.Add(h);
            }
            foreach (var (id, icon) in items) top.Children.Add(id == "-" ? Line(new Thickness(6, 7)) : Section(id, icon));
        }
        var bottom = new StackPanel { Children = { Item("coffee", T("nav.support"), false, SupportDialog), Section("settings", "settings") } };
        var width = folded ? 60 : 188;
        _rail.Width = width;
        _rail.Padding = folded ? new Thickness(6, 10) : new Thickness(8, 10);
        var scroll = new ScrollViewer { Content = top, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        // in a low window the scroll bar gets its own room beside the items
        var foot = new Border { Child = bottom, BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(0, 3, 0, 0) };
        scroll.ScrollChanged += (_, _) =>
        {
            if (scroll.Extent.Height > scroll.Viewport.Height + 0.5) foot.Res(Border.BorderBrushProperty, "Border");        // the list goes on below
            else foot.BorderBrush = null;
            if (_rail.Child is DockPanel d && d.Children.Contains(scroll))
                _rail.Width = width + (scroll.Extent.Height > scroll.Viewport.Height + 0.5 ? Math.Max(0, scroll.Bounds.Width - scroll.Viewport.Width) : 0);
        };
        _rail.Child = new DockPanel { Children = { foot.Docked(Dock.Bottom), scroll } };
    }

    public void SetSection(string id)
    {
        if (State.Section == "settings") App.ApplyTheme(Service.Settings.Theme);        // an unsaved theme preview ends here
        if (State.Section == "message" && id != "message") _msg = new MessageForm();         // leaving the page empties the form
        State.Section = id;
        State.Store.Set("section", id);
        RenderRail();
        ApplySection();
        RenderPage();
    }

    /// <summary>Open a tree node on the Devices page.</summary>
    public void Go(string node)
    {
        if (State.Section != "devices")
        {
            State.Section = "devices";
            State.Store.Set("section", "devices");
            RenderRail();
        }
        State.Select(node);
        ApplySection();
        RenderPage();
        if (_tree.SelectedItem is { } sel) _tree.ScrollIntoView(sel);
    }

    private void ApplySection()
    {
        var devices = State.Section == "devices";
        bool settings = State.Section == "settings", pane = devices || settings;
        _toolbar.IsVisible = _treeFilter.IsVisible = _tree.IsVisible = devices;
        _settingsNav.IsVisible = settings;
        _treePane.IsVisible = _splitter.IsVisible = pane;
        _treeCol.MinWidth = pane ? 140 : 0;
        _splitCol.Width = new GridLength(pane ? 5 : 0);
        if (!pane) _treeCol.Width = GridLength.Auto;
        if (!settings)
        {
            _settings = null;
            _settingsNav.Content = null;
        }
        DrawTree();
    }

    // ------------------------------------------------------------------ toolbar
    private void RenderToolbar()
    {
        _tools.Clear();
        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 1 };
        void Add(string id, string icon, string label, Action<Button> click, bool drop = false) =>
            bar.Children.Add(_tools[id] = Ui.ToolButton(icon, T(label), click, drop));
        Add("scan", "scan", "tb.scan", ScanMenu, drop: true);
        Add("adsync", "sync", "tb.ad_sync", b => _ = OuPickerDialog());
        bar.Children.Add(Ui.ToolSep());
        Add("library", "library", "tb.library", _ => Go("lib"));
        Add("new-coll", "dyn", "tb.new_coll", _ => NewCollection());
        bar.Children.Add(Ui.ToolSep());
        Add("export", "export", "tb.export", _ => ExportDialog());
        Add("group", "group", "tb.group", _ => GroupCompareDialog());
        bar.Children.Add(Ui.ToolSep());
        Add("details", "details", "tb.details", _ => OpenSelected());
        Add("columns", "columns", "m.columns", _ => ColumnsDialog());
        Add("copy", "copy", "tb.copy", b => _ = CopyNames());
        Add("delete", "delete", "tb.delete", b => _ = DeleteCollection());
        _toolbar.Child = new ScrollViewer { Content = bar, HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled };
        UpdateToolbar();
    }

    private void ScanMenu(Button b)
    {
        // the toolbar's menu always covers every computer, also when rows are selected (those have the right-click menu)
        var m = new MenuFlyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
        m.Items.Add(Ui.Item(T("m.scan_all_full"), "scan", () => _ = StartJob("full")));
        m.Items.Add(Ui.Item(T("m.scan_all_ping"), "ping", () => _ = StartJob("scan")));
        m.Items.Add(Ui.Item(T("m.scan_all_inv"), "details", () => _ = StartJob("collect")));
        m.Items.Add(new Separator());
        m.Items.Add(Ui.Item(T("m.ad_sync"), "sync", () => _ = OuPickerDialog()));
        m.ShowAt(b);
    }

    private void UpdateToolbar()
    {
        if (_tools.Count == 0) return;
        bool sel = State.Selected.Count > 0, fleet = State.CurrentFleet is not null, grid = _grid is not null, rows = grid && _list.Count > 0;
        _tools["details"].IsEnabled = sel;
        _tools["columns"].IsEnabled = grid;
        _tools["copy"].IsEnabled = sel || rows;
        _tools["delete"].IsEnabled = _tools["group"].IsEnabled = fleet;
        _tools["export"].IsEnabled = fleet || rows;
        _tools["scan"].IsEnabled = _tools["adsync"].IsEnabled = !State.JobRunning;
    }

    private void UpdateStatus()
    {
        _sbLeft.Text = _pageStatus is not null ? _pageStatus : _grid is not null
            ? T("sb.count", ("n", _list.Count)) + (State.Selected.Count > 0 ? " " + T("sb.selected", ("n", State.Selected.Count)) : "")
            : T("sb.count", ("n", State.Computers.Count));
        if (State.JobRunning)
        {
            var job = State.Job!;
            _sbRight.Text = job.Kind is "scan" or "collect" or "full" && job.Total > 0 ? T("sb.scanning", ("n", job.Active.Count)) : T("job." + job.Kind);
            _sbMid.Content = Ui.Row(6, Ui.Text(T("job." + job.Kind), "muted", 12.5), Ui.Meter(job.Total > 0 ? 100.0 * job.Done / job.Total : 0, 90, 6), Ui.Text(job.Message, "muted", 12.5));
        }
        else
        {
            _sbRight.Text = T(_upload is null ? "sb.idle" : "pk.up.busy");
            _sbMid.Content = _upload is { } u ? UploadBar(u) : Ui.Text(Service.IsDemo ? T("sb.demo") : "", "muted", 12.5);
        }
    }

    // ------------------------------------------------------------------ tree
    private void BindTree()
    {
        _tree.SelectionChanged += (_, _) =>
        {
            if (_drawingTree || _tree.SelectedItem is not ListBoxItem { Tag: TreeNode n } || n.Id == State.Node) return;
            State.Select(n.Id);
            RenderPage();
        };
        _tree.DoubleTapped += (_, _) => { if (_tree.SelectedItem is ListBoxItem { Tag: TreeNode { Children.Count: > 0 } n }) ToggleNode(n.Id); };
        _tree.KeyDown += (_, e) =>
        {
            if (e.Key is not (Key.Left or Key.Right) || _tree.SelectedItem is not ListBoxItem { Tag: TreeNode { Children.Count: > 0 } n }) return;
            e.Handled = true;
            if (State.Expanded.Contains(n.Id) != (e.Key == Key.Right)) ToggleNode(n.Id);
        };
        _treeFilter.TextChanged += (_, _) =>
        {
            State.TreeFilter = _treeFilter.Text ?? "";
            DrawTree();
        };
        _splitter.DragStarted += (_, _) => _treeCol.MaxWidth = Math.Max(160, _workspace.Bounds.Width * 0.7);
        _splitter.DoubleTapped += (_, _) =>
        {
            _treeCol.Width = GridLength.Auto;
            _treeCol.MaxWidth = Math.Max(160, _workspace.Bounds.Width * 0.45);
        };
    }

    private void ToggleNode(string id)
    {
        State.Toggle(id);
        DrawTree();
        (_tree.SelectedItem as ListBoxItem)?.Focus();
    }

    private void DrawTree()
    {
        _nodes = State.BuildTree();
        if (State.Section != "devices") return;
        _drawingTree = true;
        var offset = (_tree.Scroll as ScrollViewer)?.Offset ?? default;
        var items = State.VisibleRows(_nodes).Select(r => TreeRow(r.Node, r.Depth, r.Open)).ToList();
        _tree.ItemsSource = items;
        _tree.SelectedItem = items.Find(i => ((TreeNode)i.Tag!).Id == State.Node);
        if (_tree.Scroll is ScrollViewer sv) sv.Offset = offset;
        _drawingTree = false;
    }

    private ListBoxItem TreeRow(TreeNode n, int depth, bool open)
    {
        var chevron = Ui.Icon("chevron", 12);
        if (open) chevron.RenderTransform = new RotateTransform(90);
        var twist = new Border { Width = 14, Height = 18, Child = chevron, Background = Brushes.Transparent, Opacity = n.Children.Count > 0 ? 1 : 0, IsHitTestVisible = n.Children.Count > 0 };
        twist.PointerPressed += (_, e) =>
        {
            e.Handled = true;                  // open / close only: the selected node stays
            ToggleNode(n.Id);
        };
        var row = Ui.Row(5, twist, Ui.Icon(n.Icon), Ui.Text(n.Label));
        if (n.Count is { } c) row.Children.Add(Ui.Text($"({c})", "faint"));
        row.Margin = new Thickness(4 + depth * 16, 1.5, 6, 1.5);
        return new ListBoxItem { Content = row, Tag = n };
    }

    // ------------------------------------------------------------------ keyboard
    private void OnKey(object? sender, KeyEventArgs e)
    {
        var ctrl = e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta);
        if (_layerStack.Count > 0)
        {
            if (e.Key == Key.Escape)
            {
                e.Handled = true;
                _layerStack[^1].Close();
            }
            else if (_layerStack[^1].Window is { } win && e.KeyModifiers == KeyModifiers.Alt && e.Key is Key.Left or Key.Right)
            {
                e.Handled = true;
                win.Step(e.Key == Key.Left ? -1 : 1);
            }
            else if (_layerStack[^1].Window is { } shown && ctrl && e.Key == Key.P)
            {
                e.Handled = true;
                shown.PrintShown();
            }
            return;
        }
        if (ctrl && e.Key == Key.K)
        {
            e.Handled = true;
            QuickSearch();
            return;
        }
        if (e.Key == Key.F5)
        {
            e.Handled = true;
            _ = Reload();
            return;
        }
        if (ctrl && e.Key == Key.F)
        {
            e.Handled = true;
            _pageFilter?.Focus();
            return;
        }
        if (_grid is null || e.Source is TextBox || _grid.View.IsKeyboardFocusWithin is false) return;
        e.Handled = true;
        if (e.Key == Key.Enter) OpenSelected();
        else if (ctrl && e.Key == Key.C) _ = CopyNames();
        else if (e.Key == Key.Delete && State.Selected.Count > 0) _ = RemoveComputers([.. State.Selected]);
        else if (e.Key == Key.Escape) _grid.View.SelectedItems.Clear();
        else e.Handled = false;
    }

    // ------------------------------------------------------------------ title bar, closing, update
    /// <summary>Windows: ADmiral draws its own title bar, so the minimize / maximize / close buttons (the theme's, at the right
    /// end) never depend on what the system paints there.</summary>
    private Border Caption()
    {
        ExtendClientAreaToDecorationsHint = true;
        ExtendClientAreaTitleBarHeightHint = CaptionHeight;
        WindowDrawnDecorations.SetTitleBarDecorations(this, TitleBarDecorations.MinimizeButton | TitleBarDecorations.MaximizeButton | TitleBarDecorations.CloseButton);
        var text = Ui.Text(DesktopLogic.AppName, size: 12.5);
        var bar = new Border
        {
            Height = CaptionHeight, IsHitTestVisible = false, Padding = new Thickness(10, 0), BorderThickness = new Thickness(0, 0, 0, 1),
            Child = Ui.Row(8, new SvgView(Svg.File("logo.svg"), 16), text),
        }.Res(Border.BackgroundProperty, "Panel").Res(Border.BorderBrushProperty, "Border");
        Activated += (_, _) => text.Opacity = 1;
        Deactivated += (_, _) => text.Opacity = 0.55;
        return bar;
    }

    /// <summary>Windows: dark / light title bar, on Windows 11 in exactly the toolbar's colours.</summary>
    private void TitleBar()
    {
        if (!OperatingSystem.IsWindows() || TryGetPlatformHandle() is not { } h) return;
        static int Ref(int rgb) => ((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF);
        var dark = ActualThemeVariant == ThemeVariant.Dark;
        var on = dark ? 1 : 0;
        if (NativeMethods.DwmSetWindowAttribute(h.Handle, NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE, ref on, sizeof(int)) != 0)
            _ = NativeMethods.DwmSetWindowAttribute(h.Handle, NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, ref on, sizeof(int));
        if (Environment.OSVersion.Version.Build < 22000) return;
        var (caption, text) = DesktopLogic.TitleBarColors(dark);
        int c = Ref(caption), t = Ref(text);
        _ = NativeMethods.DwmSetWindowAttribute(h.Handle, NativeMethods.DWMWA_CAPTION_COLOR, ref c, sizeof(int));
        _ = NativeMethods.DwmSetWindowAttribute(h.Handle, NativeMethods.DWMWA_TEXT_COLOR, ref t, sizeof(int));
    }

    private void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_forceClose || _uiTest) return;
        int n;
        try
        {
            n = Service.UnfinishedDeployments();
        }
        catch (Exception exc) when (exc is not OutOfMemoryException)      // never trap the user in a window that cannot be closed
        {
            Log.Logger.LogError(exc, "close confirmation failed");
            return;
        }
        if (n == 0) return;
        e.Cancel = true;
        _ = Ask();

        async Task Ask()
        {
            if (!await Confirm(I18n.T("dep.close_confirm", ("n", n)), safe: true)) return;
            _forceClose = true;
            Close();
        }
    }

    /// <summary>The update installer was started: leave the window cleanly; end the process if that takes too long.</summary>
    private void ExitForUpdate() => new Thread(() =>
    {
        Thread.Sleep(2500);
        Dispatcher.UIThread.Post(() =>
        {
            _forceClose = true;
            Close();
        });
        Thread.Sleep(15000);
        Environment.Exit(0);
    }) { IsBackground = true, Name = "admiral-update-exit" }.Start();
}
