#pragma warning disable CA1001 // _closed lives as long as the window
using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>Something shown above the window (a dialog, the computer window) until it is closed.</summary>
internal sealed record Layer(Panel View, Action Close)
{
    public Control Box => View.Children[0];
    public DetailWindow? Window { get; init; }
}

// Dialogs and the actions on the selected computers.
internal sealed partial class MainWindow
{
    private const string KofiUrl = "https://ko-fi.com/tidecrestlabs";
    private readonly List<Layer> _layerStack = [];
    private ComputerWindow? _computer;

    private Layer Push(Control box, Action? onClose, double dim, VerticalAlignment align, DetailWindow? window = null)
    {
        box.VerticalAlignment = align;
        box.HorizontalAlignment = HorizontalAlignment.Center;
        var view = new Panel { Background = new SolidColorBrush(Colors.Black, dim), Children = { box } };
        KeyboardNavigation.SetTabNavigation(view, KeyboardNavigationMode.Cycle);
        Layer? layer = null;
        layer = new Layer(view, () =>
        {
            if (!_layerStack.Remove(layer!)) return;
            _layers.Children.Remove(view);
            onClose?.Invoke();
        }) { Window = window };
        _layers.Children.Add(view);
        _layerStack.Add(layer);
        return layer;
    }

    /// <summary>A dialog: title bar with ✕, the content, and the buttons (right-aligned; <paramref name="left"/> at the left).
    /// <paramref name="big"/>: as tall as the window allows, the content fills it, and its corner can be dragged.</summary>
    public Layer Dialog(string title, Control body, Control[]? buttons = null, double width = 720, Action? onClose = null, Control[]? left = null, bool big = false)
    {
        Layer? layer = null;
        var x = new Button { Content = "✕" }.Cls("x");
        x.Click += (_, _) => layer!.Close();
        Avalonia.Automation.AutomationProperties.SetName(x, T("d.close"));
        var head = Ui.Boxed(new DockPanel { Children = { x.Docked(Dock.Right), Ui.Text(title) } }, "Bar", "BorderSoft", new Thickness(0, 0, 0, 1), new Thickness(12, 6, 4, 6));
        var foot = Ui.Row(8, buttons ?? [Ui.Btn(T("d.close"), () => layer!.Close())]);
        foot.HorizontalAlignment = HorizontalAlignment.Right;
        var footer = new Panel { Children = { foot } };
        if (left is not null) footer.Children.Add(Ui.Row(8, left));
        if (big) body.Margin = new Thickness(14);
        var box = Ui.Boxed(new DockPanel
        {
            Children =
            {
                head.Docked(Dock.Top), Ui.Boxed(footer, "Win", "BorderSoft", new Thickness(0, 1, 0, 0), new Thickness(14, 10)).Docked(Dock.Bottom),
                big ? body : new ScrollViewer { Content = body, Padding = new Thickness(14) },
            },
        }, "Win", "Accent");
        box.Width = Math.Min(width, Math.Max(300, Bounds.Width - 32));
        box.MaxHeight = Math.Max(300, Bounds.Height * 0.84);
        box.Margin = new Thickness(0, Bounds.Height * 0.07, 0, 0);
        if (big) Resizable(box);
        box.BoxShadow = BoxShadows.Parse("0 10 40 0 #59000000");
        layer = Push(box, onClose, 0.3, VerticalAlignment.Top);
        return layer;
    }

    private void Resizable(Border box)
    {
        box.Height = box.MaxHeight;
        box.MaxHeight = Math.Max(300, Bounds.Height * 0.93 - 8);
        var grip = new Thumb
        {
            Width = 14, Height = 14, Cursor = new Cursor(StandardCursorType.BottomRightCorner), HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Bottom,
            Template = new FuncControlTemplate<Thumb>((_, _) => new Border
            {
                Background = Brushes.Transparent, Child = new Avalonia.Controls.Shapes.Path { Data = Geometry.Parse("M12,4 L4,12 M12,8 L8,12"), StrokeThickness = 1 }.Res(Avalonia.Controls.Shapes.Shape.StrokeProperty, "Muted"),
            }),
        };
        grip.DragDelta += (_, e) =>
        {
            // the box is centred: it grows on both sides, so the corner follows the pointer at twice the movement
            box.Width = Math.Clamp(box.Width + 2 * e.Vector.X, 520, Math.Max(520, Bounds.Width - 16));
            box.Height = Math.Clamp(box.Height + e.Vector.Y, 360, Math.Max(360, box.MaxHeight));
        };
        var content = box.Child!;
        box.Child = null;
        box.Child = new Panel { Children = { content, grip } };
    }

    public static void FocusSoon(Control c) => Dispatcher.UIThread.Post(() => c.Focus(), DispatcherPriority.Loaded);

    /// <summary>OK / Cancel. <paramref name="safe"/>: a risky choice - Cancel has the focus, so Enter means Cancel.</summary>
    public Task<bool> Confirm(string text, bool safe = false, string title = "ADmiral", string? yesText = null, string? noText = null)
    {
        var done = new TaskCompletionSource<bool>();
        Layer? layer = null;
        var no = Ui.Btn(noText ?? T("d.cancel"), () => layer!.Close());
        var yes = Ui.Btn(yesText ?? T("d.ok"), () =>
        {
            done.TrySetResult(true);
            layer!.Close();
        }, primary: true);
        layer = Dialog(title, new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }, [no, yes], 460, () => done.TrySetResult(false));
        FocusSoon(safe ? no : yes);
        return done.Task;
    }

    // ------------------------------------------------------------------ about the selection
    private bool NeedSelection()
    {
        if (State.Selected.Count > 0) return false;
        Toast(T("need_selection"), bad: true);
        return true;
    }

    private void OpenSelected()
    {
        if (NeedSelection()) return;
        var g = (_grid?.View.SelectedItem as Comp)?.Guid;
        OpenComputer(g is not null && State.Selected.Contains(g) ? g : State.Selected.First());
    }

    public void OpenComputer(string guid)
    {
        var list = (_list.Exists(c => c.Guid == guid) ? _list : State.Computers).Select(c => c.Guid).ToList();
        var win = _computer = new ComputerWindow(this, list, guid);
        OpenWindow(win, () =>
        {
            if (_computer == win) _computer = null;
            _grid?.View.Focus();
        });
    }

    /// <summary>Show a detail window above everything open now; closing it returns there.</summary>
    private void OpenWindow(DetailWindow win, Action? onClose = null)
    {
        win.Root.Width = Math.Min(1180, Bounds.Width - 40);
        win.Root.Height = Math.Min(860, Bounds.Height - 40);
        win.Layer = Push(win.Root, onClose, 0.28, VerticalAlignment.Center, win);
        _ = win.LoadAsync();
    }

    private async Task CopyNames()
    {
        var rows = State.Selected.Count > 0 ? _list.Where(c => State.Selected.Contains(c.Guid)).ToList() : _list;
        if (rows.Count > 0) await Guard(() => CopyText(string.Join("\r\n", rows.Select(c => c.Host)), rows.Count));
    }

    /// <summary>Scan the selected computers, else the open collection / the listed computers, else (All computers) all.</summary>
    private Task ScanSelection(string kind)
    {
        if (State.Selected.Count > 0) return StartJob(kind, [.. State.Selected]);
        if (State.CurrentFleet is { } f) return StartJob(kind, fleetId: (long)f["id"]!);
        return State.Node != "all" ? StartJob(kind, [.. _list.Select(c => c.Guid)]) : StartJob(kind);
    }

    public async Task SetAllowScan(IReadOnlyList<string> ids, bool allow)
    {
        await Guard(async () =>
        {
            var n = await Task.Run(() => Service.SetAllowScan(ids, allow));
            Toast(T("allow_done", ("n", n), ("state", T(allow ? "v.enabled" : "v.disabled").ToLower(Culture))));
            await Reload();
        });
        if (_computer is not null) await _computer.LoadAsync();
    }

    private async Task RemoveComputers(IReadOnlyList<string> ids)
    {
        if (ids.Count == 0 || !await Confirm(T("remove_confirm", ("n", ids.Count)))) return;
        await Guard(async () =>
        {
            var n = await Task.Run(() => Service.RemoveComputers(ids));
            Toast(T("remove_done", ("n", n)));
            State.Selected.Clear();
            await Reload();
        });
    }

    // ------------------------------------------------------------------ collections and tags
    private async Task DeleteCollection()
    {
        if (State.CurrentFleet is not { } f || !await Confirm(T("coll.confirm_delete", ("name", f.S("name"))))) return;
        await Guard(async () =>
        {
            await Task.Run(() => Service.DeleteFleet(f.S("id")));
            Toast(T("coll.deleted"));
            await State.LoadAsync();
            Go("my");
        });
    }

    private Task RemoveFromCollection(JsonObject f, List<string> ids) => Guard(async () =>
    {
        await Task.Run(() => Service.ChangeStaticMembers(f.S("id"), remove: ids));
        Toast(T("coll.removed", ("n", ids.Count)));
        State.Selected.Clear();
        await Reload();
    });

    private void AddToCollectionDialog()
    {
        if (NeedSelection()) return;
        var ids = State.Selected.ToList();
        var title = T("m.add_to_coll").Replace("…", "", StringComparison.Ordinal);
        var statics = State.Fleets.Where(f => f.S("kind") == "static").ToList();
        if (statics.Count == 0)
        {
            Layer? none = null;
            none = Dialog(title, Ui.Callout(T("coll.no_static")),
            [
                Ui.Btn(T("d.cancel"), () => none!.Close()),
                Ui.Btn(T("m.new_coll").Replace("…", "", StringComparison.Ordinal), () => { none!.Close(); FleetEditor(null, "static", ids); }, primary: true),
            ]);
            return;
        }
        var pick = new ComboBox { ItemsSource = statics.Select(f => f.S("name")).ToList(), SelectedIndex = 0 };
        Layer? layer = null;
        layer = Dialog(title, Ui.Field($"{T("coll.pick")} · {T("sb.selected", ("n", ids.Count))}", pick),
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("d.add"), () => _ = Guard(async () =>
            {
                var f = statics[pick.SelectedIndex];
                await Task.Run(() => Service.ChangeStaticMembers(f.S("id"), add: ids));
                layer!.Close();
                Toast(T("coll.added", ("n", ids.Count)));
                await Reload();
            }), primary: true),
        ]);
    }

    private void TagDialog(bool add)
    {
        if (NeedSelection()) return;
        var ids = State.Selected.ToList();
        var box = TagBox();
        Layer? layer = null;
        void Go() => _ = Guard(async () =>
        {
            var tag = (box.Text ?? "").Trim();
            if (tag.Length == 0) return;
            await Task.Run(() => Service.Tag(ids, add ? [tag] : null, add ? null : [tag]));
            layer!.Close();
            Toast(T("tag.done", ("n", ids.Count)));
            await Reload();
        });
        box.KeyDown += (_, e) => { if (e.Key == Key.Enter && !box.IsDropDownOpen) Go(); };
        layer = Dialog(T(add ? "tag.add_title" : "tag.remove_title"), Ui.Field($"{T("tag.name")} · {T("sb.selected", ("n", ids.Count))}", box),
                       [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T(add ? "d.add" : "d.remove"), Go, primary: true)]);
        FocusSoon(box);
    }

    /// <summary>A text field that offers the existing tags.</summary>
    public AutoCompleteBox TagBox() => new() { ItemsSource = State.Tags.Select(t => t.S("tag")).ToList(), FilterMode = AutoCompleteFilterMode.Contains, MinimumPrefixLength = 0 };

    private void ColumnsDialog()
    {
        var shown = (State.Columns ?? ComputerColumns.Default).ToHashSet();
        var boxes = ComputerColumns.All.Select(c => new CheckBox { Content = T("col." + c.Id), Tag = c.Id, IsChecked = shown.Contains(c.Id), IsEnabled = c.Id != "name" }).ToList();
        var list = new StackPanel { Margin = new Thickness(8, 4) };
        list.Children.AddRange(boxes);
        Layer? layer = null;
        void Apply(List<string>? cols)
        {
            State.Columns = cols;
            State.Store.Set("cols", cols);
            layer!.Close();
            RenderPage();
        }
        var pick = Ui.Boxed(new ScrollViewer { Content = list });
        pick.MaxHeight = 320;
        layer = Dialog(T("cols.title"), pick,
        [
            Ui.Btn(T("cols.reset"), () => Apply(null)), Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("d.ok"), () => Apply([.. boxes.Where(b => b.IsChecked == true).Select(b => (string)b.Tag!)]), primary: true),
        ]);
    }

    // ------------------------------------------------------------------ power
    public IEnumerable<MenuItem> PowerItems(IReadOnlyList<string> ids) =>
    [
        Ui.Item(T("m.power_reboot"), "refresh", () => _ = PowerDialog(ids, "reboot")),
        Ui.Item(T("m.power_shutdown"), "block", () => _ = PowerDialog(ids, "shutdown")),
        Ui.Item(T("m.power_wol"), "ping", () => _ = PowerDialog(ids, "wol")),
    ];

    /// <summary>Confirm and start a power action on exactly the computers the service resolved and the dialog names.</summary>
    private async Task PowerDialog(IReadOnlyList<string> ids, string action)
    {
        if (ids.Count == 0) return;
        JsonObject? pv = null;
        await Guard(async () => pv = J.Obj(await Task.Run(() => Service.DeploymentPreview(ids, []))));
        if (pv is null) return;
        static List<string> L(JsonNode? n) => [.. (n as JsonArray ?? []).Select(J.Text)];
        List<string> targets = L(pv["ids"]), names = L(pv["names"]), refused = L(pv["refused"]);
        if (targets.Count == 0)
        {
            Toast(refused.Count > 0 ? T("dp.skipped", ("names", string.Join(", ", refused))) : T("dp.pick_computers"), bad: true);
            return;
        }
        const int max = 40;
        var wol = action == "wol";
        var body = Ui.Col(10, new TextBlock { Text = T("pw.confirm." + action, ("n", targets.Count)), TextWrapping = TextWrapping.Wrap },
            Ui.Boxed(new TextBlock { Text = string.Join(", ", names.Take(max)) + (names.Count > max ? " " + T("dp.more", ("n", names.Count - max)) : ""), TextWrapping = TextWrapping.Wrap }, "Panel2", "BorderSoft", padding: new Thickness(10, 8)));
        if (refused.Count > 0) body.Children.Add(Ui.Text(T("dp.skipped", ("names", string.Join(", ", refused))), "faint", wrap: TextWrapping.Wrap));
        var secs = new TextBox { Text = "60", Width = 90 };
        var text = new TextBox { MaxLength = 512, PlaceholderText = T("ch.power_msg_ph") };
        if (wol) body.Children.Add(Ui.Text(T("pw.wol_hint"), "faint", wrap: TextWrapping.Wrap));
        else body.Children.AddRange([Ui.Row(6, Ui.Text(T("ch.delay")), secs, Ui.Text("s")), Ui.Field(T("pw.text"), text)]);
        Layer? layer = null;
        layer = Dialog(T("pw.title." + action), body,
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("pw.go." + action), () => _ = Guard(async () =>
            {
                int? delay = wol ? null : Math.Clamp(int.TryParse(secs.Text, out var s) && s > 0 ? s : 60, 15, 3600);
                var msg = wol || string.IsNullOrWhiteSpace(text.Text) ? null : text.Text.Trim();
                var job = await Task.Run(() => Service.SendPower(targets, [], action, delay, msg));
                layer!.Close();
                Toast(T("job.power") + "…");
                await Follow(job.Id);
            }), primary: true),
        ]);
    }

    // ------------------------------------------------------------------ AD import
    /// <summary>The OU tree of the AD browser, read level by level as it is opened (only LDAP searches are issued).
    /// null when AD cannot be read (the error was shown).</summary>
    private async Task<(TreeView Tree, string Root)?> OuTree(Action<string> selected)
    {
        JsonObject? first = null;
        await Guard(async () => first = J.Obj(await Task.Run(() => Service.AdOus())));
        if (first is null) return null;
        var root = first.S("root");
        var tree = new TreeView { MinHeight = 120 };
        TreeViewItem Node(string dn, string name, JsonArray? kids = null)
        {
            var item = new TreeViewItem { Header = name, Tag = dn };
            void Fill(JsonArray list)
            {
                item.Items.Clear();
                foreach (var c in J.Rows(list)) item.Items.Add(Node(c.S("dn"), c.S("name")));
            }
            if (kids is not null)
            {
                Fill(kids);
                item.IsExpanded = true;
                return item;
            }
            item.Items.Add(new TreeViewItem { Header = "…", IsEnabled = false });       // read when it is opened
            var loaded = false;
            item.PropertyChanged += (_, e) =>
            {
                if (e.Property != TreeViewItem.IsExpandedProperty || !item.IsExpanded || loaded) return;
                loaded = true;
                _ = Load();
            };
            async Task Load()
            {
                if (await Guard(async () => Fill(J.Obj(await Task.Run(() => Service.AdOus(dn)))["children"] as JsonArray ?? []))) return;
                loaded = false;
                item.IsExpanded = false;
            }
            return item;
        }
        tree.SelectionChanged += (_, _) =>
        {
            if (tree.SelectedItem is TreeViewItem { Tag: string dn }) selected(dn);
        };
        var domain = string.Join('.', root.Split(',').Where(p => p.Trim().StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p.Split('=', 2)[1]));
        var top = Node(root, domain.Length > 0 ? domain : root, first["children"] as JsonArray ?? []);
        tree.Items.Add(top);
        tree.SelectedItem = top;
        return (tree, root);
    }

    /// <summary>Read-only: pick the OU the import of the users starts from; the computers: <see cref="OuPickerDialog"/>.</summary>
    private async Task AdBrowserDialog(bool users = false)
    {
        if (!users)
        {
            await OuPickerDialog();
            return;
        }
        var chosen = "";
        var sel = new TextBlock { TextWrapping = TextWrapping.Wrap }.Cls("mono");
        string root = "";
        var made = await OuTree(dn =>
        {
            chosen = dn;
            sel.Text = dn == root ? T("ad.whole") : dn;
        });
        if (made is not { } m) return;
        root = m.Root;
        if (chosen.Length == 0 || chosen == root) (chosen, sel.Text) = (root, T("ad.whole"));
        var box = Ui.Boxed(m.Tree);
        box.Height = 340;
        Layer? layer = null;
        layer = Dialog(T("ad.title_users"), Ui.Col(8, Ui.Callout(T("ad.hint_users")), box, Ui.Row(6, Ui.Text(T("ad.selected"), "faint"), sel)),
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("ad.import"), () =>
            {
                layer!.Close();
                _ = StartJob("ad-users", baseDn: chosen == root ? null : chosen);
            }, primary: true),
        ]);
    }

    /// <summary>Several OUs from the tree, each as "only itself" or "with everything below it". Without
    /// <paramref name="picked"/>: read their computers now, or save them as a collection (the scan can then go to that
    /// collection); with it (the read scope of the settings): hand the list back.</summary>
    internal async Task OuPickerDialog(IReadOnlyList<AdScope>? initial = null, Action<List<AdScope>>? picked = null)
    {
        var list = (initial ?? []).ToList();
        var current = "";
        var made = await OuTree(dn => current = dn);
        if (made is not { } m) return;
        var root = m.Root;
        var rows = new StackPanel { Spacing = 4 };
        var name = new TextBox { PlaceholderText = T("ad.fleet_name"), Width = 220, MaxLength = 200 };
        Button[] needList = [];
        void Draw()
        {
            rows.Children.Clear();
            for (var i = 0; i < list.Count; i++)
            {
                var at = i;
                var s = list[i];
                var x = new Button { Content = "✕", Padding = new Thickness(6, 0) }.Cls("x");
                x.Click += (_, _) => { list.RemoveAt(at); Dispatcher.UIThread.Post(Draw); };
                Avalonia.Automation.AutomationProperties.SetName(x, T("ad.remove"));
                var below = Ui.Check(T("ad.below"), s.Subtree, on => list[at] = list[at] with { Subtree = on }).Tip(T("ad.below_tip"));
                below.Margin = new Thickness(12, 0, 0, 0);
                rows.Children.Add(new DockPanel
                {
                    Children = { x.Docked(Dock.Right), below.Docked(Dock.Right), new SelectableTextBlock { Text = s.Dn, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center }.Cls("mono") },
                });
            }
            if (list.Count == 0) rows.Children.Add(Ui.Wrapped(T(picked is null ? "ad.none" : "ad.none_scope"), "faint"));
            foreach (var b in needList) b.IsEnabled = list.Count > 0;
        }
        void Add()
        {
            if (current.Length == 0 || current == root) { Toast(T("ad.pick_ou"), bad: true); return; }
            if (list.Exists(s => DnUtil.NormDn(s.Dn) == DnUtil.NormDn(current))) return;
            list.Add(new AdScope(current, false));
            Draw();
        }
        m.Tree.DoubleTapped += (_, _) => Add();
        var box = Ui.Boxed(m.Tree);
        box.Height = 300;
        var scoped = AdScope.FromSettings(Service.Settings.Ldap).Count > 0;
        var body = Ui.Col(8, Ui.Callout(T(picked is null ? "ad.hint_multi" : "ad.hint_scope")), box,
            Ui.Row(8, Ui.Btn(T("ad.add"), Add, "ou"), Ui.Text(T("ad.add_tip"), "faint")),
            Ui.Heading(T("ad.chosen")), rows);
        if (picked is null && scoped) body.Children.Add(Ui.Wrapped(T("ad.scoped_note"), "faint"));
        Layer? layer = null;
        Control[] buttons;
        if (picked is not null)
        {
            var ok = Ui.Btn(T("d.ok"), () => { layer!.Close(); picked(list); }, primary: true);
            buttons = [Ui.Btn(T("d.cancel"), () => layer!.Close()), ok];
        }
        else
        {
            var save = Ui.Btn(T("ad.save_fleet"), () => _ = Guard(async () =>
            {
                var n = (name.Text ?? "").Trim();
                if (n.Length == 0) throw new ArgumentException(T("err.fleet_name_required"));
                var scopes = list.ToList();
                await Task.Run(() => Service.CreateOuFleet(n, scopes, T("ad.fleet_desc")));
                layer!.Close();
                Toast(T("ad.fleet_saved", ("name", n)));
                await Reload();
            }), "coll_dyn").Tip(T("ad.save_fleet_tip"));
            var read = Ui.Btn(T("ad.import_ous"), () =>
            {
                layer!.Close();
                _ = StartJob("ad-sync", scopes: list.ToList());
            }, primary: true);
            var whole = Ui.Btn(T(scoped ? "ad.import_scope" : "ad.import_all"), () =>
            {
                layer!.Close();
                _ = StartJob("ad-sync");
            }).Tip(T(scoped ? "ad.import_scope_tip" : "ad.import_all_tip"));
            needList = [save, read];
            body.Children.Add(Ui.Boxed(Ui.Row(8, Ui.Text(T("ad.as_fleet"), "muted"), name, save), padding: new Thickness(10, 8)));
            buttons = [Ui.Btn(T("d.cancel"), () => layer!.Close()), whole, read];
            layer = Dialog(T("ad.title"), body, buttons, width: 820);
            Draw();
            return;
        }
        layer = Dialog(T("ad.title_scope"), body, buttons, width: 820);
        Draw();
    }

    // ------------------------------------------------------------------ settings, about, shortcuts
    private Control OpenSettings()
    {
        _settings = new SettingsPage(this);
        _settingsNav.Content = _settings.Nav;
        return Page(Ui.PageHead("settings", T("tree.settings"), "", _settings.Actions), _settings.View);
    }

    public Task RestoreComputers() => Guard(async () =>
    {
        Toast(T("restore_done", ("n", await Task.Run(Service.RestoreComputers))));
        await Reload();
    });

    public void AboutDialog()
    {
        const string site = "https://tidecrestlabs.com/";
        var link = Ui.Text("TidecrestLabs").Res(TextBlock.ForegroundProperty, "Link").Clickable(() => OpenUrl(site));
        link.Background = Brushes.Transparent;
        link.Cursor = new Cursor(StandardCursorType.Hand);
        var text = Ui.Col(6, Ui.Text("ADmiral " + Diag.Version, size: 18), Ui.Text(T("about.text"), "muted", wrap: TextWrapping.Wrap));
        if (Service.IsDemo) text.Children.Add(Ui.Text(T("sb.demo"), "faint"));
        text.Children.Add(Ui.Row(4, Ui.Text(T("about.author")), link));
        Dialog(T("m.about"), new DockPanel { Children = { new SvgView(Svg.File("logo.svg"), 96) { Margin = new Thickness(0, 0, 14, 0) }.Docked(Dock.Left), text } });
    }

    public void ShortcutsDialog()
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 24, RowSpacing = 8 };
        foreach (var line in T("keys.list").Split('|'))
        {
            var p = line.Split(" – ", 2);
            var key = Ui.Text(p[0]);
            key.FontWeight = FontWeight.Bold;
            grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            grid.Children.AddRange([key.At(grid.RowDefinitions.Count - 1), Ui.Text(p.Length > 1 ? p[1] : "").At(grid.RowDefinitions.Count - 1, 1)]);
        }
        Dialog(T("keys.title"), grid);
    }

    // ------------------------------------------------------------------ support, program update
    private void SupportDialog()
    {
        var body = Ui.Col(12, new SvgView(Svg.File("kofi.svg"), 120) { HorizontalAlignment = HorizontalAlignment.Center },
                          new TextBlock { Text = T("sup.text"), TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center });
        Layer? layer = null;
        layer = Dialog(T("sup.title"), body,
        [
            Ui.Btn(T("d.close"), () => layer!.Close()),
            Ui.Btn(T("sup.btn"), () =>
            {
                OpenUrl(KofiUrl);
                layer!.Close();
            }, primary: true),
        ]);
    }

    /// <summary>Only ADmiral's own https links (DesktopLogic.OpenUrlHosts) reach the browser.</summary>
    public void OpenUrl(string url) => _ = Guard(async () =>
    {
        if (!DesktopLogic.IsAllowedExternalUrl(url, out var safe)) throw new ArgumentException("this link is not allowed");
        await Launcher.LaunchUriAsync(safe!);
    });

    /// <summary>Once per start: when the background check finds a newer version, offer it with its release notes.</summary>
    private async Task UpdatePromptAsync()
    {
        for (var i = 0; i < 60 && !_closed.IsCancellationRequested; i++)              // at most ~3 minutes (a slow proxy)
        {
            JsonObject u;
            try { u = J.Obj(await Task.Run(Service.AppUpdateState)); }
            catch (Exception exc) when (exc is not OutOfMemoryException) { return; }
            if (!u.Truthy("enabled")) return;
            if (u.Truthy("fresh"))
            {
                if (u.Truthy("available") && !u.Truthy("error")) UpdateDialog(u);
                return;
            }
            await Task.Delay(3000);
        }
    }

    private void UpdateDialog(JsonObject u)
    {
        var can = u.Truthy("can_install");
        var notes = u.S("notes").Trim();
        var box = Ui.Boxed(new ScrollViewer { Content = new TextBlock { Text = notes.Length > 0 ? notes : T("au.no_notes"), TextWrapping = TextWrapping.Wrap }, Padding = new Thickness(10, 8) }, "Panel2");
        box.MaxHeight = 320;
        Layer? layer = null;
        var later = Ui.Btn(T("au.later"), () => layer!.Close());
        var buttons = new List<Control> { later };
        if (can)
        {
            Button? install = null;
            install = Ui.Btn(T("s.au_install", ("v", u.S("latest"))), () => _ = Guard(async () =>
            {
                install!.IsEnabled = later.IsEnabled = false;
                install.Content = T("s.au_downloading");
                try
                {
                    var r = J.Obj(await Task.Run(() => Service.AppUpdateInstall()));
                    Toast(T("s.au_installing", ("v", r.S("version"))));
                }
                finally
                {
                    layer!.Close();
                }
            }), primary: true);
            buttons.Add(install);
        }
        layer = Dialog(T("au.title"), Ui.Col(6, new TextBlock { Text = T("au.text", ("v", u.S("latest")), ("cur", u.S("current"))), TextWrapping = TextWrapping.Wrap },
            Ui.Text(T("au.changes"), "fsec"), box, Ui.Text(T(can ? "au.restart" : "s.au_cannot"), "faint", wrap: TextWrapping.Wrap)), [.. buttons], 560);
        FocusSoon(later);                 // installing restarts the program: always the explicit button
    }
}
