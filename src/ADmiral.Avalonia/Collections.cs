#pragma warning disable CA1001 // _closed lives as long as the window
using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Collections: the editor, the comparison with an AD group, and the export (report) of the listed computers.
internal sealed partial class MainWindow
{
    private List<string> SelectedGuids() => [.. State.Selected];

    /// <summary>"New collection": a static one of the selected computers, a dynamic one without a selection.</summary>
    private void NewCollection() => FleetEditor(null, State.Selected.Count > 0 ? "static" : "dynamic", SelectedGuids());

    private void EditCollection()
    {
        if (State.CurrentFleet is { } f) FleetEditor(f);
        else Toast(T("need_collection"), bad: true);
    }

    // ------------------------------------------------------------------ small parts of the dialogs
    /// <summary>Buttons of which one is on.</summary>
    private static Border Segments((string Id, string Text)[] options, string on, Action<string> changed)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal };
        foreach (var (id, text) in options)
        {
            var b = new Button { Content = Ui.Text(text), Tag = id }.Cls("seg", id == on ? "on" : "");
            b.Click += (_, _) =>
            {
                foreach (var x in row.Children) x.Classes.Set("on", x == b);
                changed(id);
            };
            row.Children.Add(b);
        }
        return new Border { Child = row, BorderThickness = new Thickness(1), HorizontalAlignment = HorizontalAlignment.Left }.Res(Border.BorderBrushProperty, "BtnBorder");
    }

    /// <summary>A drop-down; options with the same <see cref="Choice.Group"/> stand under that title.</summary>
    private static ComboBox Pick(IEnumerable<Choice> options, string current, Action<string> changed)
    {
        var box = new ComboBox();
        var group = "";
        foreach (var o in options)
        {
            if (o.Group != group)
            {
                group = o.Group;
                box.Items.Add(new ComboBoxItem { Content = group, IsEnabled = false, FontWeight = FontWeight.SemiBold });
            }
            var item = new ComboBoxItem { Content = o.Label, Tag = o.Id };
            box.Items.Add(item);
            if (o.Id == current) box.SelectedItem = item;
        }
        box.SelectionChanged += (_, _) => { if (box.SelectedItem is ComboBoxItem { Tag: string id }) changed(id); };
        return box;
    }

    /// <summary>A text field that offers known values while typing.</summary>
    private static AutoCompleteBox Suggest(string value, string placeholder, IEnumerable<string> known, Action<string> changed)
    {
        var box = new AutoCompleteBox
        {
            ItemsSource = known.Where(v => v.Length > 0).Distinct().Order(StringComparer.CurrentCultureIgnoreCase).Take(300).ToList(),
            FilterMode = AutoCompleteFilterMode.Contains, MinimumPrefixLength = 1, PlaceholderText = placeholder, Text = value, HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        box.TextChanged += (_, _) => changed(box.Text ?? "");
        return box;
    }

    private static Grid ConditionRow(string columns, params Control[] parts)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions(columns), ColumnSpacing = 6 };
        for (var i = 0; i < parts.Length; i++) g.Children.Add(parts[i].At(0, i));
        return g;
    }

    private static Button RemoveButton(Action click)
    {
        var b = Ui.Btn("✕", click);
        b.Padding = new Thickness(8, 4);
        Avalonia.Automation.AutomationProperties.SetName(b, T("d.remove"));
        return b;
    }

    private static Border MatchPicker(string match, Action<string> changed) => Segments([("all", T("coll.match_all")), ("any", T("coll.match_any"))], match == "any" ? "any" : "all", changed);

    private static StackPanel Labelled(string key, Control c) => Ui.Row(6, Ui.Text(T(key), "muted"), c);

    // ------------------------------------------------------------------ collection editor
    private sealed class RuleRow
    {
        public string Field = "name", Op = "glob", Value = "";
    }

    /// <summary>Create (<paramref name="fleet"/> = null) or change a collection.</summary>
    private void FleetEditor(JsonObject? fleet, string newKind = "dynamic", List<string>? preset = null, string presetName = "")
    {
        var schema = Rules.Schema();
        var types = schema.Fields.ToDictionary(f => f.Field, f => f.Type);
        var kind = fleet?.S("kind") ?? newKind;
        var rules = fleet?["rules"];
        var match = rules.S("match") == "any" ? "any" : "all";
        var conds = J.Rows((rules as JsonObject)?["conditions"]).Select(c => new RuleRow { Field = c.S("field"), Op = c.S("op"), Value = c.S("value") }).Where(c => types.ContainsKey(c.Field)).ToList();
        if (conds.Count == 0) conds.Add(new RuleRow { Field = "ou", Op = "contains" });
        List<string> before = fleet is not null && kind == "static" ? [.. (fleet["guids"] as JsonArray ?? []).Select(J.Text)] : [];
        var members = fleet is not null ? [.. before] : preset ?? [];                 // kept while the type is switched

        TextBox name = new() { Text = fleet?.S("name") ?? presetName }, desc = new() { Text = fleet?.S("description") };
        var group = new TextBox { Text = fleet?.S("ad_group_dn"), PlaceholderText = "CN=Deploy-Office-Pilot,OU=Groups,DC=corp,DC=local" }.Cls("mono");
        var body = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        var result = new TextBlock { Text = "…", TextWrapping = TextWrapping.Wrap };
        Layer? layer = null;

        // the preview follows the typing; only the newest answer is shown
        var wait = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(220) };
        var asked = 0;
        JsonObject RuleSet() => new()
        {
            ["match"] = match,
            ["conditions"] = new JsonArray([.. conds.Select(c => (JsonNode)new JsonObject { ["field"] = c.Field, ["op"] = c.Op, ["value"] = schema.NoValueOps.Contains(c.Op) ? null : c.Value })]),
        };
        wait.Tick += async (_, _) =>
        {
            wait.Stop();
            var no = ++asked;
            void Faint(string text)
            {
                if (no != asked) return;
                result.Inlines = [];
                result.Text = text;
                result.Classes.Set("faint", true);
            }
            if (conds.Exists(c => !schema.NoValueOps.Contains(c.Op) && string.IsNullOrWhiteSpace(c.Value)))
            {
                Faint(T("r.value") + "…");
                return;
            }
            try
            {
                var set = RuleSet();
                var rows = await Task.Run(() => Service.PreviewRules(set));
                if (no != asked) return;
                result.Classes.Set("faint", false);
                Rich(result, T("coll.preview", ("n", rows.Count), ("o", rows.Count(c => c["online"] is true)))
                             + (rows.Count > 0 ? "\n" + string.Join(", ", rows.Take(25).Select(c => c["name"])) + (rows.Count > 25 ? "…" : "") : ""));
            }
            catch (Exception exc) when (exc is not OutOfMemoryException)
            {
                Faint(ErrorText(exc));
            }
        };
        void Preview()
        {
            wait.Stop();
            wait.Start();
        }
        void Later() => Dispatcher.UIThread.Post(Draw);                                // not while the drop-down is still closing

        string FieldName(string f) => Has("r.field." + f) ? T("r.field." + f) : schema.Fields.First(x => x.Field == f).Label;
        Control ValueInput(RuleRow c)
        {
            if (schema.NoValueOps.Contains(c.Op)) return new Panel();
            if (types[c.Field] == Rules.Bool)
            {
                if (c.Value != "false") c.Value = "true";
                return Pick([new("true", T("v.yes")), new("false", T("v.no"))], c.Value, v => { c.Value = v; Preview(); });
            }
            var known = c.Field switch
            {
                "tag" => State.Tags.Select(t => t.S("tag")), "os" => State.Computers.Select(x => x.S("os")), "ou" => State.Computers.Select(x => x.Ou),
                "manufacturer" => State.Computers.Select(x => x.I("manufacturer")), "model" => State.Computers.Select(x => x.I("model")), _ => [],
            };
            return Suggest(c.Value, T("r.value"), known, v => { c.Value = v; Preview(); });
        }
        void Draw()
        {
            if (layer is not null) layer.Box.Width = Math.Min(kind == "static" ? 980 : 720, Math.Max(300, Bounds.Width - 32));
            if (kind == "static")
            {
                wait.Stop();
                var items = State.Computers.OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase)
                    .Select(c => new Choice(c.Guid, c.Name, Hint: string.Join(" · ", new[] { c.OsShort, string.Join('/', c.Ou.Split('/').Skip(1)) }.Where(x => x.Length > 0)))).ToList();
                var dual = new DualList(items, members, T("coll.available"), T("coll.in_coll"), false, ids => members = ids);
                dual.View.Height = 360;
                body.Content = dual.View;
                return;
            }
            var list = Ui.Col(6);
            foreach (var c in conds)
            {
                var ops = schema.Ops[types[c.Field]];
                if (!ops.Contains(c.Op)) c.Op = ops[0];
                var x = RemoveButton(() => { conds.Remove(c); Draw(); });
                x.IsEnabled = conds.Count > 1;
                list.Children.Add(ConditionRow("1.3*,*,1.4*,Auto",
                    Pick(schema.Fields.Select(f => new Choice(f.Field, FieldName(f.Field))), c.Field, v =>
                    {
                        (c.Field, c.Value) = (v, "");
                        Later();
                    }),
                    Pick(ops.Select(o => new Choice(o, Has("r.op." + o) ? T("r.op." + o) : o)), c.Op, v => { c.Op = v; Later(); }), ValueInput(c), x));
            }
            var add = Ui.Btn(T("coll.add_cond"), () => { conds.Add(new RuleRow()); Draw(); });
            add.HorizontalAlignment = HorizontalAlignment.Left;
            (result.Parent as Border)?.Child = null;                                  // it moves into the new body
            body.Content = Ui.Col(10, Labelled("coll.match", MatchPicker(match, v => { match = v; Preview(); })), list, add,
                                  Ui.Boxed(result, "Panel2", "BorderSoft", padding: new Thickness(10, 8)), Ui.Text(T("coll.hint"), "faint", wrap: TextWrapping.Wrap));
            Preview();
        }

        var all = Ui.Col(10, ConditionRow("*,*", Ui.Field(T("coll.name"), name), Ui.Field(T("coll.desc"), desc)), Ui.Field(T("coll.group"), group));
        if (fleet is null) all.Children.Add(Labelled("coll.type", Segments([("dynamic", T("coll.type_dyn")), ("static", T("coll.type_stat"))], kind, v => { kind = v; Draw(); })));
        all.Children.Add(body);
        Button? save = null;
        save = Ui.Btn(T(fleet is null ? "d.create" : "d.save"), async () =>
        {
            save!.IsEnabled = false;                                                  // a second click must not create it twice
            await Guard(async () =>
            {
                string n = name.Text ?? "", d = desc.Text ?? "", g = group.Text ?? "";
                var set = kind == "dynamic" ? RuleSet() : null;
                JsonObject saved;
                if (fleet is null) saved = J.Obj(await Task.Run(() => Service.CreateFleet(n, kind, d, set, g, kind == "static" ? members : null)));
                else
                {
                    var id = fleet.S("id");
                    List<string> add = [.. members.Except(before)], remove = [.. before.Except(members)];
                    saved = J.Obj(await Task.Run(() =>
                    {
                        var r = Service.UpdateFleet(id, n, d, set, g);
                        if (add.Count + remove.Count > 0) Service.ChangeStaticMembers(id, add, remove);
                        return r;
                    }));
                }
                layer!.Close();
                Toast(fleet is null ? T("coll.created", ("name", saved.S("name"))) : T("coll.saved"));
                await State.LoadAsync();
                Go("f:" + saved.S("id"));
            });
            save.IsEnabled = true;
        }, primary: true);
        layer = Dialog(fleet is null ? T("coll.new") : T("coll.edit", ("name", fleet.S("name"))), all, [Ui.Btn(T("d.cancel"), () => layer!.Close()), save], onClose: wait.Stop);
        Draw();
        FocusSoon(name);
    }

    // ------------------------------------------------------------------ AD group comparison
    /// <summary>READ-ONLY: the collection against the AD group's current members. ADmiral never changes Active Directory; the
    /// lists can be copied for the administrator's own tools.</summary>
    private void GroupCompareDialog()
    {
        if (State.CurrentFleet is not { } fleet)
        {
            Toast(T("need_collection"), bad: true);
            return;
        }
        Layer? layer = null;
        var title = T("gs.title", ("name", fleet.S("name")));
        if (fleet.S("ad_group_dn").Length == 0)
        {
            layer = Dialog(title, Ui.Callout(T("gs.no_group")),
            [
                Ui.Btn(T("d.close"), () => layer!.Close()),
                Ui.Btn(T("page.edit"), () => { layer!.Close(); FleetEditor(fleet); }, primary: true),
            ]);
            return;
        }
        var plan = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch, Content = Ui.Text("…", "faint") };
        StackPanel List(List<string> names, string color, string key)
        {
            var head = Ui.Text(T(key, ("n", names.Count)), wrap: TextWrapping.Wrap);
            head.FontWeight = FontWeight.Bold;
            if (names.Count == 0) return Ui.Col(4, head, Ui.Text(T("gs.none"), "faint"));
            var copy = Ui.Btn("", () => _ = Guard(() => CopyText(string.Join("\r\n", names), names.Count))).Tip(T("tb.copy"));
            copy.Content = Ui.Icon("copy", 14);
            copy.Padding = new Thickness(8, 2);
            var text = new SelectableTextBlock { Text = string.Join("\n", names) }.Res(TextBlock.ForegroundProperty, color);
            var top = new WrapPanel { ItemSpacing = 8 };
            top.Children.AddRange([head, copy]);
            return Ui.Col(4, top, new ScrollViewer { Content = text, MaxHeight = 200 });
        }
        void Load() => _ = Guard(async () =>
        {
            var id = fleet.S("id");
            var r = J.Obj(await Task.Run(() => Service.GroupCompare(id)));
            static List<string> Names(JsonNode? n) => [.. J.Rows(n).Select(x => x.S("name"))];
            List<string> missing = Names(r["missing"]), extra = Names(r["extra"]);
            var other = (r["other_members"] as JsonArray)?.Count ?? 0;
            var col = Ui.Col(8, ConditionRow("*,*", List(missing, "Bad", "gs.missing"), List(extra, "Ok", "gs.extra")),
                             Ui.Text(T("gs.matching", ("n", r.S("matching"))) + (other > 0 ? " · " + T("gs.other", ("n", other)) : ""), "faint", wrap: TextWrapping.Wrap));
            if (missing.Count + extra.Count == 0) col.Children.Add(Ui.Callout(T("gs.in_sync")));
            plan.Content = col;
        });
        var dn = new SelectableTextBlock { Text = fleet.S("ad_group_dn"), TextWrapping = TextWrapping.Wrap }.Cls("mono");
        layer = Dialog(title, Ui.Col(10, dn, Ui.Callout(T("gs.readonly")), plan), [Ui.Btn(T("d.close"), () => layer!.Close())], left: [Ui.Btn(T("m.refresh"), Load, "refresh")]);
        Load();
    }

    // ------------------------------------------------------------------ export (report)
    /// <summary>The report of the selected, else of the listed computers: "Layout" = the columns and their order, "Filter" =
    /// which computers. Both are remembered. A collection can also be exported in the service's own formats.</summary>
    private void ExportDialog()
    {
        var fleet = State.CurrentFleet;
        var picked = State.Selected.Count > 0;
        List<Comp> rows = picked ? [.. State.Selected.Select(g => State.ByGuid.GetValueOrDefault(g)).OfType<Comp>().OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase)] : [.. _list];
        var title = picked ? T("exp.selection") : fleet?.S("name") ?? AppState.Find(_nodes, State.Node)?.Label ?? "";
        var report = new Report(State);
        var cols = State.Store.Get("report.cols", new List<string>()).Where(id => report.Column(id) is not null).ToList();
        if (cols.Count == 0) cols = [.. Report.DefaultColumns];
        var filter = State.Store.Get("report.filter", new ReportFilter());
        filter.Conds = [.. (filter.Conds ?? []).Where(f => report.Column(f.Col) is not null && Report.Ops.Contains(f.Op))];
        string[] full = fleet is null ? [] : ["json", "ansible", "ps1"];
        var format = "csv";
        var tab = "layout";

        var online = new CheckBox { Content = T("exp.online"), VerticalAlignment = VerticalAlignment.Bottom };
        var count = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var filterTab = Ui.Text("");
        var filterHost = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        var filterPage = new ScrollViewer { Content = filterHost };
        Layer? layer = null;
        Button? toCollection = null;
        List<Comp> Rows() => report.Filtered(online.IsChecked == true ? rows.Where(c => c.Online == true) : rows, filter);
        bool IsFull() => full.Contains(format);
        void Count()
        {
            int n = Rows().Count, active = filter.Conds.Count(f => f.Active);
            filterTab.Text = T("rp.filter") + (active > 0 ? $" ({active})" : "");
            if (IsFull()) Rich(count, T("rp.server_note"));
            else Rich(count, T("rp.count", ("n", n), ("c", cols.Count)) + (active > 0 ? " · " + T("rp.of", ("n", rows.Count)) : ""));
            toCollection!.IsEnabled = n > 0;
        }

        var dual = new DualList([.. report.Columns.Select(c => new Choice(c.Id, c.Label, T(c.Category)))], cols, T("rp.available"), T("rp.chosen"), true, ids =>
        {
            cols = ids;
            Count();
        });
        void DrawFilter()
        {
            var list = Ui.Col(6);
            foreach (var f in filter.Conds)
            {
                var version = f.Op.StartsWith("ver_", StringComparison.Ordinal);
                var known = rows.Select(report.Column(f.Col)!.Value).Distinct().ToList();
                AutoCompleteBox Input(string value, Action<string> set) => Suggest(value, T(version ? "rp.version" : "r.value"), known, v => { set(v); Count(); });
                var values = f.Op == "ver_between" ? ConditionRow("*,Auto,*", Input(f.Value, v => f.Value = v), Ui.Text("–", "faint"), Input(f.Value2, v => f.Value2 = v))
                                                   : ConditionRow("*", Input(f.Value, v => f.Value = v));
                list.Children.Add(ConditionRow("1.3*,*,1.6*,Auto",
                    Pick(report.Columns.Select(c => new Choice(c.Id, c.Label, T(c.Category))), f.Col, v => { f.Col = v; Dispatcher.UIThread.Post(DrawFilter); }),
                    Pick(Report.Ops.Select(o => new Choice(o, T("rp.op." + o))), f.Op, v => { f.Op = v; Dispatcher.UIThread.Post(DrawFilter); }),
                    values, RemoveButton(() => { filter.Conds.Remove(f); DrawFilter(); })));
            }
            if (filter.Conds.Count == 0) list.Children.Add(Ui.Text(T("rp.no_filter"), "faint", wrap: TextWrapping.Wrap));
            var add = Ui.Btn(T("coll.add_cond"), () => { filter.Conds.Add(new ReportCondition()); DrawFilter(); });
            add.HorizontalAlignment = HorizontalAlignment.Left;
            filterHost.Content = Ui.Col(10, Labelled("coll.match", MatchPicker(filter.Match, v => { filter.Match = v; Count(); })), list, add, Ui.Text(T("rp.filter_hint"), "faint", wrap: TextWrapping.Wrap));
            Count();
        }

        var tabs = Ui.Row(2);
        var tabLine = Ui.Boxed(tabs, "Win", lines: new Thickness(0, 0, 0, 1));
        Button Tab(string id, Control content)
        {
            var b = new Button { Content = content, Tag = id }.Cls("tab");
            b.Click += (_, _) => { tab = id; ShowTab(); };
            return b;
        }
        tabs.Children.AddRange([Tab("layout", Ui.Row(4, Ui.Icon("columns", 14), Ui.Text(T("rp.layout")))), Tab("filter", Ui.Row(4, Ui.Icon("details", 14), filterTab))]);
        void ShowTab()
        {
            foreach (var b in tabs.Children) b.Classes.Set("on", (string)b.Tag! == tab);
            tabLine.IsVisible = !IsFull();
            dual.View.IsVisible = !IsFull() && tab == "layout";
            filterPage.IsVisible = !IsFull() && tab == "filter";
        }

        async Task<(string Name, string Text)> Build()
        {
            if (IsFull())
            {
                var only = online.IsChecked == true;
                var (text, _, file) = await Task.Run(() => Service.ExportFleet(fleet!.S("id"), format, only));
                return (file, text);
            }
            var stem = Report.FileStem(fleet is not null && !picked ? fleet.S("name") : "computers");
            return format == "txt" ? (stem + ".txt", Report.Names(Rows())) : (stem + ".csv", report.Csv(Rows(), cols));
        }

        toCollection = Ui.Btn(T("rp.new_coll"), () =>
        {
            var guids = Rows().Select(c => c.Guid).ToList();
            layer!.Close();
            FleetEditor(null, "static", guids, T("rp.coll_name", ("name", title)));
        }, "coll_stat");
        IEnumerable<Choice> formats = [new("csv", T("fmt.csv_report")), new("txt", T("fmt.txt")), .. full.Select(f => new Choice(f, $"{T("fmt." + f)} · {T("rp.full")}"))];
        var top = ConditionRow("*,*", Ui.Field(T("exp.format"), Pick(formats, format, v => { format = v; ShowTab(); Count(); })), online);
        online.IsCheckedChanged += (_, _) => Count();
        var grid = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto"), RowSpacing = 10 };
        grid.Children.AddRange([top.At(0), tabLine.At(1), dual.View.At(2), filterPage.At(2), Ui.Boxed(count, "Panel2", "BorderSoft", padding: new Thickness(10, 8)).At(3)]);
        DrawFilter();
        ShowTab();
        layer = Dialog(T("exp.title", ("name", title)), grid,
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("d.copy"), () => _ = Guard(async () =>
            {
                await SetClipboard((await Build()).Text.TrimStart('﻿'));
                Toast(T("exp.copied"));
            })),
            Ui.Btn(T("d.download"), () => _ = Guard(async () =>
            {
                var (file, text) = await Build();
                if (await SaveText(file, text)) layer!.Close();                        // cancelled: the settings stay on screen
            }), primary: true),
        ], 1100, () =>
        {
            State.Store.Set("report.cols", cols);
            State.Store.Set("report.filter", filter);
        }, left: [toCollection], big: true);
    }
}
