using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>The frame of the windows that show one item of a list (a computer, a user, a program, a vulnerability): title bar,
/// toolbar, categories at the left, head + message + content, status line; Previous / Next step through the list.</summary>
internal abstract class DetailWindow
{
    private readonly List<string> _list;
    private readonly StackPanel _bar = new() { Orientation = Orientation.Horizontal, Spacing = 1 };
    private readonly TextBlock _title = Ui.Text("");
    private readonly ListBox _cats = new ListBox().Cls("plain", "cats");
    private bool _drawing;

    protected MainWindow Main { get; }
    protected Dictionary<string, Button> Tools { get; } = [];
    protected TextBlock Status { get; } = Ui.Text("", size: 12.5);
    protected ContentControl Head { get; } = MainWindow.Host();
    protected ContentControl Message { get; } = MainWindow.Host();
    protected ContentControl Content { get; } = MainWindow.Host();

    /// <summary>The shown item.</summary>
    public string Key { get; private set; }
    protected string Cat { get; private set; }

    public Border Root { get; }
    public Layer? Layer { get; set; }

    protected DetailWindow(MainWindow main, List<string> list, string key, string cat)
    {
        Main = main;
        _list = list.Contains(key) ? list : [key];
        Key = key;
        Cat = cat;
        var x = new Button { Content = "✕" }.Cls("x");
        x.Click += (_, _) => Layer?.Close();
        Avalonia.Automation.AutomationProperties.SetName(x, T("d.close"));
        _cats.SelectionChanged += (_, _) =>
        {
            if (_drawing || _cats.SelectedItem is not ListBoxItem { Tag: string id }) return;
            Cat = id;
            CatChosen(id);
            DrawContent();
        };
        var body = new Grid { ColumnDefinitions = new ColumnDefinitions("230,*"), ColumnSpacing = 6, Margin = new Thickness(6) };
        body.Children.AddRange([_cats, Ui.Boxed(new DockPanel
        {
            Children = { Ui.Boxed(Head, "Panel", "BorderSoft", new Thickness(0, 0, 0, 1), new Thickness(12, 8)).Docked(Dock.Top), Message.Docked(Dock.Bottom), Content },
        }).At(0, 1)]);
        Root = Ui.Boxed(new DockPanel
        {
            Children =
            {
                Ui.Boxed(new DockPanel { Children = { x.Docked(Dock.Right), _title } }, "Bar", "BorderSoft", new Thickness(0, 0, 0, 1), new Thickness(12, 6, 4, 6)).Docked(Dock.Top),
                Ui.Boxed(new ScrollViewer { Content = _bar, HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled },
                         "Bar", lines: new Thickness(0, 0, 0, 1), padding: new Thickness(6, 4)).Docked(Dock.Top),
                Ui.Boxed(Status, "Win", lines: new Thickness(0, 1, 0, 0), padding: new Thickness(10, 3)).Docked(Dock.Bottom),
                body,
            },
        }, "Win", "Accent");
        Root.BoxShadow = BoxShadows.Parse("0 10 40 0 #66000000");
    }

    public abstract Task LoadAsync();
    protected abstract void DrawContent();
    /// <summary>The data of the shown item is there (tools that need it do nothing before).</summary>
    protected abstract bool Loaded { get; }
    /// <summary>Forget the data: another item is being loaded, nothing may act on the previous one meanwhile.</summary>
    protected abstract void Forget();
    protected virtual void CatChosen(string id) { }

    /// <summary>Ctrl+P; only a window with something to print does it.</summary>
    public virtual void PrintShown() { }

    protected void AddTool(string id, string icon, string label, Action<Button> click, bool needsData = true)
    {
        Tools[id] = Ui.ToolButton(icon, T(label), b => { if (Loaded || !needsData) click(b); }).Cls("tight");
        _bar.Children.Add(Tools[id]);
    }

    protected void AddSep() => _bar.Children.Add(Ui.ToolSep());

    protected void AddSteps(string prev, string next)
    {
        AddTool("prev", "prev", prev, _ => Step(-1), needsData: false);
        AddTool("next", "next", next, _ => Step(1), needsData: false);
    }

    public void Step(int d)
    {
        var i = _list.IndexOf(Key) + d;
        if (i < 0 || i >= _list.Count) return;
        Key = _list[i];
        Forget();
        _ = LoadAsync();
    }

    /// <summary>The title from a text with {name}, {i} and {n}.</summary>
    protected void DrawTitle(string key, string nameVar, string name)
    {
        var i = _list.IndexOf(Key);
        _title.Text = T(key, (nameVar, name), ("i", i + 1), ("n", _list.Count));
        Tools["prev"].IsEnabled = i > 0;
        Tools["next"].IsEnabled = i < _list.Count - 1;
    }

    /// <summary>The categories; Count -1 = not countable, 0 = shown dimmed (unless <c>Keep</c>).</summary>
    protected void DrawCats(IEnumerable<(string Id, string Icon, string Label, int Count, bool Keep)> cats)
    {
        _drawing = true;
        var items = cats.Select(x =>
        {
            var dim = x.Count == 0 && !x.Keep;
            var row = new DockPanel { Margin = new Thickness(8, 3) };
            if (x.Count > 0) row.Children.Add(Ui.Text(x.Count.ToString(Culture), "faint", 12).Docked(Dock.Right));
            var label = Ui.Text(x.Label);
            if (dim) label.Res(TextBlock.ForegroundProperty, "Disabled");
            row.Children.Add(Ui.Row(7, Ui.Icon(x.Icon, 18, dim), label));
            return new ListBoxItem { Content = row, Tag = x.Id };
        }).ToList();
        _cats.ItemsSource = items;
        _cats.SelectedItem = items.Find(x => (string)x.Tag! == Cat);
        _drawing = false;
    }

    protected void DrawHead(string icon, bool gray, Control name, Control? extra, Control right)
    {
        var left = Ui.Row(10, Ui.Icon(icon, 30, gray), name);
        if (extra is not null) left.Children.Add(extra);
        Head.Content = new DockPanel { Children = { right.Docked(Dock.Right), left } };
    }

    // ------------------------------------------------------------------ tables
    /// <summary>The parts of the shown page as they would be printed; emptied before each drawing of the page.</summary>
    protected List<Func<PrintContent>> Printable { get; } = [];
    protected string Filter { get; private set; } = "";

    protected void NewPage()
    {
        Printable.Clear();
        Filter = "";
    }

    protected static Col<System.Text.Json.Nodes.JsonObject> F(string header, string key) => new(header, o => o.S(key));

    /// <summary>A table (headers are text keys), with a filter box over the long ones.</summary>
    protected Control List<TRow>(IReadOnlyList<TRow> rows, bool filterable, params Col<TRow>[] cols) where TRow : class => OpenList(rows, filterable, null, cols);

    protected Control OpenList<TRow>(IReadOnlyList<TRow> rows, bool filterable, Action<TRow>? open, params Col<TRow>[] cols) where TRow : class
    {
        if (rows.Count == 0) return Ui.Empty(T("cw.no_data"));
        var table = new Table<TRow>([.. cols.Select(c => c with { Header = T(c.Header) })]) { Open = open };
        table.Show(rows);
        Printable.Add(table.Print);
        if (!filterable) return table.View;
        var box = Ui.Search(T("cw.filter"), 260);
        var count = Ui.Text($"{rows.Count} / {rows.Count}", "faint");
        box.TextChanged += (_, _) =>
        {
            var q = Filter = (box.Text ?? "").Trim();
            var shown = q.Length == 0 ? rows : [.. rows.Where(r => cols.Any(c => (c.Text(r) ?? "").Contains(q, StringComparison.CurrentCultureIgnoreCase)))];
            count.Text = $"{shown.Count} / {rows.Count}";
            table.Show(shown);
        };
        var tools = Ui.Row(8, box, count);
        tools.Margin = new Thickness(0, 0, 0, 8);
        return new DockPanel { Children = { tools.Docked(Dock.Top), table.View } };
    }

    // ------------------------------------------------------------------ the two-column form
    protected static Control Section(string key) => Ui.Text(T(key), "fsec");

    protected static Control Field(string label, string value, string cls = "", bool mono = false, bool wrap = false)
    {
        var text = new SelectableTextBlock { Text = value, TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis }.Cls(mono ? "mono" : "").Tip(value);
        if (cls.Length > 0) text.Res(TextBlock.ForegroundProperty, cls switch { "st-ok" => "Ok", "st-bad" => "Bad", "st-warn" => "Warn", "muted" => "Muted", _ => "Faint" });
        return Field(label, text);
    }

    protected static Control Field(string label, Control value)
    {
        var name = new TextBlock { Text = label, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }.Tip(label);
        var box = Ui.Boxed(value, "Field", "FieldBorder", padding: new Thickness(6, 2));
        box.MinHeight = 23;
        var row = new Grid { ColumnDefinitions = new ColumnDefinitions("196,*"), ColumnSpacing = 8, Margin = new Thickness(0, 0, 0, 4) };
        row.Children.AddRange([name, box.At(0, 1)]);
        return row;
    }

    protected static ScrollViewer Form(Control left, Control right)
    {
        var form = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 26, Margin = new Thickness(12, 0, 16, 14) };
        form.Children.AddRange([left, right.At(0, 1)]);
        return new ScrollViewer { Content = form };
    }
}
