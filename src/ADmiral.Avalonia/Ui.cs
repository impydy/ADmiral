using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Markup.Xaml.MarkupExtensions;
using Avalonia.Media;
using Avalonia.VisualTree;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>Short builders for the controls the pages are made of.</summary>
internal static class Ui
{
    /// <summary>Bind a brush property to a theme colour (a CSS variable of app.css, e.g. "BorderSoft").</summary>
    public static T Res<T>(this T c, AvaloniaProperty property, string key) where T : Control
    {
        c[!property] = new DynamicResourceExtension(key);
        return c;
    }

    public static T Cls<T>(this T c, params string[] classes) where T : StyledElement
    {
        foreach (var n in classes) if (n.Length > 0) c.Classes.Add(n);
        return c;
    }

    public static T At<T>(this T c, int row = 0, int col = 0) where T : Control
    {
        Grid.SetRow(c, row);
        Grid.SetColumn(c, col);
        return c;
    }

    public static T Docked<T>(this T c, Dock dock) where T : Control
    {
        DockPanel.SetDock(c, dock);
        return c;
    }

    public static T Tip<T>(this T c, string? text) where T : Control
    {
        if (!string.IsNullOrEmpty(text)) ToolTip.SetTip(c, text);
        return c;
    }

    public static TextBlock Text(string text, string cls = "", double size = double.NaN, TextWrapping wrap = TextWrapping.NoWrap)
    {
        var tb = new TextBlock { Text = text, TextWrapping = wrap, VerticalAlignment = VerticalAlignment.Center }.Cls(cls);
        if (!double.IsNaN(size)) tb.FontSize = size;
        return tb;
    }

    public static SvgView Icon(string name, double size = 16, bool gray = false) => new(Svg.Icon(name), size) { Gray = gray };

    public static StackPanel Row(double spacing, params Control[] kids)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = spacing };
        p.Children.AddRange(kids);
        return p;
    }

    public static StackPanel Col(double spacing, params Control[] kids)
    {
        var p = new StackPanel { Spacing = spacing };
        p.Children.AddRange(kids);
        return p;
    }

    public static Button Btn(string text, Action click, string? icon = null, bool primary = false)
    {
        var b = new Button { Content = icon is null ? Text(text) : Row(6, Icon(icon), Text(text)) }.Cls("btn", primary ? "primary" : "");
        b.Click += (_, _) => click();
        return b;
    }

    /// <summary>A big toolbar button: the icon above its (one or two line) text.</summary>
    public static Button ToolButton(string icon, string text, Action<Button> click, bool drop = false)
    {
        var col = Col(2, new SvgView(Svg.Icon(icon), 30) { HorizontalAlignment = HorizontalAlignment.Center },
                      new TextBlock { Text = text, TextAlignment = TextAlignment.Center, LineHeight = 17 });
        if (drop) col.Children.Add(new TextBlock { Text = "▼", FontSize = 8, TextAlignment = TextAlignment.Center }.Cls("muted"));
        var b = new Button { Content = col }.Cls("tb");
        b.Click += (_, _) => click(b);
        return b;
    }

    public static Border ToolSep() => new Border { Width = 1, Margin = new Thickness(5, 4) }.Res(Border.BackgroundProperty, "BorderSoft");

    public static Border Boxed(Control child, string background = "Panel", string border = "Border", Thickness? lines = null, Thickness padding = default) =>
        new Border { Child = child, BorderThickness = lines ?? new Thickness(1), Padding = padding }
            .Res(Border.BackgroundProperty, background).Res(Border.BorderBrushProperty, border);

    public static Control Callout(string text, string icon = "info", bool bad = false) =>
        Boxed(new DockPanel { Children = { Icon(icon).Docked(Dock.Left), new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(6, 0, 0, 0) } } },
              bad ? "BadBg" : "InfoBg", bad ? "Bad" : "InfoBorder", padding: new Thickness(10, 8));

    public static Control Field(string label, Control input) => Col(3, Text(label, "muted", 12.5, TextWrapping.Wrap), input);

    public static TextBox Search(string placeholder, double width = double.NaN) => new() { PlaceholderText = placeholder, Width = width };

    public static Control Empty(string text) =>
        Boxed(new TextBlock { Text = text, HorizontalAlignment = HorizontalAlignment.Center, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(30) }.Cls("muted"));

    /// <summary>The page title: icon, name, faint subtitle, and what belongs on the right.</summary>
    public static Control PageHead(string icon, string title, string sub = "", params Control[] right)
    {
        var bar = Row(10, right);
        bar.Margin = new Thickness(10, 0, 0, 0);
        return new DockPanel
        {
            Margin = new Thickness(0, 4, 0, 8),
            Children =
            {
                bar.Docked(Dock.Right), Row(8, Icon(icon, 30), Text(title, size: 18)).Docked(Dock.Left),
                new TextBlock { Text = sub, FontSize = 12, Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis }.Cls("faint"),
            },
        };
    }

    public static Control Online(Comp c) => Row(6, Dot(c.Online == true ? "Ok" : c.Online == false ? "Bad" : "Faint"), Text(Fmt.YesNo(c.Online)));

    private static Border Dot(string key) =>
        new Border { Width = 9, Height = 9, CornerRadius = new CornerRadius(4.5), VerticalAlignment = VerticalAlignment.Center }.Res(Border.BackgroundProperty, key);

    /// <summary>A horizontal bar filled to <paramref name="percent"/>.</summary>
    public static Control Meter(double percent, double width, double height, string color = "Accent") =>
        new Border
        {
            Width = width, Height = height, VerticalAlignment = VerticalAlignment.Center, BorderThickness = new Thickness(1),
            Child = new Border { Width = Math.Max(0, (width - 2) * Math.Clamp(percent, 0, 100) / 100), HorizontalAlignment = HorizontalAlignment.Left }.Res(Border.BackgroundProperty, color),
        }.Res(Border.BorderBrushProperty, "Border");

    public static Border Chip(string text) =>
        new Border
        {
            Padding = new Thickness(6, 0), Margin = new Thickness(0, 0, 3, 0), CornerRadius = new CornerRadius(2), BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center, Child = Text(text, size: 11.5),
        }.Res(Border.BackgroundProperty, "Panel2").Res(Border.BorderBrushProperty, "BorderSoft");

    public static void OnEnter(this TextBox box, Action action) => box.KeyDown += (_, e) =>
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        action();
    };

    /// <summary>A clickable area that also works from the keyboard (Tab, then Enter or Space).</summary>
    public static T Clickable<T>(this T c, Action action) where T : Control
    {
        c.Focusable = true;
        c.Tapped += (_, _) => action();
        c.KeyDown += (_, e) =>
        {
            if (e.Key is not (Key.Enter or Key.Space)) return;
            e.Handled = true;
            action();
        };
        return c;
    }

    public static MenuItem Item(string text, string? icon, Action action, bool enabled = true, KeyGesture? key = null)
    {
        var m = new MenuItem { Header = text, Icon = icon is null ? null : Icon(icon), IsEnabled = enabled, InputGesture = key };
        m.Click += (_, _) => action();
        return m;
    }
}

/// <summary>One column of a <see cref="Table{T}"/>. <paramref name="Cell"/> draws something else than the text.</summary>
internal sealed record Col<T>(string Header, Func<T, string?> Text, Func<T, Control>? Cell = null, bool Num = false, string Id = "");

/// <summary>A grid like the web UI's table.grid: a narrow first column, 25 px rows, and a click on a header sorts - by the
/// shown text (numbers in number order, empty cells last), or as <see cref="SortRequested"/> decides.</summary>
internal sealed class Table<T> where T : class
{
    private readonly IReadOnlyList<Col<T>> _cols;
    private readonly List<Cell> _live = [];
    private IReadOnlyList<T> _rows = [];
    private (string Id, int Dir)? _sort;

    public DataGrid View { get; }

    /// <summary>Set when the owner sorts (called with the column id); otherwise the table sorts itself.</summary>
    public Action<string>? SortRequested { get; init; }
    public Action<T>? Open { get; init; }

    private static string IdOf(Col<T> c) => c.Id.Length > 0 ? c.Id : c.Header;

    public Table(IReadOnlyList<Col<T>> cols, (string Id, int Dir)? sort = null, Action? cornerClick = null)
    {
        _cols = cols;
        _sort = sort;
        View = new DataGrid
        {
            AutoGenerateColumns = false, IsReadOnly = true, CanUserReorderColumns = false, CanUserResizeColumns = true, CanUserSortColumns = true,
            HeadersVisibility = DataGridHeadersVisibility.Column, SelectionMode = DataGridSelectionMode.Extended, ClipboardCopyMode = DataGridClipboardCopyMode.None,
        };
        object corner = "";
        if (cornerClick is not null)
        {
            corner = new Border { Width = 22, Height = 26, Margin = new Thickness(-8, 0), Background = Brushes.Transparent, Child = Ui.Icon("columns", 14) }
                .Tip(T("m.columns")).Clickable(cornerClick);
        }
        View.Columns.Add(new DataGridTemplateColumn
        {
            Header = corner, Width = new DataGridLength(22), MinWidth = 22, CanUserSort = false, CanUserResize = false, CellTemplate = new FuncDataTemplate<T>((_, _) => new Panel()),
        });
        foreach (var c in cols)
        {
            View.Columns.Add(new DataGridTemplateColumn
            {
                Header = Header(c), Tag = c, CanUserSort = c.Header.Length > 0, SortMemberPath = "x", Width = DataGridLength.Auto, MaxWidth = 420,
                CellTemplate = new FuncDataTemplate<T>((_, _) => new Cell(this, c)),
            });
        }
        View.Sorting += (_, e) =>
        {
            e.Handled = true;
            if (e.Column.Tag is not Col<T> c) return;
            if (SortRequested is not null) SortRequested(IdOf(c));
            else
            {
                _sort = (IdOf(c), _sort is { } s && s.Id == IdOf(c) ? -s.Dir : 1);
                ShowSort(_sort);
                Show(_rows);
            }
        };
        View.DoubleTapped += (_, e) =>
        {
            if ((e.Source as Visual)?.FindAncestorOfType<DataGridRow>(includeSelf: true)?.DataContext is T row) Open?.Invoke(row);
        };
    }

    private object Header(Col<T> c)
    {
        if (_sort is not { } s || s.Id != IdOf(c)) return c.Header;
        return Ui.Row(5, Ui.Text(c.Header), Ui.Text(s.Dir > 0 ? "▲" : "▼", size: 9).Res(TextBlock.ForegroundProperty, "Accent"));
    }

    public void ShowSort((string Id, int Dir)? sort)
    {
        _sort = sort;
        foreach (var dc in View.Columns) if (dc.Tag is Col<T> c) dc.Header = Header(c);
    }

    public void Show(IReadOnlyList<T> rows)
    {
        _rows = rows;
        if (SortRequested is null && _sort is { } s && _cols.FirstOrDefault(c => IdOf(c) == s.Id) is { } col) rows = SortByText(rows, col.Text, s.Dir);
        View.ItemsSource = rows;
    }

    internal static List<T> SortByText(IReadOnlyList<T> rows, Func<T, string?> text, int dir)
    {
        static double? Number(string s) =>
            double.TryParse(string.Concat(s.Where(c => !char.IsWhiteSpace(c))).Replace(',', '.'), System.Globalization.NumberStyles.Float,
                            System.Globalization.CultureInfo.InvariantCulture, out var d) ? d : null;
        var cmp = StringComparer.Create(Culture, System.Globalization.CompareOptions.IgnoreCase | System.Globalization.CompareOptions.NumericOrdering);
        var keyed = rows.Select((r, i) => { var t = text(r) ?? ""; return (Row: r, Text: t, Num: Number(t), I: i); }).ToList();
        keyed.Sort((a, b) =>
        {
            if (a.Text.Length == 0 || b.Text.Length == 0)
                return a.Text.Length > 0 ? -1 : b.Text.Length > 0 ? 1 : a.I.CompareTo(b.I);       // empty cells always last
            var r = (a.Num is { } x && b.Num is { } y ? x.CompareTo(y) : cmp.Compare(a.Text, b.Text)) * dir;
            return r != 0 ? r : a.I.CompareTo(b.I);
        });
        return [.. keyed.Select(k => k.Row)];
    }

    /// <summary>Redraw the visible cells of one column (the scan status while a job runs).</summary>
    public void Refresh(string id)
    {
        foreach (var c in _live) if (c.Column.Id == id) c.Draw();
    }

    /// <summary>The grid recycles its rows: a cell draws itself again whenever it gets another row.</summary>
    private sealed class Cell : Border
    {
        private readonly Table<T> _table;
        public Col<T> Column { get; }

        public Cell(Table<T> table, Col<T> column)
        {
            _table = table;
            Column = column;
            Padding = new Thickness(8, 0);
            Background = Brushes.Transparent;
        }

        protected override void OnDataContextChanged(EventArgs e)
        {
            base.OnDataContextChanged(e);
            Draw();
        }

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
        {
            base.OnAttachedToVisualTree(e);
            _table._live.Add(this);
        }

        protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
        {
            _table._live.Remove(this);
            base.OnDetachedFromVisualTree(e);
        }

        public void Draw()
        {
            if (DataContext is not T row) return;
            Child = Column.Cell?.Invoke(row) ?? new TextBlock
            {
                Text = Column.Text(row), VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis,
                TextAlignment = Column.Num ? TextAlignment.Right : TextAlignment.Left,
            };
        }
    }
}
