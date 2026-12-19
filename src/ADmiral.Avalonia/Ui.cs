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
        // in a narrow window the buttons go on in a second line instead of covering the title
        var bar = new WrapPanel { ItemSpacing = 10, LineSpacing = 6, ItemsAlignment = WrapPanelItemsAlignment.End, Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
        bar.Children.AddRange(right);
        return new DockPanel
        {
            Margin = new Thickness(0, 4, 0, 8),
            Children =
            {
                Row(8, Icon(icon, 30), Text(title, size: 18)).Docked(Dock.Left), bar.Docked(Dock.Right),
                new TextBlock { Text = sub, FontSize = 12, Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis }.Cls("faint"),
            },
        };
    }

    public static Control Online(Comp c) => Row(6, OnlineDot(c.Online), Text(Fmt.YesNo(c.Online)));
    public static Control OnlineDot(bool? on) => Dot(on == true ? "Ok" : on == false ? "Bad" : "Faint");

    private static Border Dot(string key) =>
        new Border { Width = 9, Height = 9, CornerRadius = new CornerRadius(4.5), VerticalAlignment = VerticalAlignment.Center }.Res(Border.BackgroundProperty, key);

    /// <summary>A horizontal bar filled to <paramref name="percent"/>.</summary>
    public static Control Meter(double percent, double width, double height, string color = "Accent") =>
        new Border
        {
            Width = width, Height = height, VerticalAlignment = VerticalAlignment.Center, BorderThickness = new Thickness(1),
            Child = new Border { Width = Math.Max(0, (width - 2) * Math.Clamp(percent, 0, 100) / 100), HorizontalAlignment = HorizontalAlignment.Left }.Res(Border.BackgroundProperty, color),
        }.Res(Border.BorderBrushProperty, "Border");

    public static Border Chip(string text, string cls = "") =>
        new Border
        {
            Padding = new Thickness(6, 0), Margin = new Thickness(0, 0, 3, 0), CornerRadius = new CornerRadius(2), BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center, Child = Text(text, cls, 11.5),
        }.Res(Border.BackgroundProperty, "Panel2").Res(Border.BorderBrushProperty, "BorderSoft");

    /// <summary>A small framed word in one colour; <paramref name="tinted"/> also its background.</summary>
    public static Border Tag(string text, string color, bool tinted)
    {
        var back = new Border { Opacity = 0.22 };
        if (tinted) back.Res(Border.BackgroundProperty, color);
        else back.Res(Border.BackgroundProperty, "Panel2");
        var label = Text(text, size: 11.5).Res(TextBlock.ForegroundProperty, color);
        label.Margin = new Thickness(7, 0);
        return new Border { Child = new Panel { Children = { back, label } }, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(3), VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Left }
            .Res(Border.BorderBrushProperty, tinted ? color : "Border");
    }

    /// <summary>A small filled red mark.</summary>
    public static Border Badge(string text)
    {
        var label = Text(text, size: 11);
        label.Foreground = Brushes.White;
        return new Border { Child = label, Padding = new Thickness(6, 0), CornerRadius = new CornerRadius(3), VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Left }.Res(Border.BackgroundProperty, "Bad");
    }

    /// <summary>A link: the text in the link colour, underlined under the pointer.</summary>
    public static TextBlock Link(string text, Action click)
    {
        var tb = Text(text, "link").Clickable(click);
        tb.Background = Brushes.Transparent;
        return tb;
    }

    public static CheckBox Check(string text, bool on, Action<bool> changed)
    {
        var c = new CheckBox { Content = text, IsChecked = on };
        c.IsCheckedChanged += (_, _) => changed(c.IsChecked == true);
        return c;
    }

    public static TextBlock Heading(string text) => new() { Text = text, FontWeight = FontWeight.SemiBold, Margin = new Thickness(0, 10, 0, 4), VerticalAlignment = VerticalAlignment.Center };

    public static TextBlock Wrapped(string text, string cls = "") => new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }.Cls(cls);

    /// <summary>A multi-line text field.</summary>
    public static TextBox Area(string text, int rows, string placeholder = "", int max = 0) => new()
    {
        Text = text, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, PlaceholderText = placeholder, MaxLength = max, MinHeight = 8 + rows * 18, VerticalContentAlignment = VerticalAlignment.Top,
    };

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
        c.Tapped += (_, e) =>
        {
            // a button inside has its own click
            if ((e.Source as Visual)?.FindAncestorOfType<Button>(includeSelf: true) is { } b && c.IsVisualAncestorOf(b)) return;
            e.Handled = true;
            action();
        };
        c.KeyDown += (_, e) =>
        {
            if (e.Key is not (Key.Enter or Key.Space) || e.Source != c) return;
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

/// <summary>One column of a <see cref="Table{T}"/>. <paramref name="Cell"/> draws something else than the text;
/// <paramref name="Key"/> sorts by something else than the text; <paramref name="Desc"/>: the first click sorts descending.</summary>
internal sealed record Col<T>(string Header, Func<T, string?> Text, Func<T, Control>? Cell = null, bool Num = false, string Id = "",
                              Func<T, IComparable>? Key = null, bool Desc = false);

/// <summary>A grid: a narrow first column, 25 px rows, and a click on a header sorts - by the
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
    /// <summary>A click on a row (not on a button in it).</summary>
    public Action<T>? Click { get; init; }
    /// <summary>The user changed the selection.</summary>
    public Action<IReadOnlyList<T>>? Picked { get; init; }
    /// <summary>The right-click menu of a row.</summary>
    public Func<T, IEnumerable<Control>>? Menu { get; init; }
    /// <summary>The user sorted by a header.</summary>
    public Action<SortBy>? Sorted { get; init; }
    public bool Single { init => View.SelectionMode = value ? DataGridSelectionMode.Single : DataGridSelectionMode.Extended; }
    private bool _filling;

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
                _sort = (IdOf(c), _sort is { } s && s.Id == IdOf(c) ? -s.Dir : c.Desc ? -1 : 1);
                Sorted?.Invoke(new SortBy(_sort.Value.Id, _sort.Value.Dir));
                ShowSort(_sort);
                Show(_rows);
            }
        };
        static T? RowOf(object? source) =>
            source is Visual v && v.FindAncestorOfType<Button>(includeSelf: true) is null ? v.FindAncestorOfType<DataGridRow>(includeSelf: true)?.DataContext as T : null;
        View.DoubleTapped += (_, e) =>
        {
            if (RowOf(e.Source) is { } row) Open?.Invoke(row);
        };
        View.Tapped += (_, e) =>
        {
            if (Click is not null && RowOf(e.Source) is { } row) Click(row);
        };
        View.SelectionChanged += (_, _) =>
        {
            if (!_filling) Picked?.Invoke(Selection);
        };
        View.AddHandler(InputElement.ContextRequestedEvent, (_, e) =>
        {
            if (Menu is null || RowOf(e.Source) is not { } row) return;
            e.Handled = true;
            if (!View.SelectedItems.Contains(row)) View.SelectedItem = row;
            var m = new MenuFlyout();
            foreach (var i in Menu(row)) m.Items.Add(i);
            m.ShowAt(View, showAtPointer: true);
        }, RoutingStrategies.Bubble);
    }

    public IReadOnlyList<T> Selection => [.. View.SelectedItems.OfType<T>()];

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

    /// <summary>Show these rows; the selected ones that are still there stay selected, or those <paramref name="selected"/> picks.</summary>
    // Theme.axaml: DataGrid ColumnHeaderHeight / RowHeight; the horizontal scroll bar with its border
    private const double HeaderHeight = 27, RowHeight = 24, ScrollBarRoom = 20;

    public void Show(IReadOnlyList<T> rows, Func<T, bool>? selected = null)
    {
        var before = Selection.ToHashSet(ReferenceEqualityComparer.Instance);
        selected ??= before.Contains;
        _rows = rows;
        if (SortRequested is null && _sort is { } s && _cols.FirstOrDefault(c => IdOf(c) == s.Id) is { } col)
            rows = col.Key is { } key ? SortByKey(rows, key, s.Dir) : SortByText(rows, col.Text, s.Dir);
        Shown = rows;
        // a grid sized by its rows (dialogs, short lists) leaves no room for the horizontal scroll bar, which then covers the
        // last row: the header, the rows and the bar are reserved (up to the grid's maximum; a page-filling grid is taller anyway)
        var room = HeaderHeight + Math.Max(1, rows.Count) * RowHeight + ScrollBarRoom;
        View.MinHeight = Math.Min(room, double.IsInfinity(View.MaxHeight) ? HeaderHeight + 8 * RowHeight + ScrollBarRoom : View.MaxHeight);
        _filling = true;
        View.ItemsSource = rows;
        if (View.SelectionMode == DataGridSelectionMode.Single) View.SelectedItem = rows.FirstOrDefault(selected);
        else
        {
            View.SelectedItems.Clear();
            foreach (var r in rows) if (selected(r)) View.SelectedItems.Add(r);
        }
        _filling = false;
    }

    /// <summary>The rows in the order of the screen.</summary>
    public IReadOnlyList<T> Shown { get; private set; } = [];

    /// <summary>The shown rows as texts; a column that only holds buttons is left out.</summary>
    public PrintContent Print()
    {
        var cols = _cols.Where(c => c.Cell is null || Shown.Any(r => c.Text(r) is { Length: > 0 })).ToList();
        return new PrintContent([.. cols.Select(c => c.Header)], [.. Shown.Select(r => (IReadOnlyList<string>)[.. cols.Select(c => c.Text(r) ?? "")])]);
    }

    private static List<T> SortByKey(IReadOnlyList<T> rows, Func<T, IComparable> key, int dir)
    {
        var keyed = rows.Select((r, i) => (Row: r, Key: key(r), I: i)).ToList();
        keyed.Sort((a, b) =>
        {
            var r = a.Key is string x && b.Key is string y ? string.Compare(x, y, Culture, System.Globalization.CompareOptions.IgnoreCase) : a.Key.CompareTo(b.Key);
            return r != 0 ? r * dir : a.I.CompareTo(b.I);
        });
        return [.. keyed.Select(k => k.Row)];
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

    /// <summary>Redraw the visible cells of one row whose data changed.</summary>
    public void Refresh(T row)
    {
        foreach (var c in _live.ToList()) if (ReferenceEquals(c.DataContext, row)) c.Draw();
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
