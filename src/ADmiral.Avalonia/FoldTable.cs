using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>A table whose rows open to show more below them (the package lists): a click on a row opens or closes it, a click on
/// a header sorts. For lists of at most a few hundred rows: every row exists as a control.</summary>
internal sealed class FoldTable<T> where T : class
{
    private readonly IReadOnlyList<Col<T>> _cols;
    private readonly Func<T, string> _id;
    private readonly HashSet<string> _open;
    private readonly Func<T, Control> _details;
    private IReadOnlyList<(Control? Title, IReadOnlyList<T> Rows)> _groups = [];
    private (string Header, int Dir)? _sort;

    public StackPanel View { get; } = new();

    public FoldTable(IReadOnlyList<Col<T>> cols, Func<T, string> id, HashSet<string> open, Func<T, Control> details)
    {
        _cols = cols;
        _id = id;
        _open = open;
        _details = details;
        Grid.SetIsSharedSizeScope(View, true);
    }

    public void Show(IReadOnlyList<(Control? Title, IReadOnlyList<T> Rows)> groups)
    {
        _groups = groups;
        Draw();
    }

    private Grid Line(Func<Col<T>, Control> cell)
    {
        var g = new Grid();
        for (var i = 0; i < _cols.Count; i++)
        {
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto, SharedSizeGroup = "c" + i });
            g.Children.Add(new Border { Child = cell(_cols[i]), Padding = new Thickness(8, 3), BorderThickness = new Thickness(0, 0, 1, 0), MinHeight = 26 }.Res(Border.BorderBrushProperty, "GridLine").At(0, i));
        }
        return g;
    }

    private static Border Lined(Control child, string back = "") => back.Length > 0
        ? new Border { Child = child, BorderThickness = new Thickness(0, 0, 0, 1) }.Res(Border.BorderBrushProperty, "GridLine").Res(Border.BackgroundProperty, back)
        : new Border { Child = child, BorderThickness = new Thickness(0, 0, 0, 1) }.Res(Border.BorderBrushProperty, "GridLine");

    private void Draw()
    {
        View.Children.Clear();
        View.Children.Add(Lined(Line(c =>
        {
            var text = Ui.Row(5, Ui.Text(c.Header));
            if (_sort is { } s && s.Header == c.Header) text.Children.Add(Ui.Text(s.Dir > 0 ? "▲" : "▼", size: 9).Res(TextBlock.ForegroundProperty, "Accent"));
            if (c.Header.Length == 0) return text;
            text.Background = Avalonia.Media.Brushes.Transparent;
            return text.Clickable(() =>
            {
                _sort = (c.Header, _sort is { } x && x.Header == c.Header ? -x.Dir : 1);
                Draw();
            });
        }), "Head"));
        foreach (var (title, rows) in _groups)
        {
            if (title is not null) View.Children.Add(Lined(new Border { Child = title, Padding = new Thickness(8, 6) }));
            var sorted = _sort is { } s && _cols.FirstOrDefault(c => c.Header == s.Header) is { } col
                ? Table<T>.SortByText(rows, col.Key is { } key ? r => Convert.ToString(key(r), System.Globalization.CultureInfo.InvariantCulture) : col.Text, s.Dir) : rows;
            foreach (var r in sorted)
            {
                var id = _id(r);
                var line = Line(c => c.Cell?.Invoke(r) ?? new TextBlock { Text = c.Text(r), VerticalAlignment = VerticalAlignment.Center, TextAlignment = c.Num ? Avalonia.Media.TextAlignment.Right : Avalonia.Media.TextAlignment.Left });
                View.Children.Add(Lined(line).Cls("fold").Clickable(() =>
                {
                    if (!_open.Remove(id)) _open.Add(id);
                    Draw();
                }));
                if (_open.Contains(id)) View.Children.Add(Lined(new Border { Child = _details(r), Padding = new Thickness(26, 6, 8, 8), HorizontalAlignment = HorizontalAlignment.Left }));
            }
        }
    }

    /// <summary>The table in its frame, scrolling both ways.</summary>
    public static ScrollViewer Scroll(Control content) => new() { Content = content, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto };
}
