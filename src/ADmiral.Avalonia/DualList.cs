using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

internal sealed record Choice(string Id, string Label, string Group = "", string Hint = "");

/// <summary>Two lists side by side - the available items and the chosen ones - with move buttons in the middle; a double
/// click moves one item (port of app.js dualList). Ordered: Up / Down buttons, the chosen order is kept.</summary>
internal sealed class DualList
{
    private sealed record Line(Choice? Item, string Text);

    private readonly IReadOnlyList<Choice> _items;
    private readonly Dictionary<string, Choice> _byId;
    private readonly string _leftTitle, _rightTitle;
    private readonly bool _ordered;
    private readonly Action<List<string>> _changed;
    private readonly ListBox _left = List(), _right = List();
    private readonly TextBlock _leftHead = Ui.Text("", "muted", 12.5), _rightHead = Ui.Text("", "muted", 12.5);
    private readonly TextBox _filter = Ui.Search(T("page.filter"));
    private List<string> _chosen;

    public Grid View { get; }

    public DualList(IReadOnlyList<Choice> items, IEnumerable<string> chosen, string left, string right, bool ordered, Action<List<string>> changed)
    {
        _items = items;
        _byId = items.ToDictionary(i => i.Id);
        _chosen = [.. chosen.Where(_byId.ContainsKey).Distinct()];
        (_leftTitle, _rightTitle, _ordered, _changed) = (left, right, ordered, changed);

        Button Move(string text, Action click)
        {
            var b = Ui.Btn(text, click);
            b.HorizontalAlignment = HorizontalAlignment.Stretch;
            b.HorizontalContentAlignment = HorizontalAlignment.Center;
            return b;
        }
        var mid = Ui.Col(6, Move(T("dl.add") + " ›", () => Add(Picked(_left))), Move(T("dl.add_all") + " »", () => Add([.. Available().Select(i => i.Id)])),
                         Move("‹ " + T("dl.remove"), () => Remove(Picked(_right))), Move("« " + T("dl.remove_all"), () => Remove([.. _chosen])));
        mid.VerticalAlignment = VerticalAlignment.Center;
        var l = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*"), RowSpacing = 4 };
        l.Children.AddRange([_leftHead.At(0), _filter.At(1), _left.At(2)]);
        var r = new Grid { RowDefinitions = new RowDefinitions("Auto,*,Auto"), RowSpacing = 4 };
        r.Children.AddRange([_rightHead.At(0), _right.At(1)]);
        if (ordered) r.Children.Add(Ui.Row(6, Ui.Btn("▲ " + T("dl.up"), () => Shift(-1)), Ui.Btn("▼ " + T("dl.down"), () => Shift(1))).At(2));
        View = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,*"), ColumnSpacing = 10, MinHeight = 220 };
        View.Children.AddRange([l.At(), mid.At(0, 1), r.At(0, 2)]);

        _left.DoubleTapped += (_, e) => { if (Hit(e) is { } id) Add([id]); };
        _right.DoubleTapped += (_, e) => { if (Hit(e) is { } id) Remove([id]); };
        _left.KeyDown += (_, e) => { if (e.Key == Key.Enter) { e.Handled = true; Add(Picked(_left)); } };
        _right.KeyDown += (_, e) => { if (e.Key == Key.Delete) { e.Handled = true; Remove(Picked(_right)); } };
        _filter.TextChanged += (_, _) => DrawLeft();
        Draw(null);
    }

    private static ListBox List()
    {
        var l = new ListBox
        {
            SelectionMode = SelectionMode.Multiple,
            ItemTemplate = new FuncDataTemplate<Line>((line, _) =>
            {
                if (line is null) return new Panel();
                if (line.Item is null) return new TextBlock { Text = line.Text, FontWeight = FontWeight.SemiBold, Margin = new Avalonia.Thickness(6, 2) };
                var row = Ui.Row(5, Ui.Text(line.Text));
                if (line.Item.Hint.Length > 0) row.Children.Add(Ui.Text("– " + line.Item.Hint, "muted"));
                row.Margin = new Avalonia.Thickness(line.Item.Group.Length > 0 ? 16 : 6, 0);
                return row;
            }),
        }.Cls("plain");
        l.ContainerPrepared += (_, e) => e.Container.IsEnabled = l.Items[e.Index] is Line { Item: not null };       // a group's title cannot be chosen
        return l;
    }

    private static string? Hit(TappedEventArgs e) => ((e.Source as Avalonia.StyledElement)?.DataContext as Line)?.Item?.Id;
    private static List<string> Picked(ListBox l) => [.. (l.SelectedItems ?? new List<object>()).OfType<Line>().Where(x => x.Item is not null).Select(x => x.Item!.Id)];

    private IEnumerable<Choice> Available()
    {
        var taken = _chosen.ToHashSet();
        var q = (_filter.Text ?? "").Trim();
        return _items.Where(i => !taken.Contains(i.Id) && (q.Length == 0 || $"{i.Label} {i.Hint} {i.Group}".Contains(q, StringComparison.CurrentCultureIgnoreCase)));
    }

    private void DrawLeft()
    {
        var lines = new List<Line>();
        foreach (var g in Available().GroupBy(i => i.Group))
        {
            if (g.Key.Length > 0) lines.Add(new Line(null, g.Key));
            lines.AddRange(g.Select(i => new Line(i, i.Label)));
        }
        _left.ItemsSource = lines;
        _leftHead.Text = $"{_leftTitle} ({_items.Count - _chosen.Count})";
    }

    private void Draw(HashSet<string>? select)
    {
        DrawLeft();
        IEnumerable<Choice> right = _chosen.Select(id => _byId[id]);
        if (!_ordered) right = right.OrderBy(i => i.Label, StringComparer.CurrentCultureIgnoreCase);
        var lines = right.Select(i => new Line(_ordered ? i with { Group = "", Hint = i.Group } : i, i.Label)).ToList();
        _right.ItemsSource = lines;
        _rightHead.Text = $"{_rightTitle} ({_chosen.Count})";
        if (select is null) return;
        foreach (var line in lines.Where(x => select.Contains(x.Item!.Id))) _right.SelectedItems!.Add(line);
    }

    private void Changed(HashSet<string>? select)
    {
        Draw(select);
        _changed([.. _chosen]);
    }

    private void Add(List<string> ids)
    {
        if (ids.Count == 0) return;
        _chosen.AddRange(ids.Except(_chosen).ToList());
        Changed([.. ids]);
    }

    private void Remove(List<string> ids)
    {
        if (ids.Count == 0) return;
        var gone = ids.ToHashSet();
        _chosen = [.. _chosen.Where(id => !gone.Contains(id))];
        Changed(null);
    }

    /// <summary>Move the selected items one place up (-1) or down (1).</summary>
    private void Shift(int by)
    {
        var sel = Picked(_right).ToHashSet();
        var at = Enumerable.Range(0, _chosen.Count).Where(i => sel.Contains(_chosen[i])).ToList();
        if (at.Count == 0 || (by < 0 ? at[0] == 0 : at[^1] == _chosen.Count - 1)) return;
        if (by > 0) at.Reverse();
        foreach (var i in at) (_chosen[i], _chosen[i + by]) = (_chosen[i + by], _chosen[i]);
        Changed(sel);
    }
}
