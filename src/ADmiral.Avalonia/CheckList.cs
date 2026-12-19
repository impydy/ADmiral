using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;

namespace ADmiral.Ui;

internal sealed record CheckRow(string Id, string Label, string Hint = "", string? Icon = null);

/// <summary>A list with a check box in every row; only the visible rows exist, so it also works with thousands of computers.
/// <paramref name="state"/> tells whether a row is checked, and whether it is locked (it belongs to a chosen collection).</summary>
internal sealed class CheckList
{
    private readonly Func<string, (bool On, bool Locked)> _state;
    private readonly Action<string, bool> _changed;
    private IReadOnlyList<CheckRow> _rows = [];

    public ListBox View { get; } = new ListBox { SelectionMode = SelectionMode.Single }.Cls("plain");

    public CheckList(Func<string, (bool On, bool Locked)> state, Action<string, bool> changed, double maxHeight)
    {
        _state = state;
        _changed = changed;
        View.MaxHeight = maxHeight;
        View.ItemTemplate = new FuncDataTemplate<CheckRow>((r, _) => r is null ? new Panel() : Row(r));
    }

    public IReadOnlyList<CheckRow> Rows => _rows;

    public void Show(IReadOnlyList<CheckRow> rows)
    {
        _rows = rows;
        View.ItemsSource = rows;
    }

    /// <summary>The states changed: draw the rows again.</summary>
    public void Redraw()
    {
        var at = (View.Scroll as ScrollViewer)?.Offset ?? default;
        View.ItemsSource = null;
        View.ItemsSource = _rows;
        View.UpdateLayout();
        if (View.Scroll is ScrollViewer sv) sv.Offset = at;
    }

    private CheckBox Row(CheckRow r)
    {
        var (on, locked) = _state(r.Id);
        var text = Ui.Row(5, Ui.Text(r.Label));
        if (r.Icon is not null) text.Children.Insert(0, Ui.Icon(r.Icon));
        if (r.Hint.Length > 0) text.Children.Add(Ui.Text(r.Hint, "faint"));
        var box = new CheckBox { Content = text, IsChecked = on, IsEnabled = !locked, Margin = new Thickness(8, 0) };
        box.IsCheckedChanged += (_, _) => _changed(r.Id, box.IsChecked == true);
        return box;
    }
}
