using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>One row of the <see cref="Heatmap"/>: the number of measured computers and 24 hours.</summary>
internal sealed record HeatRow(string Label, int Computers, ActivityCell[] Hours);

/// <summary>Rows x 24 hours; the stronger the colour, the more computers were on, with their average number in the cell. An hour
/// without a measurement is grey. Mouse, or arrow keys and Enter. It never asks for more height than there is: the rows get lower
/// (<paramref name="shrink"/>), or the last ones are left out and counted.</summary>
internal sealed class Heatmap : Control
{
    private const double FullRow = 24, LowestRow = 15, Axis = 18, Gap = 2;
    private readonly IReadOnlyList<HeatRow> _rows;
    private readonly double _left;
    private readonly bool _shrink;
    private (int Row, int Hour)? _at;

    private double RowHeight { get; set; } = FullRow;
    /// <summary>The rows there is room for.</summary>
    internal int Shown { get; private set; }

    /// <summary>The cell under the pointer (or the keyboard) changed.</summary>
    public Action<(int Row, int Hour)?>? Pointed { get; init; }
    public Action<int, int>? Picked { get; init; }

    public Heatmap(IReadOnlyList<HeatRow> rows, double left, bool shrink)
    {
        (_rows, _left, _shrink) = (rows, left, shrink);
        Focusable = true;
        ClipToBounds = true;
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var room = availableSize.Height - Axis;
        (RowHeight, Shown) = (FullRow, _rows.Count);
        if (_shrink) RowHeight = Math.Clamp(Math.Floor(room / Math.Max(1, _rows.Count)), LowestRow, FullRow);
        else if (_rows.Count * FullRow > room) Shown = Math.Max(0, (int)(room / FullRow) - 1);       // one line says how many are missing
        if (_at is { } c && c.Row >= Shown) _at = null;
        var lines = Shown + (Shown < _rows.Count ? 1 : 0);
        return new Size(double.IsInfinity(availableSize.Width) ? 600 : availableSize.Width, Axis + lines * RowHeight);
    }

    internal static int Count(HeatRow row, int hour) => (int)Math.Round((row.Hours[hour].Share ?? 0) * row.Computers, MidpointRounding.AwayFromZero);

    private double CellWidth => Math.Max(1, (Bounds.Width - _left) / 24);
    internal Rect CellRect(int row, int hour) => new(_left + hour * CellWidth, Axis + row * RowHeight, Math.Max(1, CellWidth - Gap), RowHeight - Gap);

    private (int, int)? CellAt(Point p)
    {
        int h = (int)Math.Floor((p.X - _left) / CellWidth), r = (int)Math.Floor((p.Y - Axis) / RowHeight);
        return h is >= 0 and < 24 && r >= 0 && r < Shown ? (r, h) : null;
    }

    private void Point((int, int)? cell)
    {
        if (_at == cell) return;
        _at = cell;
        Cursor = cell is { } c && _rows[c.Item1].Hours[c.Item2].Share is not null ? new Cursor(StandardCursorType.Hand) : Cursor.Default;
        InvalidateVisual();
        Pointed?.Invoke(cell);
    }

    private void Pick((int Row, int Hour)? cell)
    {
        if (cell is { } c && _rows[c.Row].Hours[c.Hour].Share is not null) Picked?.Invoke(c.Row, c.Hour);
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        Point(CellAt(e.GetPosition(this)));
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        Point(null);
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (e.InitialPressMouseButton == MouseButton.Left) Pick(CellAt(e.GetPosition(this)));
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (Shown == 0) return;
        var (r, h) = _at ?? (0, 0);
        switch (e.Key)
        {
            case Key.Left: h--; break;
            case Key.Right: h++; break;
            case Key.Up: r--; break;
            case Key.Down: r++; break;
            case Key.Enter or Key.Space: Pick(_at); e.Handled = true; return;
            default: return;
        }
        e.Handled = true;
        Point((Math.Clamp(r, 0, Shown - 1), Math.Clamp(h, 0, 23)));
    }

    private IBrush Brush(string key) => this.TryFindResource(key, ActualThemeVariant, out var b) && b is IBrush brush ? brush : Brushes.Gray;

    /// <summary>The strength of the colour: also an hour with no computer on differs from an unmeasured one.</summary>
    internal static double Strength(double share) => 0.08 + 0.92 * Math.Clamp(share, 0, 1);

    public override void Render(DrawingContext context)
    {
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));          // the gaps take the pointer too
        IBrush ink = Brush("Text"), faint = Brush("Faint"), panel = Brush("Panel"), none = Brush("BorderSoft"), accent = Brush("Accent");
        var face = new Typeface(GetValue(TextElement.FontFamilyProperty));
        FormattedText Text(string s, IBrush brush, double size = 11) => new(s, Culture, FlowDirection.LeftToRight, face, size, brush);
        for (var h = 0; h < 24; h += CellWidth < 22 ? 3 : 1)
        {
            var t = Text(h.ToString(Culture), faint);
            context.DrawText(t, new Point(CellRect(0, h).Center.X - t.Width / 2, 0));
        }
        if (Shown < _rows.Count) context.DrawText(Text(T("ac.more", ("n", _rows.Count - Shown)), faint, 12), new Point(0, CellRect(Shown, 0).Y + 3));
        for (var r = 0; r < Shown; r++)
        {
            var label = Text(_rows[r].Label, ink, 12);
            (label.MaxTextWidth, label.MaxLineCount, label.Trimming) = (Math.Max(1, _left - 8), 1, TextTrimming.CharacterEllipsis);
            context.DrawText(label, new Point(0, CellRect(r, 0).Center.Y - label.Height / 2));
            for (var h = 0; h < 24; h++)
            {
                var box = CellRect(r, h);
                if (_rows[r].Hours[h].Share is not { } share) context.DrawRectangle(none, null, box, 2, 2);
                else
                {
                    using (context.PushOpacity(Strength(share))) context.DrawRectangle(accent, null, box, 2, 2);
                    var n = Text(Count(_rows[r], h).ToString(Culture), share > 0.72 ? panel : ink);
                    if (n.Width + 2 <= box.Width) context.DrawText(n, new Point(box.Center.X - n.Width / 2, box.Center.Y - n.Height / 2));
                }
                if (_at == (r, h)) context.DrawRectangle(null, new Pen(ink, 1.5), box.Deflate(0.75), 2, 2);
            }
        }
    }
}

/// <summary>The activity box of the overview page.</summary>
internal sealed partial class MainWindow
{
    private const string AllComputers = "all", CompareCollections = "compare";

    private static string Weekday(int d) => d == ActivityData.Workdays ? T("ac.workdays") : Culture.DateTimeFormat.GetDayName((DayOfWeek)((d + 1) % 7)) is var n ? char.ToUpper(n[0], Culture) + n[1..] : "";

    /// <summary>When the computers are on: weekdays x hours for all computers or one collection, or the collections below each other.</summary>
    private Border ActivityBox()
    {
        var what = State.Store.Get("activity", AllComputers);
        var days = State.Store.Get("activity_days", 30);
        if (what is not (AllComputers or CompareCollections) && !State.Fleets.Exists(f => f.S("id") == what) || State.Fleets.Count == 0) what = AllComputers;
        if (days is not (7 or 30 or 90)) days = 30;
        ActivityData? data = null;
        var host = new DockPanel { Margin = new Thickness(10, 6) };

        void Draw()
        {
            host.Children.Clear();
            if (data is null) return;
            if (Service.Settings.Scan.IntervalMinutes <= 0)
            {
                var why = Ui.Text(T("ac.off"), "faint").Tip(T("ac.off_tip"));
                why.TextTrimming = TextTrimming.CharacterEllipsis;
                var go = Ui.Link(T("ac.settings"), () =>
                {
                    SetSection("settings");
                    _settings?.Show("inventory", "scanning");
                });
                go.Margin = new Thickness(12, 0, 0, 0);
                host.Children.Add(new DockPanel { Margin = new Thickness(0, 4, 0, 0), Children = { go.Docked(Dock.Right), why } }.Docked(Dock.Bottom));
            }
            if (data.IsEmpty) host.Children.Add(Ui.Wrapped(T("ac.empty"), "muted"));
            else
            {
                var compare = what == CompareCollections;
                var fleets = compare ? State.Fleets : State.Fleets.Where(f => f.S("id") == what).ToList();
                var rows = new List<HeatRow>();
                List<string> guids = [];
                if (compare)
                    foreach (var f in fleets)
                    {
                        var m = data.Workday(f.Texts("guids"));
                        rows.Add(new HeatRow(f.S("name"), m.Computers, m.Rows[0]));
                    }
                else
                {
                    guids = what == AllComputers ? [.. State.Computers.Select(c => c.Guid)] : fleets[0].Texts("guids");
                    var m = data.Week(guids);
                    rows.AddRange(m.Rows.Select((r, i) => new HeatRow(Weekday(i), m.Computers, r)));
                }
                var info = Ui.Text("", "muted");
                info.TextTrimming = TextTrimming.CharacterEllipsis;
                string Name((int Row, int Hour) c) => (compare ? rows[c.Row].Label + " · " + Weekday(ActivityData.Workdays) : rows[c.Row].Label) + " " + T("ac.hour", ("a", c.Hour), ("b", c.Hour + 1));
                void Say((int Row, int Hour)? at) => info.Text = at is not { } c ? T("ac.hint")
                    : rows[c.Row].Hours[c.Hour].Share is { } share
                        ? T("ac.cell", ("when", Name(c)), ("n", Heatmap.Count(rows[c.Row], c.Hour)), ("all", rows[c.Row].Computers), ("pct", Math.Round(share * 100)), ("k", rows[c.Row].Hours[c.Hour].Samples))
                        : T("ac.cell_none", ("when", Name(c)));
                Say(null);
                var map = new Heatmap(rows, compare ? 170 : 80, shrink: !compare)
                {
                    Pointed = Say,
                    Picked = (r, h) => ActivityDialog(Name((r, h)), data.Computers(compare ? fleets[r].Texts("guids") : guids, compare ? ActivityData.Workdays : r, h)),
                };
                Avalonia.Automation.AutomationProperties.SetName(map, T("ac.title"));
                var legend = Ui.Row(3, Swatch("BorderSoft", 1), Ui.Text(T("ac.none"), "faint", 11.5), new Panel { Width = 8 }, Ui.Text("0%", "faint", 11.5));
                foreach (var s in new[] { 0, 0.25, 0.5, 0.75, 1 }) legend.Children.Add(Swatch("Accent", Heatmap.Strength(s)));
                legend.Children.Add(Ui.Text("100%", "faint", 11.5));
                host.Children.Add(new DockPanel { Margin = new Thickness(0, 4, 0, 0), Children = { legend.Docked(Dock.Right), info } }.Docked(Dock.Bottom));
                host.Children.Add(map);
            }
        }
        static Border Swatch(string color, double opacity) =>
            new Border { Width = 14, Height = 11, CornerRadius = new CornerRadius(2), Opacity = opacity, VerticalAlignment = VerticalAlignment.Center }.Res(Border.BackgroundProperty, color);
        void Load() => _ = Guard(async () =>
        {
            var wanted = days;
            var read = await Task.Run(() => Service.ActivityHours(wanted));
            if (wanted != days) return;                                  // another period was chosen meanwhile
            data = read;
            Draw();
        });

        List<Choice> options = [new(AllComputers, T("ac.all"))];
        if (State.Fleets.Count > 0) options.Add(new(CompareCollections, T("ac.compare")));
        options.AddRange(State.Fleets.Select(f => new Choice(f.S("id"), f.S("name"), T("ac.collections"))));
        var pick = Pick(options, what, v =>
        {
            State.Store.Set("activity", what = v);
            Draw();
        });
        pick.MaxWidth = 260;
        var period = Pick(new[] { 7, 30, 90 }.Select(d => new Choice(d.ToString(Inv), T("ac.days", ("n", d)))), days.ToString(Inv), v =>
        {
            State.Store.Set("activity_days", days = int.Parse(v, Inv));
            Load();
        });
        var title = Ui.Text(T("ac.title"));
        title.FontWeight = FontWeight.SemiBold;
        Load();
        return Ui.Boxed(Page(Ui.Boxed(new DockPanel { Children = { Ui.Row(6, pick, period).Docked(Dock.Right), title } }, "Head", lines: new Thickness(0, 0, 0, 1), padding: new Thickness(10, 4)), host));
    }

    private static readonly System.Globalization.CultureInfo Inv = System.Globalization.CultureInfo.InvariantCulture;

    private void ActivityDialog(string when, List<ActivityComputer> list)
    {
        var rows = list.Where(a => State.ByGuid.ContainsKey(a.Guid)).ToList();
        if (rows.Count == 0)
        {
            Dialog(when, Ui.Empty(T("ac.nobody")));
            return;
        }
        var table = new Table<ActivityComputer>(
        [
            new(T("col.name"), a => State.ByGuid[a.Guid].Name),
            new(T("ac.col.on"), a => Math.Round(100.0 * a.On / a.Checked).ToString(Culture) + "%") { Num = true, Desc = true, Key = a => (double)a.On / a.Checked },
            new(T("ac.col.hours"), a => $"{a.On} / {a.Checked}") { Num = true, Desc = true, Key = a => a.On },
            new(T("col.os"), a => State.ByGuid[a.Guid].Data.S("os")),
        ])
        { Single = true, Open = a => OpenComputer(a.Guid) };
        table.Show(rows);
        table.View.MaxHeight = 420;
        Dialog(when, Ui.Col(8, Ui.Wrapped(T("ac.list", ("n", rows.Count)), "muted"), table.View));
    }
}
