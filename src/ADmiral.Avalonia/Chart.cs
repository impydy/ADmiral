using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;

namespace ADmiral.Ui;

/// <summary>One line of a <see cref="LineChart"/>; dashed = a forecast (no dots).</summary>
internal sealed record ChartLine(Color Color, IReadOnlyList<(DateTime X, double Y)> Points, bool Dash = false);

/// <summary>A small line chart over days: grid lines with values at the left, five dates below.</summary>
internal sealed class LineChart(IReadOnlyList<ChartLine> lines, double yMin, double yMax, string unit) : Control
{
    private const double Left = 60, Right = 14, Top = 10, Bottom = 26;

    public override void Render(DrawingContext context)
    {
        var xs = lines.SelectMany(l => l.Points).Select(p => p.X).ToList();
        if (xs.Count == 0) return;
        DateTime x0 = xs.Min(), x1 = xs.Max();
        if (x1 == x0) x1 = x0.AddDays(1);
        double w = Bounds.Width, h = Bounds.Height;
        double X(DateTime v) => Left + (v - x0) / (x1 - x0) * (w - Left - Right);
        double Y(double v) => Top + (1 - (Math.Min(v, yMax) - yMin) / (yMax - yMin)) * (h - Top - Bottom);
        var ink = GetValue(TextElement.ForegroundProperty) ?? Brushes.Gray;
        var soft = this.TryFindResource("BorderSoft", ActualThemeVariant, out var b) ? b as IBrush : Brushes.LightGray;
        FormattedText Text(string s) => new(s, Strings.Culture, FlowDirection.LeftToRight, new Typeface(GetValue(TextElement.FontFamilyProperty)), 11, ink);
        for (var i = 0; i <= 4; i++)
        {
            var v = yMin + (yMax - yMin) * i / 4;
            context.DrawLine(new Pen(soft), new Point(Left, Y(v)), new Point(w - Right, Y(v)));
            using var dim = context.PushOpacity(0.7);
            var label = Text(Fmt.Number(Math.Round(v)) + unit);
            context.DrawText(label, new Point(Left - 6 - label.Width, Y(v) - label.Height / 2));
            var day = x0 + (x1 - x0) * i / 4;
            var date = Text(day.ToString(Strings.Lang == "hu" ? "MMM d." : "MMM d", Strings.Culture));
            context.DrawText(date, new Point(X(day) - date.Width * i / 4, h - 4 - date.Height));
        }
        foreach (var l in lines)
        {
            var brush = new SolidColorBrush(l.Color);
            var pen = new Pen(brush, 2, l.Dash ? new DashStyle([3, 2], 0) : null);
            for (var i = 1; i < l.Points.Count; i++)
                context.DrawLine(pen, new Point(X(l.Points[i - 1].X), Y(l.Points[i - 1].Y)), new Point(X(l.Points[i].X), Y(l.Points[i].Y)));
            if (l.Dash) continue;
            foreach (var p in l.Points) context.DrawEllipse(brush, null, new Point(X(p.X), Y(p.Y)), 2.5, 2.5);
        }
    }
}

/// <summary>The little filled curve on the deployment cards.</summary>
internal sealed class Spark(IReadOnlyList<double> values) : Control
{
    public override void Render(DrawingContext context)
    {
        if (!this.TryFindResource("Accent", ActualThemeVariant, out var r) || r is not ISolidColorBrush accent) return;
        IReadOnlyList<double> v = values.Count > 1 ? values : values.Count == 1 ? [values[0], values[0]] : [0, 0];
        double w = Bounds.Width, h = Bounds.Height, max = Math.Max(1, v.Max());
        var pts = v.Select((y, i) => new Point(i * w / (v.Count - 1), h - 4 - y / max * (h - 10))).ToList();
        context.DrawGeometry(new SolidColorBrush(accent.Color, 0.15), null, new PolylineGeometry([new Point(0, h), .. pts, new Point(w, h)], true));
        context.DrawGeometry(null, new Pen(accent, 1.5), new PolylineGeometry(pts, false));
    }
}
