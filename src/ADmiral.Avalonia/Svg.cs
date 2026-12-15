using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;

namespace ADmiral.Ui;

/// <summary>One painted element of an icon. A null <see cref="Fill"/> / <see cref="Stroke"/> with the matching
/// "current" flag means the surrounding text colour.</summary>
internal sealed record SvgShape(Geometry? Geometry, IBrush? Fill, bool FillCurrent, IBrush? Stroke, bool StrokeCurrent, double StrokeWidth,
                                PenLineCap Cap, PenLineJoin Join, double Opacity, Matrix Transform, string? Text, double X, double Y, double FontSize);

/// <summary>The small SVG subset ADmiral's own icons use (path, rect, circle, ellipse, text, g, linearGradient), so the
/// web UI's icons.js and *.svg files are drawn unchanged without an SVG library. Only embedded files are read.</summary>
internal sealed partial class Svg
{
    private static readonly Dictionary<string, Svg> Files = [];
    private static readonly Lazy<Dictionary<string, Svg>> Icons = new(LoadIcons);

    public List<SvgShape> Shapes { get; } = [];
    public Size Size { get; private set; } = new(24, 24);

    [GeneratedRegex(@"^  (\w+): `(.*?)`,?$", RegexOptions.Multiline)]
    private static partial Regex IconRe();

    [GeneratedRegex(@"translate\(\s*(-?[\d.]+)[\s,]+(-?[\d.]+)\s*\)")]
    private static partial Regex TranslateRe();

    [GeneratedRegex(@"scale\(\s*(-?[\d.]+)\s*\)")]
    private static partial Regex ScaleRe();

    public static Svg Icon(string name) => Icons.Value.GetValueOrDefault(name) ?? Icons.Value["computer"];
    public static IEnumerable<string> IconNames => Icons.Value.Keys;

    public static Svg File(string name)
    {
        if (!Files.TryGetValue(name, out var s)) Files[name] = s = Parse(XElement.Parse(Strings.Resource(name)));
        return s;
    }

    private static Dictionary<string, Svg> LoadIcons() =>
        IconRe().Matches(Strings.Resource("icons.js")).ToDictionary(m => m.Groups[1].Value, m => Parse(XElement.Parse($"<svg>{m.Groups[2].Value}</svg>")));

    private static double D(XElement e, string name, double fallback = 0) =>
        e.Attribute(name) is { } a ? double.Parse(a.Value, CultureInfo.InvariantCulture) : fallback;

    private static Svg Parse(XElement root)
    {
        var svg = new Svg();
        if (root.Attribute("viewBox") is { } vb)
        {
            var p = vb.Value.Split(' ').Select(x => double.Parse(x, CultureInfo.InvariantCulture)).ToArray();
            svg.Size = new Size(p[2], p[3]);
        }
        var grads = root.Descendants().Where(e => e.Name.LocalName == "linearGradient").ToDictionary(e => e.Attribute("id")!.Value, Gradient);
        svg.Walk(root, grads, Matrix.Identity);
        return svg;
    }

    private static IBrush Gradient(XElement e)
    {
        var unit = e.Attribute("gradientUnits")?.Value == "userSpaceOnUse" ? RelativeUnit.Absolute : RelativeUnit.Relative;
        var b = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(D(e, "x1"), D(e, "y1"), unit), EndPoint = new RelativePoint(D(e, "x2"), D(e, "y2"), unit),
        };
        foreach (var s in e.Elements()) b.GradientStops.Add(new GradientStop(Color.Parse(s.Attribute("stop-color")!.Value), D(s, "offset")));
        return b.ToImmutable();
    }

    // an attribute of the element or the nearest parent that sets it (SVG presentation attributes inherit)
    private static string? Inherited(XElement e, string name) =>
        e.AncestorsAndSelf().Select(x => x.Attribute(name)?.Value).FirstOrDefault(v => v is not null);

    private void Walk(XElement parent, Dictionary<string, IBrush> grads, Matrix outer)
    {
        foreach (var e in parent.Elements())
        {
            var m = outer;
            if (e.Attribute("transform") is { } tr)
            {
                var own = Matrix.Identity;
                if (ScaleRe().Match(tr.Value) is { Success: true } s)
                {
                    var f = double.Parse(s.Groups[1].Value, CultureInfo.InvariantCulture);
                    own *= Matrix.CreateScale(f, f);
                }
                if (TranslateRe().Match(tr.Value) is { Success: true } t)
                    own *= Matrix.CreateTranslation(double.Parse(t.Groups[1].Value, CultureInfo.InvariantCulture), double.Parse(t.Groups[2].Value, CultureInfo.InvariantCulture));
                m = own * outer;
            }
            Geometry? g = null;
            string? text = null;
            switch (e.Name.LocalName)
            {
                case "g": Walk(e, grads, m); continue;
                case "path": g = StreamGeometry.Parse(e.Attribute("d")!.Value); break;
                case "rect":
                    var r = D(e, "rx");
                    g = new RectangleGeometry(new Rect(D(e, "x"), D(e, "y"), D(e, "width"), D(e, "height")), r, r);
                    break;
                case "circle": g = Ellipse(D(e, "cx"), D(e, "cy"), D(e, "r"), D(e, "r")); break;
                case "ellipse": g = Ellipse(D(e, "cx"), D(e, "cy"), D(e, "rx"), D(e, "ry")); break;
                case "text": text = e.Value; break;
                default: continue;
            }
            (IBrush?, bool) Paint(string attr, string? fallback)
            {
                var v = Inherited(e, attr) ?? fallback;
                if (v is null or "none") return (null, false);
                if (v == "currentColor") return (null, true);
                return (v.StartsWith("url(#", StringComparison.Ordinal) ? grads[v[5..^1]] : Brush.Parse(v), false);
            }
            var (fill, fc) = Paint("fill", "#000");
            var (stroke, sc) = Paint("stroke", null);
            Shapes.Add(new SvgShape(g, fill, fc, stroke, sc,
                double.Parse(Inherited(e, "stroke-width") ?? "1", CultureInfo.InvariantCulture),
                Inherited(e, "stroke-linecap") == "round" ? PenLineCap.Round : PenLineCap.Flat,
                Inherited(e, "stroke-linejoin") == "round" ? PenLineJoin.Round : PenLineJoin.Miter,
                D(e, "opacity", 1), m, text, D(e, "x"), D(e, "y"), D(e, "font-size", 12)));
        }
    }

    private static EllipseGeometry Ellipse(double cx, double cy, double rx, double ry) => new(new Rect(cx - rx, cy - ry, rx * 2, ry * 2));
}

/// <summary>Draws an <see cref="Svg"/> at a given size.</summary>
internal sealed class SvgView : Control
{
    private readonly Svg _svg;
    private readonly double _size;

    public SvgView(Svg svg, double size)
    {
        _svg = svg;
        _size = size;
        Width = Height = size;
        VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center;
    }

    /// <summary>Drawn in grey (an offline computer, a disabled button).</summary>
    public bool Gray { get; init; }

    static SvgView()
    {
        AffectsRender<SvgView>(TextElement.ForegroundProperty, IsEffectivelyEnabledProperty);
    }

    private static IBrush? Tone(IBrush? b, bool gray)
    {
        if (!gray || b is not ISolidColorBrush s) return b;
        var l = (byte)(0.2126 * s.Color.R + 0.7152 * s.Color.G + 0.0722 * s.Color.B);
        return new SolidColorBrush(Color.FromArgb(s.Color.A, l, l, l));
    }

    public override void Render(DrawingContext context)
    {
        var gray = Gray || !IsEffectivelyEnabled;
        var current = GetValue(TextElement.ForegroundProperty);
        using var _ = context.PushTransform(Matrix.CreateScale(_size / _svg.Size.Width, _size / _svg.Size.Height));
        using var dim = context.PushOpacity(gray ? 0.5 : 1);
        foreach (var s in _svg.Shapes)
        {
            using var t = context.PushTransform(s.Transform);
            using var o = context.PushOpacity(s.Opacity);
            var fill = s.FillCurrent ? current : Tone(s.Fill, gray);
            var stroke = s.StrokeCurrent ? current : Tone(s.Stroke, gray);
            if (s.Text is not null)
            {
                var ft = new FormattedText(s.Text, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                                           new Typeface("Segoe UI, Arial, Noto Sans, $Default", weight: FontWeight.Bold), s.FontSize, fill);
                context.DrawText(ft, new Point(s.X - ft.Width / 2, s.Y - ft.Baseline));
            }
            else if (s.Geometry is not null)
            {
                context.DrawGeometry(fill, stroke is null ? null : new Pen(stroke, s.StrokeWidth, lineCap: s.Cap, lineJoin: s.Join), s.Geometry);
            }
        }
    }
}
