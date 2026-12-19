using System.Text.Json.Nodes;
using ADmiral.Core;
using SkiaSharp;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>What a page of the computer window prints: a table, or the fields of the form (Header null, two cells a row; a row
/// with one cell is a section title).</summary>
internal sealed record PrintContent(IReadOnlyList<string>? Header, IReadOnlyList<IReadOnlyList<string>> Rows);

/// <summary>A tidy A4 document (PDF) of one page of the computer window: a head with the computer, the page and the time, then
/// the content with the table head repeated on every sheet.</summary>
internal static class PrintPdf
{
    private const float W = 595, H = 842, Margin = 36, Size = 8.5f, Line = 11.5f;

    public static byte[] Render(string title, string category, IReadOnlyList<string> sub, string printed, IReadOnlyList<PrintContent> parts)
    {
        using var ms = new MemoryStream();
        using (var doc = SKDocument.CreatePdf(ms, new SKDocumentPdfMetadata { Title = $"{title} - {category}", Creator = "ADmiral " + Diag.Version }))
        {
            using var p = new Painter(doc);
            p.Title(title, category, sub, printed);
            foreach (var part in parts)
            {
                if (part.Header is null) p.Fields(part.Rows);
                else p.Table(part.Header, part.Rows);
            }
            p.End();
            doc.Close();
        }
        return ms.ToArray();
    }

    private sealed class Painter : IDisposable
    {
        private readonly SKDocument _doc;
        private readonly SKTypeface _face = SKFontManager.Default.MatchFamily("Segoe UI") ?? SKFontManager.Default.MatchCharacter('ő') ?? SKTypeface.Default;
        private readonly SKTypeface _boldFace;
        private readonly SKFont _font, _bold, _big;
        private readonly SKPaint _ink = new() { Color = SKColors.Black, IsAntialias = true }, _gray = new() { Color = new SKColor(0x55, 0x55, 0x55), IsAntialias = true },
                                 _rule = new() { Color = new SKColor(0xbb, 0xbb, 0xbb), StrokeWidth = 0.5f }, _shade = new() { Color = new SKColor(0xee, 0xee, 0xee) };
        private SKCanvas _c;
        private float _y = Margin;
        private int _page = 1;

        public Painter(SKDocument doc)
        {
            _doc = doc;
            _boldFace = SKFontManager.Default.MatchFamily(_face.FamilyName, SKFontStyle.Bold) ?? _face;
            _font = new SKFont(_face, Size);
            _bold = new SKFont(_boldFace, Size);
            _big = new SKFont(_boldFace, 16);
            _c = doc.BeginPage(W, H);
        }

        private void NewPage()
        {
            End();
            _page++;
            _c = _doc.BeginPage(W, H);
            _y = Margin;
        }

        public void End()
        {
            _c.DrawText(_page.ToString(System.Globalization.CultureInfo.InvariantCulture), W - Margin, H - 18, SKTextAlign.Right, _font, _gray);
            _doc.EndPage();
        }

        /// <summary>The text in lines that fit <paramref name="width"/>: broken at spaces, a long word anywhere.</summary>
        private static List<string> Wrap(string text, SKFont font, float width)
        {
            var lines = new List<string>();
            foreach (var part in text.ReplaceLineEndings("\n").Split('\n'))
            {
                var rest = part;
                while (rest.Length > 0 && font.MeasureText(rest) > width)
                {
                    var n = Math.Max(1, (int)font.BreakText(rest, width));
                    if (n < rest.Length && char.IsLowSurrogate(rest[n]) && n > 1) n--;
                    var space = rest.LastIndexOf(' ', n - 1, n);
                    if (space > 0) n = space + 1;
                    lines.Add(rest[..n].TrimEnd());
                    rest = rest[n..];
                }
                lines.Add(rest);
            }
            return lines;
        }

        private void Draw(List<string> lines, float x, float y, SKFont font, SKPaint paint)
        {
            foreach (var l in lines)
            {
                _c.DrawText(l, x, y, SKTextAlign.Left, font, paint);
                y += Line;
            }
        }

        public void Title(string title, string category, IReadOnlyList<string> sub, string printed)
        {
            _c.DrawText($"ADmiral {Diag.Version}", W - Margin, _y + 8, SKTextAlign.Right, _font, _gray);
            _c.DrawText(printed, W - Margin, _y + 8 + Line, SKTextAlign.Right, _font, _gray);
            Draw([$"{title} – {category}"], Margin, _y + 14, _big, _ink);
            _y += 32;
            foreach (var s in sub.Where(s => s.Length > 0))
            {
                var lines = Wrap(s, _font, W - 2 * Margin);
                Draw(lines, Margin, _y, _font, _gray);
                _y += lines.Count * Line;
            }
            _c.DrawLine(Margin, _y - 4, W - Margin, _y - 4, _ink);
            _y += 8;
        }

        private void Row(List<List<string>> cells, float[] x, SKFont font, Action? onNewPage, bool head = false)
        {
            // a row higher than a sheet is cut at the end of it: one cell never needs more
            var max = (int)((H - 2 * Margin - 40) / Line);
            var height = Math.Min(max, cells.Max(c => c.Count)) * Line + 4;
            if (_y + height > H - Margin && !head)
            {
                NewPage();
                onNewPage?.Invoke();
            }
            if (head) _c.DrawRect(Margin, _y, W - 2 * Margin, height, _shade);
            for (var i = 0; i < cells.Count; i++) Draw([.. cells[i].Take(max)], x[i] + 2, _y + 9.5f, font, _ink);
            _y += height;
            _c.DrawLine(Margin, _y, W - Margin, _y, _rule);
        }

        public void Table(IReadOnlyList<string> header, IReadOnlyList<IReadOnlyList<string>> rows)
        {
            // every column gets what its longest text needs; what does not fit is shared out in proportion
            float full = W - 2 * Margin, min = Math.Min(40, full / header.Count);
            var need = header.Select((h, i) => Math.Clamp(rows.Select(r => _font.MeasureText(r[i])).Append(_bold.MeasureText(h)).Max() + 8, min, 260)).ToArray();
            var sum = need.Sum();
            if (sum > full)
            {
                var spare = need.Sum(n => n - min);
                need = [.. need.Select(n => min + (n - min) / spare * (full - min * need.Length))];
            }
            var x = new float[need.Length];
            for (var i = 0; i < x.Length; i++) x[i] = i == 0 ? Margin : x[i - 1] + need[i - 1];
            void Head() => Row([.. header.Select((h, i) => Wrap(h, _bold, need[i] - 5))], x, _bold, null, head: true);
            if (_y + 60 > H - Margin) NewPage();
            Head();
            foreach (var r in rows) Row([.. r.Select((t, i) => Wrap(t, _font, need[i] - 5))], x, _font, Head);
            _y += 12;
        }

        public void Fields(IReadOnlyList<IReadOnlyList<string>> rows)
        {
            foreach (var r in rows)
            {
                if (r.Count == 1)
                {
                    if (_y + 50 > H - Margin) NewPage();
                    _y += 8;
                    Row([[r[0]]], [Margin], _bold, null, head: true);
                }
                else Row([Wrap(r[0], _font, 150), Wrap(r[1], _font, W - 2 * Margin - 165)], [Margin, Margin + 160], _font, null);
            }
        }

        public void Dispose()
        {
            foreach (var d in new IDisposable[] { _font, _bold, _big, _ink, _gray, _rule, _shade }) d.Dispose();
        }
    }
}
