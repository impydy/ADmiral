using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;

namespace ADmiral.Ui;

/// <summary>The UI texts, read from the web UI's i18n.js (embedded), so both windows always say the same.</summary>
internal static partial class Strings
{
    private static readonly Dictionary<string, Dictionary<string, string>> Tables = Load();

    public static string Lang { get; set; } = "hu";
    public static CultureInfo Culture => CultureInfo.GetCultureInfo(Lang == "hu" ? "hu-HU" : "en-US");

    [GeneratedRegex("""("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*")""")]
    private static partial Regex PairRe();

    [GeneratedRegex(@"\{(\w+)\}")]
    private static partial Regex VarRe();

    [GeneratedRegex("<b>(.*?)</b>")]
    private static partial Regex BoldRe();

    public static string Resource(string name)
    {
        using var s = typeof(Strings).Assembly.GetManifestResourceStream(name) ?? throw new FileNotFoundException(name);
        using var r = new StreamReader(s);
        return r.ReadToEnd().Replace("\r\n", "\n", StringComparison.Ordinal);
    }

    private static Dictionary<string, Dictionary<string, string>> Load()
    {
        var js = Resource("i18n.js");
        int hu = js.IndexOf("\n  hu: {", StringComparison.Ordinal), en = js.IndexOf("\n  en: {", StringComparison.Ordinal),
            end = js.IndexOf("\n};", en, StringComparison.Ordinal);
        var outp = new Dictionary<string, Dictionary<string, string>> { ["hu"] = Parse(js[hu..en]), ["en"] = Parse(js[en..end]) };
        // texts only this window needs
        outp["hu"]["av.todo"] = "Ez az oldal még nem készült el az új (Avalonia) felületen.";
        outp["en"]["av.todo"] = "This page is not available in the new (Avalonia) window yet.";
        outp["hu"]["av.todo_fn"] = "Ez a funkció még nem készült el az új (Avalonia) felületen.";
        outp["en"]["av.todo_fn"] = "This function is not available in the new (Avalonia) window yet.";
        outp["hu"]["av.bad_number"] = "{label}: a(z) „{value}” nem szám.";
        outp["en"]["av.bad_number"] = "{label}: \"{value}\" is not a number.";
        return outp;
    }

    // a JS string literal of i18n.js uses only escapes JSON knows too
    private static Dictionary<string, string> Parse(string body)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match m in PairRe().Matches(body))
            d[JsonSerializer.Deserialize<string>(m.Groups[1].Value)!] = JsonSerializer.Deserialize<string>(m.Groups[2].Value)!;
        return d;
    }

    public static int Count(string lang) => Tables[lang].Count;
    public static IEnumerable<string> Keys(string lang) => Tables[lang].Keys;
    public static bool Has(string key) => Tables[Lang].ContainsKey(key) || Tables["en"].ContainsKey(key);

    /// <summary>The text of <paramref name="key"/> in the current language (English, then the key itself as fallback).</summary>
    public static string T(string key, params (string Name, object? Value)[] vars)
    {
        var s = Tables[Lang].GetValueOrDefault(key) ?? Tables["en"].GetValueOrDefault(key) ?? key;
        return vars.Length == 0 ? s : VarRe().Replace(s, m =>
        {
            foreach (var (n, v) in vars)
                if (n == m.Groups[1].Value && v is not null) return Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
            return m.Value;
        });
    }

    /// <summary>Text with &lt;b&gt; parts as inlines.</summary>
    public static void Rich(TextBlock tb, string text)
    {
        tb.Inlines = [];
        var at = 0;
        foreach (Match m in BoldRe().Matches(text))
        {
            tb.Inlines.Add(new Run(text[at..m.Index]));
            tb.Inlines.Add(new Run(m.Groups[1].Value) { FontWeight = FontWeight.Bold });
            at = m.Index + m.Length;
        }
        tb.Inlines.Add(new Run(text[at..]));
    }
}
