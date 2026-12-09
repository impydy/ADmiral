// Chocolatey community repository lookups for the package library.
//
// A package added by hand can be matched to a Chocolatey package (automatically by its name, or by the admin with the
// package's page URL / ID); ADmiral then reads the newest *stable* version from the repository's public NuGet v2
// (OData) feed and tells whether it is newer than the library's. The newest package's install script (tools/*.ps1 in
// the .nupkg) usually names the vendor's installer URLs for 32 and 64 bit with their SHA-256: those are shown, filtered
// by the bitness and language set for the package. Nothing is downloaded into the library and nothing is installed:
// the links are information for the admin (the installer is added and its hash checked as before).
//
// Everything read from the internet is untrusted: XML without DTDs, size caps, IDs and versions checked by pattern,
// only http(s) links, the .nupkg read in memory (never extracted to disk).

using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace ADmiral.Core;

/// <summary>One package version of the Chocolatey feed.</summary>
public sealed record ChocoPackage(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("prerelease")] bool Prerelease,
    [property: JsonPropertyName("authors")] string Authors,
    [property: JsonPropertyName("downloads")] long Downloads,
    [property: JsonPropertyName("published")] string? Published)
{
    [JsonPropertyName("url")] public string Url => Chocolatey.PageUrl(Id);

    /// <summary>The feed's dependency list ("id:range:framework|..."), see <see cref="Chocolatey.InstallDependency"/>.</summary>
    [JsonIgnore] public string Dependencies { get; init; } = "";
}

/// <summary>An installer link found in a Chocolatey package's install script.</summary>
public sealed class ChocoLink
{
    /// <summary>x64 | x86</summary>
    [JsonPropertyName("arch")] public string Arch { get; set; } = "";
    [JsonPropertyName("url")] public string Url { get; set; } = "";
    /// <summary>The SHA-256 the script checks the download against (null: none, or not a SHA-256).</summary>
    [JsonPropertyName("sha256"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Sha256 { get; set; }
}

/// <summary>The Chocolatey match of a library package and the result of the last check (kept in packages.json).</summary>
public sealed class ChocoInfo
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("title"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Title { get; set; }
    /// <summary>true: set by the admin (never replaced by an automatic match).</summary>
    [JsonPropertyName("manual")] public bool Manual { get; set; }
    /// <summary>The bitness wanted: x64 | x86 | "" (any).</summary>
    [JsonPropertyName("arch")] public string Arch { get; set; } = "";
    /// <summary>The language wanted (e.g. "hu", "en-US"; "" any).</summary>
    [JsonPropertyName("lang")] public string Lang { get; set; } = "";
    [JsonPropertyName("matched"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Matched { get; set; }
    /// <summary>The newest stable Chocolatey package version, and the program version it stands for.</summary>
    [JsonPropertyName("latest"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Latest { get; set; }
    [JsonPropertyName("latest_app"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? LatestApp { get; set; }
    [JsonPropertyName("published"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Published { get; set; }
    [JsonPropertyName("checked"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Checked { get; set; }
    /// <summary>true: the Chocolatey version is newer than the library's; null: not comparable (no version).</summary>
    [JsonPropertyName("newer")] public bool? Newer { get; set; }
    [JsonPropertyName("links")] public List<ChocoLink> Links { get; set; } = [];
    /// <summary>The package carries its installer inside (no download link to show).</summary>
    [JsonPropertyName("embedded")] public bool Embedded { get; set; }
    /// <summary>A language is set, but no link names it: the links shown are all the package has.</summary>
    [JsonPropertyName("lang_unmatched")] public bool LangUnmatched { get; set; }
    /// <summary>The last check failed (the earlier result is kept).</summary>
    [JsonPropertyName("error"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Error { get; set; }

    public ChocoInfo Copy()
    {
        var c = (ChocoInfo)MemberwiseClone();
        c.Links = Links.Select(l => new ChocoLink { Arch = l.Arch, Url = l.Url, Sha256 = l.Sha256 }).ToList();
        return c;
    }
}

/// <summary>What Chocolatey lookups go through: <c>GetText(url)</c> (the OData feed) and <c>GetBytes(url)</c> (a .nupkg).</summary>
public sealed record ChocoFetch(Func<string, string> GetText, Func<string, byte[]> GetBytes);

public static partial class Chocolatey
{
    public const string Feed = "https://community.chocolatey.org/api/v2/";
    public const string Site = "https://community.chocolatey.org/packages/";
    /// <summary>The largest .nupkg read for its install script (one with the installer inside is larger: it is skipped).</summary>
    public const long MaxNupkgBytes = 16L * 1024 * 1024;
    private const long MaxScriptBytes = 1024 * 1024;
    /// <summary>At most this many install scripts / this much script text are read from one .nupkg, and this many
    /// links kept per bitness while reading (a hostile package cannot make the check read or compare without end).</summary>
    private const int MaxScripts = 20;
    private const long MaxScriptTotalBytes = 4L * 1024 * 1024;
    private const int MaxLinksPerArch = 50;

    private static readonly XNamespace Atom = "http://www.w3.org/2005/Atom";
    private static readonly XNamespace M = "http://schemas.microsoft.com/ado/2007/08/dataservices/metadata";
    private static readonly XNamespace D = "http://schemas.microsoft.com/ado/2007/08/dataservices";

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")]
    private static partial Regex IdRe();

    [GeneratedRegex(@"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")]
    private static partial Regex VersionRe();

    [GeneratedRegex(@"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?$")]
    private static partial Regex LangRe();

    public static string? ValidId(string? id)
    {
        var s = (id ?? "").Trim();
        return IdRe().IsMatch(s) ? s : null;
    }

    public static string? ValidLang(string? lang)
    {
        var s = (lang ?? "").Trim();
        return s.Length == 0 || LangRe().IsMatch(s) ? s : null;
    }

    public static string? ValidArch(string? arch) => (arch ?? "").Trim().ToLowerInvariant() switch
    {
        "" or "any" => "",
        "x64" or "64" or "amd64" => "x64",
        "x86" or "32" => "x86",
        _ => null,
    };

    public static string PageUrl(string id) => Site + Uri.EscapeDataString(id);

    /// <summary>The package ID from what the admin entered: the package's page on the Chocolatey website
    /// (community.chocolatey.org/packages/&lt;id&gt;[/&lt;version&gt;], also chocolatey.org), or the bare ID.</summary>
    public static string? IdFromInput(string? input)
    {
        var s = (input ?? "").Trim();
        if (s.Length == 0 || s.Length > 300) return null;
        if (ValidId(s) is { } bare && !s.Contains('/')) return bare;
        if (!s.Contains("://", StringComparison.Ordinal)) s = "https://" + s;
        if (!Uri.TryCreate(s, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http")) return null;
        var host = u.IdnHost.ToLowerInvariant();
        if (host is not ("community.chocolatey.org" or "chocolatey.org" or "www.chocolatey.org")) return null;
        var parts = u.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !parts[0].Equals("packages", StringComparison.OrdinalIgnoreCase)) return null;
        return ValidId(Uri.UnescapeDataString(parts[1]));
    }

    // ---------------------------------------------------------------- the feed
    private static string Quote(string s) => "'" + Uri.EscapeDataString(s.Replace("'", "''", StringComparison.Ordinal)) + "'";

    public static string SearchUrl(string term) =>
        $"{Feed}Search()?$filter=IsLatestVersion&$top=15&searchTerm={Quote(term)}&targetFramework=''&includePrerelease=false";

    public static string LatestUrl(string id) =>
        $"{Feed}Packages()?$filter={Uri.EscapeDataString($"(tolower(Id) eq '{id.ToLowerInvariant()}') and IsLatestVersion")}";

    public static string VersionsUrl(string id) => $"{Feed}FindPackagesById()?id={Quote(id)}";

    public static string NupkgUrl(string id, string version) =>
        $"{Feed}package/{Uri.EscapeDataString(id)}/{Uri.EscapeDataString(version)}";

    /// <summary>The entries of an OData (Atom) feed answer. Entries with an invalid ID or version are dropped.</summary>
    public static List<ChocoPackage> ParseFeed(string xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 32L * 1024 * 1024,
        };
        XDocument doc;
        using (var r = XmlReader.Create(new StringReader(xml ?? ""), settings)) doc = XDocument.Load(r);
        var list = new List<ChocoPackage>();
        foreach (var e in doc.Descendants(Atom + "entry"))
        {
            var props = e.Element(M + "properties") ?? e.Descendants(M + "properties").FirstOrDefault();
            string P(string name) => props?.Element(D + name)?.Value.Trim() ?? "";
            var id = ValidId(P("Id") is { Length: > 0 } pid ? pid : e.Element(Atom + "title")?.Value);
            var version = P("Version");
            if (id is null || !VersionRe().IsMatch(version)) continue;
            var title = P("Title");
            var authors = P("Authors") is { Length: > 0 } a ? a : string.Join(", ", e.Elements(Atom + "author").Select(x => x.Element(Atom + "name")?.Value.Trim()).Where(x => !string.IsNullOrEmpty(x)));
            list.Add(new ChocoPackage(id, LooseValue.Cut(title.Length > 0 ? title : id, 200), version,
                P("IsPrerelease").Equals("true", StringComparison.OrdinalIgnoreCase) || version.Contains('-'),
                LooseValue.Cut(authors, 200), long.TryParse(P("DownloadCount"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 0,
                P("Published") is { Length: > 0 } pub ? LooseValue.Cut(pub, 40) : null) { Dependencies = LooseValue.Cut(P("Dependencies"), 4000) });
        }
        return list;
    }

    /// <summary>Stable packages matching <paramref name="term"/>, most downloaded first.</summary>
    public static List<ChocoPackage> Search(string term, ChocoFetch fetch)
    {
        var t = LooseValue.Cut((term ?? "").Trim(), 100);
        if (t.Length == 0) return [];
        return ParseFeed(fetch.GetText(SearchUrl(t))).Where(p => !p.Prerelease)
            .GroupBy(p => p.Id, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(p => p.Version, VersionComparer.Instance).First())
            .OrderByDescending(p => p.Downloads).ToList();
    }

    /// <summary>The newest stable version of a package (null: no such package, or it has only pre-releases).</summary>
    public static ChocoPackage? Latest(string id, ChocoFetch fetch)
    {
        var pid = ValidId(id) ?? throw new ArgumentException($"Not a Chocolatey package ID: '{id}'");
        static ChocoPackage? Best(IEnumerable<ChocoPackage> list, string pid) =>
            list.Where(p => !p.Prerelease && p.Id.Equals(pid, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(p => p.Version, VersionComparer.Instance).FirstOrDefault();
        return Best(ParseFeed(fetch.GetText(LatestUrl(pid))), pid) ?? Best(ParseFeed(fetch.GetText(VersionsUrl(pid))), pid);
    }

    // ---------------------------------------------------------------- matching by name
    [GeneratedRegex(@"\((?:[^()]*)\)|\b(?:x64|x86|amd64|win64|win32|64[- ]?bit|32[- ]?bit)\b|\bv?\d+(?:\.\d+)+\S*", RegexOptions.IgnoreCase)]
    private static partial Regex NameNoise();

    [GeneratedRegex(@"[^a-z0-9]+")]
    private static partial Regex NonAlnum();

    /// <summary>A program name for comparing: no version, bitness or parenthesised parts, letters and digits only.</summary>
    public static string NormalizeName(string? name)
    {
        var s = NameNoise().Replace((name ?? "").Normalize(NormalizationForm.FormD), " ");
        s = new string(s.Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark).ToArray());
        return NonAlnum().Replace(s.ToLowerInvariant(), "");
    }

    /// <summary>A package ID for comparing: letters and digits only (nothing else is left out: "google-chrome-x64" is
    /// not "GoogleChrome").</summary>
    public static string NormalizeId(string? id) => NonAlnum().Replace((id ?? "").ToLowerInvariant(), "");

    /// <summary>The search term for a library package's name (version and bitness left out).</summary>
    public static string SearchTerm(string? name) =>
        Regex.Replace(NameNoise().Replace(name ?? "", " "), @"\s+", " ").Trim();

    /// <summary>The candidate that surely is this program, or null when it is not clear (the admin picks then):
    /// its ID or title, normalized, equals the name's. Of several: the one whose ID is the name itself; the one whose ID
    /// is part of the name ("Mozilla Firefox": Firefox, not FirefoxESR - both are titled so); the ".install" variant.
    /// When that still leaves more than one, none.</summary>
    public static ChocoPackage? PickMatch(string? name, IReadOnlyList<ChocoPackage> candidates)
    {
        var n = NormalizeName(name);
        if (n.Length < 2) return null;
        var hits = candidates.Where(c => !c.Prerelease && (NormalizeId(c.Id) == n || NormalizeName(c.Title) == n
                                                            || NormalizeId(StripSuffix(c.Id)) == n)).ToList();
        if (hits.Count <= 1) return hits.FirstOrDefault();
        foreach (var rule in new Func<ChocoPackage, bool>[]
                 {
                     c => NormalizeId(c.Id) == n,
                     c => NormalizeId(StripSuffix(c.Id)) is { Length: >= 3 } id && n.Contains(id, StringComparison.Ordinal),
                     c => c.Id.EndsWith(".install", StringComparison.OrdinalIgnoreCase),
                 })
        {
            var left = hits.Where(rule).ToList();
            if (left.Count == 1) return left[0];
            if (left.Count > 1) hits = left;
        }
        return null;
    }

    /// <summary>The names an installed program may show for a library package with a Chocolatey match (normalized, see
    /// <see cref="NormalizeName"/>): the library package's name and the Chocolatey title. Too short ones are left out.</summary>
    public static IEnumerable<string> InstalledNameKeys(string? libraryName, ChocoInfo choco) =>
        new[] { NormalizeName(libraryName), NormalizeName(choco.Title) }.Where(k => k.Length >= 3).Distinct();

    [GeneratedRegex(@"^\[([0-9A-Za-z][0-9A-Za-z.+-]{0,63})\]$")]
    private static partial Regex ExactRange();

    /// <summary>The package a meta package installs: the dependency "&lt;id&gt;.&lt;something&gt;" (7zip -&gt;
    /// 7zip.install) pinned to one version ("[26.6.0]"). Its install script holds the links.</summary>
    public static (string Id, string Version)? InstallDependency(ChocoPackage p)
    {
        foreach (var dep in p.Dependencies.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = dep.Split(':');
            if (parts.Length < 2 || ValidId(parts[0]) is not { } id || !id.StartsWith(p.Id + ".", StringComparison.OrdinalIgnoreCase)) continue;
            if (ExactRange().Match(parts[1].Trim()) is { Success: true } m) return (id, m.Groups[1].Value);
        }
        return null;
    }

    private static string StripSuffix(string id)
    {
        foreach (var s in new[] { ".install", ".portable" })
            if (id.EndsWith(s, StringComparison.OrdinalIgnoreCase)) return id[..^s.Length];
        return id;
    }

    // ---------------------------------------------------------------- versions
    [GeneratedRegex(@"\d+(?:\.\d+)*")]
    private static partial Regex VersionPart();

    /// <summary>The program version a Chocolatey package version stands for: a package fix adds a date as the fourth
    /// part (120.0.1 -&gt; 120.0.1.20231205), which is dropped.</summary>
    public static string AppVersion(string chocoVersion)
    {
        var v = (chocoVersion ?? "").Split('-', '+')[0];
        var parts = v.Split('.');
        if (parts.Length >= 4 && parts[^1].Length == 8 && long.TryParse(parts[^1], NumberStyles.None, CultureInfo.InvariantCulture, out var d)
            && d is >= 20000101 and <= 29991231)
            return string.Join('.', parts[..^1]);
        return v;
    }

    /// <summary>Compares the program versions (numbers part by part, missing parts are 0). Null: one of them has no
    /// version number.</summary>
    public static int? CompareVersions(string? a, string? b)
    {
        var ma = VersionPart().Match(a ?? "");
        var mb = VersionPart().Match(b ?? "");
        if (!ma.Success || !mb.Success) return null;
        var pa = ma.Value.Split('.');
        var pb = mb.Value.Split('.');
        for (var i = 0; i < Math.Max(pa.Length, pb.Length); i++)
        {
            var x = i < pa.Length ? pa[i].TrimStart('0') : "";
            var y = i < pb.Length ? pb[i].TrimStart('0') : "";
            var c = x.Length != y.Length ? x.Length.CompareTo(y.Length) : string.CompareOrdinal(x, y);
            if (c != 0) return Math.Sign(c);
        }
        return 0;
    }

    /// <summary>Orders feed versions (numeric parts first, then the rest as text).</summary>
    public sealed class VersionComparer : IComparer<string>
    {
        public static readonly VersionComparer Instance = new();

        public int Compare(string? x, string? y) =>
            CompareVersions(x, y) is { } c && c != 0 ? c : string.CompareOrdinal(x, y);
    }

    // ---------------------------------------------------------------- installer links
    [GeneratedRegex(@"(?<![\w$])\$?(?<k>url64bit|url64|url32bit|url32|url|checksum64|checksum32|checksum)\s*[=:]\s*(?:\[uri\])?\s*(?<q>['""])(?<v>[^'""\r\n]{1,2000})\k<q>", RegexOptions.IgnoreCase)]
    private static partial Regex Assign();

    /// <summary>The installer links of an install script: <c>url</c> / <c>url32</c> are 32 bit, <c>url64</c> /
    /// <c>url64bit</c> 64 bit, each with its checksum when the script has exactly one of that kind and its checksum type
    /// is a SHA-256 (64 hex characters; an MD5 / SHA-1 / SHA-512 is not kept). Links built from variables
    /// (<c>$version</c>, ...) are not literal and are left out.</summary>
    public static List<ChocoLink> ParseScript(string script)
    {
        var urls = new Dictionary<string, List<string>>(StringComparer.Ordinal) { ["x86"] = [], ["x64"] = [] };
        var sums = new Dictionary<string, List<string>>(StringComparer.Ordinal) { ["x86"] = [], ["x64"] = [] };
        foreach (Match m in Assign().Matches(script ?? ""))
        {
            var k = m.Groups["k"].Value.ToLowerInvariant();
            var v = m.Groups["v"].Value.Trim();
            var arch = k.Contains("64", StringComparison.Ordinal) ? "x64" : "x86";
            if (k.StartsWith("url", StringComparison.Ordinal))
            {
                if (v.Contains('$', StringComparison.Ordinal) || !Uri.TryCreate(v, UriKind.Absolute, out var u)
                    || u.Scheme is not ("https" or "http") || u.UserInfo.Length > 0) continue;
                if (urls[arch].Count <= MaxLinksPerArch && !urls[arch].Contains(u.AbsoluteUri)) urls[arch].Add(u.AbsoluteUri);
            }
            else if (sums[arch].Count <= MaxLinksPerArch && !sums[arch].Contains(v.ToLowerInvariant())) sums[arch].Add(v.ToLowerInvariant());
        }
        var links = new List<ChocoLink>();
        foreach (var arch in new[] { "x64", "x86" })
        {
            var sha = urls[arch].Count == 1 && sums[arch].Count == 1 && PackageLibrary.ShaRe().IsMatch(sums[arch][0]) ? sums[arch][0] : null;
            links.AddRange(urls[arch].Take(20).Select(u => new ChocoLink { Arch = arch, Url = u, Sha256 = sha }));
        }
        return links;
    }

    /// <summary>The links of a .nupkg's install scripts (tools/*.ps1), and whether it carries an installer itself.</summary>
    public static (List<ChocoLink> Links, bool Embedded) ReadNupkg(byte[] nupkg)
    {
        using var zip = new ZipArchive(new MemoryStream(nupkg, writable: false), ZipArchiveMode.Read);
        var links = new List<ChocoLink>();
        var embedded = false;
        int scripts = 0;
        long read = 0;
        foreach (var e in zip.Entries.Take(2000))
        {
            var name = e.FullName.Replace('\\', '/');
            if (!name.StartsWith("tools/", StringComparison.OrdinalIgnoreCase)) continue;
            var ext = Path.GetExtension(name).ToLowerInvariant();
            if (ext is ".exe" or ".msi" or ".msix" or ".zip" or ".7z") embedded = true;
            if (ext != ".ps1" || e.Length > MaxScriptBytes || scripts >= MaxScripts || read >= MaxScriptTotalBytes) continue;
            scripts++;
            using var s = e.Open();
            var buf = new byte[MaxScriptBytes + 1];
            var total = 0;
            int n;
            while (total < buf.Length && (n = s.Read(buf, total, buf.Length - total)) > 0) total += n;
            read += total;
            if (total > MaxScriptBytes) continue;                     // the entry lied about its size
            foreach (var l in ParseScript(Encoding.UTF8.GetString(buf, 0, total)))
                if (!links.Any(x => x.Arch == l.Arch && x.Url == l.Url)) links.Add(l);
        }
        return (links, embedded);
    }

    /// <summary>The links for the wanted bitness ("" all) and language ("" all). When a language is set and some link
    /// names it (as a path / name part: /hu/, -hu., _en-US_ ...), only those; else all of them, with
    /// <c>LangUnmatched</c> set.</summary>
    public static (List<ChocoLink> Links, bool LangUnmatched) Filter(IEnumerable<ChocoLink> links, string arch, string lang)
    {
        var list = links.Where(l => arch.Length == 0 || l.Arch == arch).ToList();
        if (lang.Length == 0 || list.Count == 0) return (list, false);
        var re = new Regex(@"(?:^|[/_.=\-])" + Regex.Escape(lang) + @"(?:$|[/_.&\-?])", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
        var hit = list.Where(l => re.IsMatch(Uri.UnescapeDataString(new Uri(l.Url).PathAndQuery))).ToList();
        return hit.Count > 0 ? (hit, false) : (list, true);
    }

    /// <summary>Check one match: the newest stable version, whether it is newer than <paramref name="localVersion"/>,
    /// and its installer links. Updates and returns <paramref name="info"/> (a failed link read leaves the version
    /// result in place; a failed version lookup throws).</summary>
    public static ChocoInfo Check(ChocoInfo info, string? localVersion, ChocoFetch fetch)
    {
        var latest = Latest(info.Id, fetch) ?? throw new ChocoNotFoundException(info.Id);
        info.Id = latest.Id;
        info.Title = latest.Title;
        info.Latest = latest.Version;
        info.LatestApp = AppVersion(latest.Version);
        info.Published = latest.Published;
        info.Checked = PackageLibrary.Now();
        info.Newer = CompareVersions(info.LatestApp, localVersion) is { } c ? c > 0 : null;
        info.Error = null;
        try
        {
            var (links, embedded) = ReadNupkg(fetch.GetBytes(NupkgUrl(latest.Id, latest.Version)));
            // a meta package (7zip) only depends on the one that installs (7zip.install): the links are in that one
            if (links.Count == 0 && !embedded && InstallDependency(latest) is { } dep)
                (links, embedded) = ReadNupkg(fetch.GetBytes(NupkgUrl(dep.Id, dep.Version)));
            (info.Links, info.LangUnmatched) = Filter(links, info.Arch, info.Lang);
            info.Embedded = embedded && links.Count == 0;
        }
        catch (Exception exc) when (exc is InvalidDataException or ResponseTooLargeException or IOException or HttpRequestException
                                        or OperationCanceledException)
        {
            info.Links = [];
            info.Embedded = exc is ResponseTooLargeException;
            info.LangUnmatched = false;
        }
        return info;
    }

    /// <summary>The fetcher that goes through the configured proxy (or the system's).</summary>
    public static ChocoFetch MakeFetch(ProxySettings p, HttpClient? client = null)
    {
        var text = Updates.MakeTextFetcher(p, 60, client);
        var bytes = Updates.MakeBytesFetcher(p, MaxNupkgBytes, 120, client);
        return new ChocoFetch(url => text(url, null), bytes);
    }
}

/// <summary>The Chocolatey repository has no stable version of the package.</summary>
public sealed class ChocoNotFoundException(string id) : Exception($"No stable Chocolatey package '{id}'.")
{
    public string Id { get; } = id;
}
