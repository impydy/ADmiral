using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>A file being copied into the package library (shown in the status bar).</summary>
internal sealed class Upload(string name, int no, int count, long total, bool checking = false)
{
    public string Name { get; } = name;
    public int No { get; } = no;
    public int Count { get; } = count;
    public long Total { get; } = total;
    public long Sent;
    public bool Checking = checking;
}

// Package library: installers and other files added by hand (versions, SHA-256 register) and Windows updates (.msu / .cab)
// grouped by Windows build, checked against the Windows Update Catalog.
internal sealed partial class MainWindow
{
    private sealed record WuBuild(string Build, int N, string Os, string Latest, string Kb);
    private sealed record PackageMeta(string Id, string Title, string Version, string Sha256, bool Secret);

    private readonly HashSet<string> _pkOpen = [];
    private List<JsonObject> _packages = [];
    private string _pkFolder = "";
    private JsonObject? _pkUpdates;
    private Upload? _upload;
    private Action? _drawPackages;

    [GeneratedRegex(@"(\d+(?:\.\d+)+)")] private static partial Regex VersionRe();
    [GeneratedRegex(@"[-_. ]*v?\d+(?:\.\d+)+.*$", RegexOptions.IgnoreCase)] private static partial Regex VersionTailRe();
    [GeneratedRegex(@"[^A-Za-z0-9._+-]+")] private static partial Regex NotIdRe();
    [GeneratedRegex(@"^[^A-Za-z0-9]+|[-.]+$")] private static partial Regex IdEdgeRe();
    [GeneratedRegex(@"^[0-9a-f]{64}$", RegexOptions.IgnoreCase)] private static partial Regex Sha256Re();
    [GeneratedRegex(@"^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[A-Za-z0-9+/]{27}=$|^[A-Za-z0-9+/]{43}=$", RegexOptions.IgnoreCase)] private static partial Regex CatalogHashRe();
    [GeneratedRegex(@"kb(\d{6,8})", RegexOptions.IgnoreCase)] private static partial Regex KbRe();
    [GeneratedRegex(@"^KB\d{6,8}$")] private static partial Regex KbOnlyRe();

    private static bool IsUpdateFile(string path) => Path.GetExtension(path).ToLowerInvariant() is ".msu" or ".cab";
    private static string BuildNumber(string build) => build.StartsWith("10.0.", StringComparison.Ordinal) ? build[5..] : build;
    private static readonly StringComparer Numeric = StringComparer.Create(CultureInfo.InvariantCulture, CompareOptions.NumericOrdering);

    /// <summary>A name as a part of an ID: accents dropped, anything else that is not allowed becomes "-".</summary>
    internal static string CleanId(string name)
    {
        var plain = string.Concat(name.Trim().Normalize(NormalizationForm.FormD).Where(c => c is < '\u0300' or > '\u036f'));
        return IdEdgeRe().Replace(NotIdRe().Replace(plain, "-"), "");
    }

    /// <summary>An ID that is not taken yet: prefix.name, then -2, -3 ...</summary>
    private string FreeId(string prefix, string name)
    {
        var id = $"{prefix}.{(CleanId(name) is { Length: > 0 } c ? c : "Package")}";
        id = id[..Math.Min(120, id.Length)];
        var taken = _packages.Select(p => p.S("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var free = id;
        for (var i = 2; taken.Contains(free); i++) free = $"{id}-{i}";
        return free;
    }

    private async Task LoadPackages()
    {
        await LoadPage(() =>
        {
            JsonObject? updates = null;
            try { updates = J.Obj(Service.WinUpdates()); }
            catch (Exception exc) when (exc is not OutOfMemoryException) { }                // the list works without them
            return (Packages: J.Obj(Service.PackagesStatus()), Updates: updates);
        }, r =>
        {
            _packages = r.Packages.Kids("packages");
            _pkFolder = r.Packages.S("folder");
            _pkUpdates = r.Updates ?? _pkUpdates;
            if (State.Section is "packages" or "chains") _drawPackages?.Invoke();
        });
    }

    // ------------------------------------------------------------------ copying files into the library
    private static Control UploadBar(Upload u)
    {
        var pct = u.Checking || u.Total == 0 ? 100 : Math.Min(100, 100.0 * Interlocked.Read(ref u.Sent) / u.Total);
        var row = Ui.Row(6, Ui.Icon("copy", 14), Ui.Text(u.Checking ? T("pk.up.check") : T("pk.up.copy", ("i", u.No), ("n", u.Count)), "muted", 12.5), Ui.Meter(pct, 90, 6),
                         new TextBlock { Text = u.Name, MaxWidth = 280, FontSize = 12.5, TextTrimming = TextTrimming.CharacterEllipsis });
        if (!u.Checking) row.Children.Add(Ui.Text($"{Fmt.Dec(pct, 0)}% · {Fmt.Size(Interlocked.Read(ref u.Sent))} / {Fmt.Size(u.Total)}", "muted", 12.5));
        return row;
    }

    /// <summary>Show <paramref name="u"/> in the status bar while <paramref name="work"/> runs.</summary>
    private async Task WithUpload(Upload u, Func<Task> work)
    {
        _upload = u;
        UpdateStatus();
        var tick = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(200) };
        tick.Tick += (_, _) => UpdateStatus();
        tick.Start();
        try { await work(); }
        finally
        {
            tick.Stop();
            _upload = null;
            UpdateStatus();
        }
    }

    /// <summary>Copy the files one after the other, in the background: the rest of the program can be used meanwhile.</summary>
    private async Task<bool> UploadFiles(IReadOnlyList<IStorageFile> files, Func<string, PackageUpload> open, bool secret = false)
    {
        if (_upload is not null)
        {
            Toast(T("pk.up.wait"), bad: true);
            return false;
        }
        var ok = await Guard(async () =>
        {
            for (var i = 0; i < files.Count; i++)
            {
                var f = files[i];
                var u = new Upload(f.Name, i + 1, files.Count, (long)((await f.GetBasicPropertiesAsync()).Size ?? 0));
                await using var from = await f.OpenReadAsync();
                await WithUpload(u, () => Task.Run(async () =>
                {
                    using var up = open(f.Name);
                    var buf = new byte[256 * 1024];
                    try
                    {
                        int n;
                        while ((n = await from.ReadAsync(buf)) > 0)
                        {
                            up.Write(buf.AsSpan(0, n));
                            Interlocked.Add(ref u.Sent, n);
                        }
                        u.Checking = true;
                        up.Commit();
                    }
                    finally
                    {
                        if (secret) CryptographicOperations.ZeroMemory(buf);          // the clear text passed through this buffer
                    }
                }));
            }
            Toast(T("pk.uploaded", ("n", files.Count)));
        });
        await LoadPackages();
        return ok;
    }

    private Task<IReadOnlyList<IStorageFile>> PickFiles(bool updates) => StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
    {
        AllowMultiple = !updates, FileTypeFilter = updates ? [new FilePickerFileType("Windows Update") { Patterns = ["*.msu", "*.cab"] }] : null,
    });

    private static async Task<string> SizeOf(IStorageFile f) => Fmt.Size((await f.GetBasicPropertiesAsync()).Size ?? 0);

    private Task AddFiles(JsonObject? existing) => Guard(async () =>
    {
        if (existing.S("kind") == "winupdate")
        {
            UpdateFileDialog(existing);
            return;
        }
        var files = await PickFiles(updates: false);
        if (files.Count == 0) return;
        var names = new List<string>();
        foreach (var f in files) names.Add($"{f.Name} ({await SizeOf(f)})");
        MetaDialog(files, string.Join(", ", names), existing);
    });

    /// <summary>Name, version and (optionally) the vendor's SHA-256 of the files being added. The ID (the folder) is not asked: it is
    /// the existing package's, or made from the name.</summary>
    private void MetaDialog(IReadOnlyList<IStorageFile> files, string names, JsonObject? existing)
    {
        var stem = Path.GetFileNameWithoutExtension(files[0].Name);
        var clean = CleanId(VersionTailRe().Replace(stem, "")).Replace('-', ' ');
        TextBox title = new() { Text = existing is not null ? existing.S("name") : clean.Length > 0 ? clean : files[0].Name }, version = new() { Text = VersionRe().Match(stem).Value };
        var sha = new TextBox { IsEnabled = files.Count == 1, PlaceholderText = files.Count > 1 ? T("pk.meta.sha_multi") : "" }.Cls("mono");
        var hint = Ui.Wrapped(T("pk.meta.secret_hint"), "faint");
        hint.IsVisible = false;
        var secret = Ui.Check(T("pk.meta.secret"), false, on => hint.IsVisible = on);
        Layer? layer = null;
        void Go()
        {
            var name = (title.Text ?? "").Trim();
            var hash = (sha.Text ?? "").Trim().ToLowerInvariant();
            if (name.Length == 0) title.Focus();
            else if (hash.Length > 0 && !Sha256Re().IsMatch(hash)) sha.Focus();
            else
            {
                var m = new PackageMeta(existing?.S("id") ?? FreeId("Manual", name), name, (version.Text ?? "").Trim(), hash, secret.IsChecked == true);
                layer!.Close();
                _ = UploadFiles(files, f => Service.UploadPackage(m.Id, f, m.Version, m.Title, m.Sha256, m.Secret), m.Secret);
            }
        }
        foreach (var b in new[] { title, version, sha }) b.OnEnter(Go);
        layer = Dialog(T("pk.meta.title"), Ui.Col(8, Ui.Wrapped(names, "faint"), Ui.Field(T("pk.meta.name"), title), Ui.Field(T("pk.meta.ver"), version), Ui.Field(T("pk.meta.sha"), sha), secret, hint, Ui.Wrapped(T("pk.meta.hint"), "faint")),
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("pk.meta.ok"), Go, primary: true)], 560);
        FocusSoon(title);
    }

    /// <summary>A hash the vendor published. Windows updates: SHA-1 / SHA-256, hex or base64 (as the catalog shows it).</summary>
    private void HashDialog(string id, string file, bool update)
    {
        var box = new TextBox().Cls("mono");
        var bad = Ui.Wrapped(T(update ? "pk.wu.hash_bad" : "pk.vendor.bad"), "st-bad");
        bad.IsVisible = false;
        Layer? layer = null;
        void Go()
        {
            var v = (box.Text ?? "").Trim();
            bad.IsVisible = !(update ? CatalogHashRe() : Sha256Re()).IsMatch(v);
            if (bad.IsVisible) return;
            if (v.All(char.IsAsciiHexDigit)) v = v.ToLowerInvariant();
            layer!.Close();
            _ = Guard(async () =>
            {
                await Task.Run(() => Service.PackageVendorCheck(id, file, v));
                Toast(T("pk.vendor.ok"));
                await LoadPackages();
            });
        }
        box.OnEnter(Go);
        layer = Dialog(T(update ? "pk.wu.hash_title" : "pk.vendor.title"), Ui.Col(8, Ui.Wrapped(file, "faint"), Ui.Field(T(update ? "pk.wu.hash_label" : "pk.vendor.label"), box), bad),
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("pk.vendor.check"), Go, primary: true)], 560);
        FocusSoon(box);
    }

    /// <summary>A new library package without files: only its name and ID.</summary>
    private void NewPackageDialog()
    {
        TextBox name = new(), id = new TextBox { PlaceholderText = "Ceg.Program" }.Cls("mono");
        var made = "";
        name.TextChanged += (_, _) =>
        {
            if ((id.Text ?? "") != made) return;                                // the user has written an own ID
            id.Text = made = string.IsNullOrWhiteSpace(name.Text) ? "" : FreeId("Manual", name.Text);
        };
        Layer? layer = null;
        layer = Dialog(T("pk.new_title"), Ui.Col(8, Ui.Field(T("pk.meta.name"), name), Ui.Field(T("pk.meta.id"), id), Ui.Wrapped(T("pk.new_hint"), "faint")),
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("d.create"), () => _ = Guard(async () =>
            {
                string n = (name.Text ?? "").Trim(), i = (id.Text ?? "").Trim();
                if (n.Length == 0 || i.Length == 0)
                {
                    (n.Length == 0 ? name : id).Focus();
                    return;
                }
                var e = await Task.Run(() => Service.PackageCreate(i, n));
                layer!.Close();
                Toast(T("pk.created", ("name", e.Name)));
                await LoadPackages();
            }), primary: true),
        ], 560);
        FocusSoon(name);
    }

    // ------------------------------------------------------------------ Windows updates
    /// <summary>The Windows builds the computers run, newest first, with the newest update of the family most of them belong to
    /// (10.0.26100: Windows 11 24H2 or Server 2025).</summary>
    private List<WuBuild> Builds()
    {
        static string Fam(JsonObject o) => o.S("family") is { Length: > 0 } f ? f : "client";
        var reference = _pkUpdates.Kids("reference").GroupBy(r => $"{r.S("build")}|{Fam(r)}").ToDictionary(g => g.Key, g => g.Last());
        return [.. _pkUpdates.Kids("computers").Where(c => c.Truthy("build")).GroupBy(c => c.S("build")).Select(g =>
        {
            var r = reference.GetValueOrDefault($"{g.Key}|{MostCommon(g.Select(Fam))}");
            return new WuBuild(g.Key, g.Count(), MostCommon(g.Select(c => c.S("os")).Where(o => o.Length > 0)), r is null ? "" : $"{BuildNumber(g.Key)}.{r.S("ubr")}", r.S("kb"));
        }).OrderByDescending(b => b.Build, Numeric)];
    }

    private static string BuildInfo(WuBuild b) => $"{(b.Os.Length > 0 ? b.Os : "Windows")} · {T("pk.wu.n_pc", ("n", b.N))}" + (b.Latest.Length > 0 ? $" · {T("pk.wu.newest")}: {b.Latest}{(b.Kb.Length > 0 ? $" ({b.Kb})" : "")}" : "");
    private bool UpdatesReady() => _pkUpdates?["status"].Truthy("fetched_at") == true && _pkUpdates.Kids("computers").Exists(c => c.Truthy("build"));

    /// <summary>Add a Windows update file for one of the builds of the domain: name = KB, version = the build version it brings.</summary>
    private void UpdateFileDialog(JsonObject? existing)
    {
        var builds = Builds();
        if (builds.Count == 0)
        {
            Toast(T("pk.wu.need_query"), bad: true);
            return;
        }
        var build = existing is null ? builds[0] : builds.Find(b => b.Build == existing.S("os_build")) ?? new WuBuild(existing.S("os_build"), 0, "", existing.S("version"), existing.S("kb"));
        TextBox kb = new TextBox { PlaceholderText = "KB5043080" }.Cls("mono"), version = new TextBox { PlaceholderText = "26100.4061" }.Cls("mono"), digest = new TextBox().Cls("mono");
        IStorageFile? file = null;
        var fileName = new TextBlock { Text = T("pk.wu.nofile"), TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }.Cls("faint");
        var warn = Ui.Wrapped("", "st-warn");
        string Kb() => (kb.Text ?? "").Trim().ToUpperInvariant() is var k && k.Length > 0 && char.IsAsciiDigit(k[0]) ? "KB" + k : k;
        string FileKb() => file is not null && KbRe().Match(file.Name) is { Success: true } m ? "KB" + m.Groups[1].Value : "";
        void Check()
        {
            warn.IsVisible = FileKb().Length > 0 && Kb().Length > 0 && FileKb() != Kb();
            warn.Text = T("pk.wu.kb_mismatch", ("file", FileKb()), ("kb", Kb()));
        }
        void Fill()
        {
            kb.Text = existing?.S("kb") ?? build.Kb;
            version.Text = existing?.S("version") ?? (build.Latest.Length > 0 ? build.Latest : BuildNumber(build.Build) + ".");
        }
        Fill();
        Check();
        kb.TextChanged += (_, _) => Check();
        var pick = Pick((existing is null ? builds : [build]).Select(b => new Choice(b.Build, $"{BuildNumber(b.Build)} – {BuildInfo(b)}")), build.Build, v =>
        {
            build = builds.Find(b => b.Build == v) ?? build;
            Fill();
        });
        pick.IsEnabled = existing is null;
        var choose = Ui.Btn(T("pk.wu.pick"), () => _ = Guard(async () =>
        {
            var files = await PickFiles(updates: true);
            if (files.Count == 0) return;
            file = files[0];
            fileName.Text = $"{file.Name} ({await SizeOf(file)})";
            if (Kb().Length == 0) kb.Text = FileKb();
            Check();
        }), "package");
        Layer? layer = null;
        layer = Dialog(T("pk.wu.title"), Ui.Col(8, Ui.Field(T("pk.wu.build"), pick), TwoColumns(Ui.Field(T("pk.wu.kb"), kb), Ui.Field(T("pk.wu.version"), version)),
            Ui.Field(T("pk.wu.file"), Ui.Row(8, choose, fileName)), Ui.Field(T("pk.wu.digest"), digest), warn, Ui.Wrapped(T("pk.wu.hint"), "faint")),
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("pk.wu.add"), () => _ = Guard(async () =>
            {
                string k = Kb(), v = BuildNumber((version.Text ?? "").Trim()), hash = (digest.Text ?? "").Trim(), b = build.Build, n = BuildNumber(b);
                if (!KbOnlyRe().IsMatch(k))
                {
                    kb.Focus();
                    return;
                }
                var problem = !Regex.IsMatch(v, $@"^{Regex.Escape(n)}\.\d{{1,6}}$") ? T("pk.wu.bad_version", ("b", n)) : file is null ? T("pk.wu.nofile") : !IsUpdateFile(file.Name) ? T("pk.wu.bad_file") : "";
                if (problem.Length > 0)
                {
                    Toast(problem, bad: true);
                    return;
                }
                layer!.Close();
                if (!await UploadFiles([file!], f => Service.UploadWinUpdate(b, k, v, f, hash))) return;
                // look the file up in the Windows Update Catalog right away (when nothing confirmed it yet)
                var id = WinUpdate.PackageId(b, k);
                var added = J.Obj(await Task.Run(Service.PackagesStatus)).Kids("packages").Find(p => p.S("id") == id).Kids("files").MaxBy(f => f.S("added"), StringComparer.Ordinal);
                if (added is not null && !added.Truthy("vendor_checked")) await CatalogCheck(id, added.S("path"), auto: true);
            }), primary: true),
        ]);
    }

    private async Task CatalogCheck(string id, string file, bool auto = false)
    {
        if (_upload is not null)
        {
            Toast(T("pk.up.wait"), bad: true);
            return;
        }
        await WithUpload(new Upload(FileName(file), 1, 1, 0, checking: true), async () =>
        {
            try { Toast(T("pk.wu.cat_ok", ("title", J.Obj(await Task.Run(() => Service.PackageCatalogCheck(id, file))).S("title")))); }
            catch (Exception exc) when (exc is not OutOfMemoryException) { Toast((auto ? T("pk.wu.cat_auto_fail") + " " : "") + ErrorText(exc), bad: true); }
        });
        await LoadPackages();
    }

    /// <summary>Which computers a Windows update fits (from their inventories, nothing is contacted); "Install on these" opens the
    /// deployment dialog with the ones that need it.</summary>
    private async Task CompatDialog(string id)
    {
        JsonObject? r = null;
        await Guard(async () => r = J.Obj(await Task.Run(() => Service.WinUpdateCompatible(id))));
        if (r is null) return;
        var body = Ui.Col(6, Ui.Wrapped(T("pk.wu.compat_info", ("build", BuildNumber(r.S("os_build"))), ("version", r.Truthy("version") ? r.S("version") : "?"),
            ("family", r.Truthy("family") ? T("wu.fam." + r.S("family")) : T("pk.wu.fam_unknown")), ("arch", r.Truthy("arch") ? r.S("arch") : "?")), "faint"));
        if (!r.Truthy("family")) body.Children.Add(Ui.Wrapped(T("pk.wu.fam_warn"), "st-warn"));
        foreach (var (key, cls) in new[] { ("needs", "st-warn"), ("installed", "st-ok"), ("incompatible", "faint"), ("unknown", "faint") })
        {
            var list = r.Kids(key);
            body.Children.Add(Ui.Heading(T("pk.wu.cg." + key, ("n", list.Count))).Cls(cls));
            if (list.Count == 0) continue;
            var table = new Table<JsonObject>([new(T("wu.col.computer"), c => c.S("name"), c => Ui.Row(6, Ui.Icon("computer"), Ui.Text(c.S("name")))), new(T("wu.col.installed"), c => c.S("installed")), new(T("pk.wu.c_reason"), c => T("pk.wu.cw." + c.S("reason")))]);
            table.View.MaxHeight = Math.Max(160, Bounds.Height * 0.28);
            table.Show(list);
            body.Children.Add(table.View);
        }
        var needs = r.Kids("needs").Select(c => c.S("guid")).ToList();
        Layer? layer = null;
        var go = Ui.Btn(T("pk.wu.compat_go", ("n", needs.Count)), () =>
        {
            layer!.Close();
            _ = DeployDialog(r.S("id"), r.S("file"), needs);                 // it asks for the confirmation as always
        }, primary: true);
        go.IsEnabled = needs.Count > 0 && r.Truthy("file");
        layer = Dialog(T("pk.wu.compat_title", ("kb", r.Truthy("kb") ? r.S("kb") : r.S("id"))), body, [Ui.Btn(T("d.close"), () => layer!.Close()), go]);
    }

    // ------------------------------------------------------------------ Chocolatey matches
    private static string ChocoPage(string id) => "https://community.chocolatey.org/packages/" + Uri.EscapeDataString(id);
    private static string AppVersion(JsonNode c) => c.Truthy("latest_app") ? c.S("latest_app") : c.S("latest");

    private static Control ChocoBadge(JsonNode c)
    {
        var tip = T("pk.ch.tip", ("id", c.S("id")), ("v", c.Truthy("latest") ? c.S("latest") : "?"), ("d", c.Truthy("checked") ? Fmt.Date(c.S("checked")) : "–")) + (c.Truthy("error") ? "\n" + c.S("error") : "");
        if (!c.Truthy("latest")) return Ui.Text(T("pk.ch.failed"), "st-bad").Tip(tip);
        Control mark = c.Bool("newer") switch { true => Ui.Chip(T("pk.ch.newer", ("v", AppVersion(c))), "st-warn"), false => Ui.Text(T("pk.ch.current"), "st-ok"), _ => Ui.Text(T("pk.ch.latest", ("v", AppVersion(c))), "faint") };
        var row = Ui.Row(4, mark);
        if (c.Truthy("error")) row.Children.Add(Ui.Text("!", "st-bad"));
        return row.Tip(tip);
    }

    /// <summary>What the match found: the version and the installer links (text only: they are not opened from here).</summary>
    private Control ChocoInfo(JsonNode? c)
    {
        if (!c.Truthy("id")) return Ui.Wrapped(T("pk.ch.none"), "faint");
        static SelectableTextBlock Mono(string text) => new SelectableTextBlock { Text = text, TextWrapping = TextWrapping.Wrap }.Cls("mono");
        var id = c.S("id");
        var box = Ui.Col(4, Ui.Row(6, Ui.Heading(T("pk.ch.matched")), Ui.Link(id, () => OpenUrl(ChocoPage(id))), Ui.Text(c.Truthy("title") && c.S("title") != id ? "– " + c.S("title") : ""), Ui.Text("· " + T(c.Truthy("manual") ? "pk.ch.manual" : "pk.ch.auto"), "faint")));
        if (c.Truthy("latest"))
        {
            var extra = string.Join(", ", new[] { AppVersion(c!) != c.S("latest") ? T("pk.ch.pkgver", ("pkg", c.S("latest"))) : "", Fmt.Date(c.S("published")) }.Where(x => x.Length > 0));
            var line = Ui.Row(6, Ui.Text(T("pk.ch.stable", ("v", AppVersion(c!)))), Ui.Text(extra.Length > 0 ? $"({extra})" : "", "faint"));
            if (c.Bool("newer") is { } newer) line.Children.Add(Ui.Text(T(newer ? "pk.ch.is_newer" : "pk.ch.current"), newer ? "st-warn" : "st-ok"));
            box.Children.Add(line);
        }
        var links = c.Kids("links");
        if (links.Count > 0) box.Children.Add(Ui.Heading(T("pk.ch.links")));
        foreach (var l in links)
        {
            box.Children.Add(new DockPanel { Children = { Ui.Chip(l.S("arch") == "x64" ? "64 bit" : "32 bit").Docked(Dock.Left), Mono(l.S("url")) } });
            if (l.Truthy("sha256")) box.Children.Add(Mono("SHA-256 " + l.S("sha256")).Res(TextBlock.ForegroundProperty, "Faint"));
        }
        if (links.Count == 0) box.Children.Add(Ui.Wrapped(T(c.Truthy("embedded") ? "pk.ch.embedded" : "pk.ch.nolinks"), "faint"));
        if (c.Truthy("lang_unmatched")) box.Children.Add(Ui.Wrapped(T("pk.ch.lang_unmatched", ("lang", c.S("lang"))), "faint"));
        if (c.Truthy("error")) box.Children.Add(Ui.Wrapped(c.S("error"), "st-bad"));
        if (c.Truthy("checked")) box.Children.Add(Ui.Text(T("pk.ch.checked", ("d", Fmt.Date(c.S("checked")))), "faint"));
        return box;
    }

    private void ChocoDialog(JsonObject p)
    {
        var c = p["choco"];
        var url = new TextBox { Text = c.Truthy("id") ? ChocoPage(c.S("id")) : "", PlaceholderText = "https://community.chocolatey.org/packages/firefox" }.Cls("mono");
        var arch = c.S("arch");
        TextBox lang = new() { Text = c.S("lang"), PlaceholderText = "hu, en-US" }, q = new() { Text = p.S("name") };
        var results = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        void Find() => _ = Guard(async () =>
        {
            var term = (q.Text ?? "").Trim();
            if (term.Length == 0) return;
            results.Content = Ui.Text(T("pk.ch.searching"), "faint");
            List<JsonObject> list;
            try { list = await Task.Run(() => J.List(Service.ChocoSearch(term))); }
            catch
            {
                results.Content = null;
                throw;
            }
            var table = new Table<JsonObject>(
            [
                new(T("pk.ch.c_id"), x => x.S("id"), x => Ui.Link(x.S("id"), () => OpenUrl(x.S("url")))), new(T("pk.ch.c_title"), x => x.S("title")), new(T("pk.col.version"), x => x.S("version")),
                new(T("pk.ch.c_dl"), x => x.S("downloads"), Num: true),
                new("", _ => "", x =>
                {
                    var b = Ui.Btn(T("pk.ch.use"), () => { url.Text = ChocoPage(x.S("id")); url.Focus(); });
                    b.Padding = new Thickness(8, 0);
                    return b;
                }),
            ]);
            table.View.MaxHeight = Math.Max(160, Bounds.Height * 0.3);
            table.Show(list);
            results.Content = list.Count > 0 ? table.View : Ui.Text(T("pk.ch.no_hits"), "faint");
        });
        q.OnEnter(Find);
        Layer? layer = null;
        Button? ok = null;
        void Save(string choco) => _ = Guard(async () =>
        {
            ok!.IsEnabled = false;
            try
            {
                string a = arch, l = (lang.Text ?? "").Trim(), id = p.S("id");
                var r = J.Obj(await Task.Run(() => Service.PackageChocoSet(id, choco, a, l)))["choco"];
                layer!.Close();
                Toast(r is null ? T("pk.ch.cleared") : T(r.Truthy("newer") ? "pk.ch.saved_newer" : "pk.ch.saved", ("v", AppVersion(r))));
                await LoadPackages();
            }
            finally { ok.IsEnabled = true; }
        });
        ok = Ui.Btn(T("pk.ch.save"), () =>
        {
            if ((url.Text ?? "").Trim() is { Length: > 0 } v) Save(v);
            else url.Focus();
        }, primary: true);
        var buttons = new List<Control> { Ui.Btn(T("d.cancel"), () => layer!.Close()) };
        if (c.Truthy("id")) buttons.Add(Ui.Btn(T("pk.ch.clear"), () => Save("")));
        buttons.Add(ok);
        var find = Ui.Btn(T("pk.ch.find"), Find);
        layer = Dialog(T("pk.ch.title", ("name", p.S("name"))), Ui.Col(8, Ui.Boxed(ChocoInfo(c), "InfoBg", "InfoBorder", padding: new Thickness(10, 6)), Ui.Field(T("pk.ch.url"), url),
            TwoColumns(Ui.Field(T("pk.ch.arch"), Pick([new("", T("pk.ch.arch_any")), new("x64", "64 bit (x64)"), new("x86", "32 bit (x86)")], arch, v => arch = v)), Ui.Field(T("pk.ch.lang"), lang)),
            Ui.Field(T("pk.ch.search"), ConditionRow("*,Auto", q, find)), results, Ui.Wrapped(T("pk.ch.hint"), "faint")), [.. buttons]);
        if (!c.Truthy("id")) Find();
    }

    // ------------------------------------------------------------------ the page
    private static Control PackageState(JsonObject p)
    {
        if (p.Kids("files").Count == 0) return Ui.Text(T("pk.st.none"), "faint");
        if (p.Bool("verify_ok") == false) return Ui.Text(T("pk.st.bad"), "st-bad");
        var row = Ui.Row(4, Ui.Text(T("pk.st.ok"), "st-ok"));
        if (p.Truthy("source_hash_checked")) row.Children.Add(Ui.Text("· " + T(p.S("kind") == "winupdate" ? "pk.st.catalog" : "pk.st.src"), "faint"));
        return row;
    }

    private static Button Small(string text, Action click, string? icon = null, bool enabled = true)
    {
        var b = Ui.Btn(text, click, icon);
        b.Padding = new Thickness(8, 1);
        b.IsEnabled = enabled;
        return b;
    }

    private Control PackageFiles(JsonObject p)
    {
        var update = p.S("kind") == "winupdate";
        var id = p.S("id");
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,Auto,Auto,Auto,Auto"), ColumnSpacing = 16, RowSpacing = 4 };
        void Line(params Control[] cells)
        {
            grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            for (var i = 0; i < cells.Length; i++) grid.Children.Add(cells[i].At(grid.RowDefinitions.Count - 1, i));
        }
        Line([.. new[] { "version", "file", "size", "added", "sha" }.Select(h => Ui.Text(T("pk.f." + h), "muted"))]);
        foreach (var f in p.Kids("files").OrderByDescending(f => f.S("added"), StringComparer.Ordinal))
        {
            var path = f.S("path");
            var tools = Ui.Row(4);
            if (f.S("kind") == "secret") tools.Children.Add(Ui.Chip(T("pk.secret")).Tip(T("pk.secret_tip")));
            else if (f.Truthy("vendor_checked")) tools.Children.Add(Ui.Text(T(f.S("hash_source") == "catalog" ? "pk.src.catalog" : "pk.st.src"), "st-ok").Tip(f.S("catalog_title")));
            else
            {
                if (update && f.S("hash_source") == "catalog-name") tools.Children.Add(Ui.Text(T("pk.src.name"), "faint"));
                if (update) tools.Children.Add(Small(T("pk.wu.cat_btn"), () => _ = CatalogCheck(id, path)).Tip(T("pk.wu.cat_tip")));
                tools.Children.Add(Small(T(update ? "pk.wu.hash_btn" : "pk.vendor.btn"), () => HashDialog(id, path, update)));
            }
            tools.Children.Add(Small(T("pk.rmfile"), () => _ = Guard(async () =>
            {
                if (!await Confirm(T("pk.rmfile_confirm", ("file", path)))) return;
                await Task.Run(() => Service.PackageRemoveFile(id, path));
                await LoadPackages();
            })));
            var version = Ui.Row(4, Ui.Text(f.Truthy("version") ? f.S("version") : "–"));
            if (!update && f.S("version") == p.S("version")) version.Children.Add(Ui.Chip(T("pk.current")));
            var hashes = Ui.Col(0, new SelectableTextBlock { Text = f.S("sha256") }.Cls("mono"));
            if (f.Truthy("sha1")) hashes.Children.Add(new SelectableTextBlock { Text = "SHA-1 " + f.S("sha1") }.Cls("mono").Res(TextBlock.ForegroundProperty, "Faint"));
            Line(version, Ui.Text(FileName(path)), Ui.Text(Fmt.Size(f.Num("size") ?? 0)), Ui.Text(Fmt.Date(f.S("added"))), hashes, tools);
        }
        return p.Truthy("verified") ? Ui.Col(6, grid, Ui.Text(T("pk.verified", ("d", Fmt.Date(p.S("verified")))), "faint")) : grid;
    }

    private Task VerifyPackage(string id) => Guard(async () =>
    {
        await Task.Run(() => Service.PackageVerify(id));
        await LoadPackages();
    });

    private Task RemovePackage(JsonObject p) => Guard(async () =>
    {
        // the chains (Packages page) that use a file of this package: removing it would break them
        var paths = p.Kids("files").Select(f => f.S("path")).ToHashSet();
        var used = _packages.Where(c => c.S("id") != p.S("id") && c.Kids("steps").Exists(s => s.Truthy("file") && paths.Contains(s.S("file")))).Select(c => c.S("name")).ToList();
        var text = T("pk.remove_confirm", ("id", p.S("id"))) + (used.Count > 0 ? "\n\n" + T("pk.remove_used", ("names", string.Join(", ", used))) : "");
        if (!await Confirm(text, safe: used.Count > 0)) return;
        await Task.Run(() => Service.PackageRemove(p.S("id")));
        _pkOpen.Remove(p.S("id"));
        await LoadPackages();
    });

    private Control PackageTools(JsonObject p)
    {
        var id = p.S("id");
        var has = p.Kids("files").Count > 0;
        var row = Ui.Row(4);
        if (p.S("kind") == "winupdate") row.Children.Add(Small(T("pk.wu.compat_btn"), () => _ = CompatDialog(id), enabled: has).Tip(T("pk.wu.compat_tip")));
        else
        {
            row.Children.Add(Small(T("pk.addfile_row"), () => _ = AddFiles(p)));
            if (Service.ChocoEnabled) row.Children.Add(Small(T("pk.ch.row"), () => ChocoDialog(p)).Tip(T("pk.ch.row_tip")));
        }
        row.Children.AddRange([Small(T("pk.verify"), () => _ = VerifyPackage(id), enabled: has), Small(T("pk.remove"), () => _ = RemovePackage(p))]);
        return row;
    }

    private Control VersionCell(JsonObject p)
    {
        var row = Ui.Row(6, Ui.Text(p.S("version")));
        if (p.S("kind") == "winupdate") return row;
        if (p.Kids("versions").Count is > 1 and var n) row.Children.Add(Ui.Text(T("pk.n_versions", ("n", n)), "faint"));
        if (Service.ChocoEnabled && p["choco"] is { } c) row.Children.Add(ChocoBadge(c));
        return row;
    }

    private DockPanel PackagesPage()
    {
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("pk.col." + id), text, cell);
        List<Col<JsonObject>> cols =
        [
            C("name", p => p.S("name"), p => Ui.Row(6, Ui.Icon(p.S("kind") == "winupdate" ? "patch" : "package"), Ui.Text(p.S("name")))), C("id", p => p.S("id"), p => Ui.Text(p.S("id"), "mono")),
            C("publisher", p => p.S("publisher")), C("version", p => p.S("version"), VersionCell),
            C("size", p => p.Kids("files").Count > 0 ? Fmt.Size(p.Num("size") ?? 0) : "") with { Num = true, Key = p => p.Num("size") ?? 0 },
            C("downloaded", p => Fmt.Date(p.S("downloaded"))) with { Key = p => p.S("downloaded") }, C("status", p => p.S("verify_ok"), PackageState), new("", _ => "", PackageTools),
        ];
        FoldTable<JsonObject> apps = new(cols, p => p.S("id"), _pkOpen, PackageFiles), updates = new(cols, p => p.S("id"), _pkOpen, PackageFiles);
        Control noApps = Ui.Empty(T("pk.empty")), updateTitle = Ui.Row(6, Ui.Icon("patch"), Ui.Heading(T("pk.wu.section")));
        updateTitle.Margin = new Thickness(10, 8, 10, 4);
        var noUpdates = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        var folder = Ui.Text("", "mono").Res(TextBlock.ForegroundProperty, "Faint");
        folder.Margin = new Thickness(10, 0, 10, 4);
        var addUpdate = Ui.Btn(T("pk.wu.btn"), () => UpdateFileDialog(null), "patch");
        ToolTip.SetShowOnDisabled(addUpdate, true);
        void Draw()
        {
            var lib = _packages.Where(p => p.S("kind") != "chain").ToList();
            var shown = lib.Where(p => Passes("packages", p.S("id"), p.S("name"), p.S("publisher"), p.S("version"), p.S("kb"), p.S("os_build"))).ToLookup(p => p.S("kind") == "winupdate");
            var builds = Builds().ToDictionary(b => b.Build);
            apps.Show([(null, shown[false].ToList())]);
            // Windows updates: one group per Windows build, newest build first
            updates.Show([.. shown[true].GroupBy(p => p.S("os_build")).OrderByDescending(g => g.Key, Numeric).Select(g =>
            {
                var title = Ui.Text(T("pk.wu.group", ("b", BuildNumber(g.Key))));
                title.FontWeight = FontWeight.Bold;
                return ((Control?)Ui.Row(6, Ui.Icon("window_os"), title, Ui.Text(builds.TryGetValue(g.Key, out var b) ? BuildInfo(b) : "", "faint")), (IReadOnlyList<JsonObject>)[.. g.OrderByDescending(p => p.S("version"), Numeric)]);
            })]);
            apps.View.IsVisible = shown[false].Any();
            noApps.IsVisible = !apps.View.IsVisible;
            updates.View.IsVisible = shown[true].Any();
            noUpdates.IsVisible = !updates.View.IsVisible;
            noUpdates.Content = Ui.Empty(T(UpdatesReady() ? "pk.wu.empty" : "pk.wu.need_query"));
            folder.Text = T("pk.folder", ("path", _pkFolder));
            addUpdate.IsEnabled = UpdatesReady();
            addUpdate.Tip(T(UpdatesReady() ? "pk.wu.tip" : "pk.wu.need_query"));
            PageStatus(T("pk.count", ("n", lib.Count), ("size", Fmt.Size(lib.Sum(p => p.Num("size") ?? 0)))));
        }
        _drawPackages = Draw;
        Draw();
        _ = LoadPackages();
        var buttons = new List<Control>
        {
            Ui.Btn(T("pk.new"), NewPackageDialog, "package", primary: true), Ui.Btn(T("pk.addfile"), () => _ = AddFiles(null), "copy"), addUpdate,
            Ui.Btn(T("pk.verify_all"), () => _ = Guard(async () =>
            {
                var r = await Task.Run(() => Service.PackageVerify());
                Toast(T("pk.verify_res", ("n", r.Count), ("bad", r.Count(x => !x.Ok && !x.Problems.All(p => p.Problem == "not_downloaded")))));
                await LoadPackages();
            })),
        };
        if (Service.ChocoEnabled) buttons.Add(Ui.Btn(T("pk.ch.btn"), () => _ = StartJob("choco"), "refresh").Tip(T("pk.ch.btn_tip")));
        buttons.Add(FilterBox("packages", T("page.filter"), Draw, 180));
        return Page(Ui.PageHead("library", T("nav.packages"), T("pk.sub"), [.. buttons]),
                    Page(folder, Ui.Boxed(FoldTable<JsonObject>.Scroll(Ui.Col(0, apps.View, noApps, updateTitle, updates.View, noUpdates)))));
    }
}
