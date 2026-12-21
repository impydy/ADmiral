#pragma warning disable CA1001 // _closed lives as long as the window
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Packages (Actions): installation chains. A package here is an ordered list of steps (install, copy, script, restart, wait,
// message ...) run on each target computer; its files come from the package library.
internal sealed partial class MainWindow
{
    private static readonly (string Type, string Icon)[] StepTypes =
    [
        ("install", "package"), ("copy", "copy"), ("delete", "delete"), ("scan", "scan"), ("reboot", "refresh"), ("shutdown", "block"), ("wol", "ping"), ("wait", "dst_queued"), ("message", "info"),
        ("powershell", "log"), ("cmd", "log"),
    ];
    private static string StepIcon(string type) => Array.Find(StepTypes, t => t.Type == type).Icon ?? "info";

    /// <summary>A file a step can use, and the package it belongs to.</summary>
    private sealed record ChainFile(string Path, JsonObject File, JsonObject Package)
    {
        public bool Secret => File.S("kind") == "secret";
        public bool Installer => !Secret && (ArgsField.Extension(Path).Length > 0 || IsUpdateFile(Path));
        public bool Update => Package.S("kind") == "winupdate";
        public string Group => Update ? $"{T("pk.wu.section")} – {BuildNumber(Package.S("os_build"))}" : Package.S("name");
        public string Label => Update ? $"{Package.S("name")} ({(File.Truthy("version") ? File.S("version") : Package.S("version"))}) – {FileName(Path)}" : $"{FileName(Path)} ({(File.Truthy("version") ? File.S("version") : "–")})";
    }

    private readonly HashSet<string> _chOpen = [];

    /// <summary>Every file a step can use: the package's own (older chains kept their files) and the whole library's.</summary>
    private List<ChainFile> ChainFiles(JsonObject p) =>
        [.. _packages.Where(x => x.S("kind") != "chain" && x.S("id") != p.S("id")).Prepend(p).SelectMany(k => k.Kids("files").Select(f => new ChainFile(f.S("path"), f, k))).DistinctBy(f => f.Path)];

    private DockPanel ChainsPage()
    {
        var files = new Dictionary<string, List<ChainFile>>();
        List<ChainFile> Files(JsonObject p) => files.TryGetValue(p.S("id"), out var f) ? f : files[p.S("id")] = ChainFiles(p);
        static List<string> Used(JsonObject p) => [.. p.Kids("steps").Select(s => s.S("file")).Where(f => f.Length > 0).Distinct()];
        List<ChainFile?> Found(JsonObject p) => [.. Used(p).Select(u => Files(p).Find(f => f.Path == u))];
        double Size(JsonObject p) => Found(p).Sum(f => f?.File.Num("size") ?? 0);
        (string Class, string Text) Status(JsonObject p)
        {
            if (p.Kids("steps").Count == 0) return ("faint", T("ch.st.empty"));
            var found = Found(p);
            if (found.Count(f => f is null) is > 0 and var n) return ("st-bad", T("ch.st.missing", ("n", n)));
            return found.Exists(f => f!.Package.Bool("verify_ok") == false) ? ("st-bad", T("pk.st.bad")) : ("st-ok", T("ch.st.ready"));
        }
        // the steps: what each does, and for a file whether it is still in the library and checked
        Control Steps(JsonObject p)
        {
            var steps = p.Kids("steps");
            if (steps.Count == 0) return Ui.Text(T("ch.empty"), "faint");
            var list = Ui.Col(5);
            for (var i = 0; i < steps.Count; i++)
            {
                var s = steps[i];
                var row = Ui.Row(6, Ui.Text($"{i + 1}.", "muted"), Ui.Icon(StepIcon(s.S("type")), 14), Ui.Text(StepText(s)));
                if (s.Truthy("file"))
                {
                    if (Files(p).Find(f => f.Path == s.S("file")) is { } f)
                    {
                        row.Children.Add(Ui.Text($"· {f.Package.S("name")}{(f.Update ? " " + f.Package.S("os_build") : "")} · {Fmt.Size(f.File.Num("size") ?? 0)}", "faint"));
                        if (f.File.Truthy("vendor_checked")) row.Children.Add(Ui.Text(T(f.File.S("hash_source") == "catalog" ? "pk.st.catalog" : "pk.st.src"), "st-ok"));
                    }
                    else row.Children.Add(Ui.Text(T("ch.file_gone"), "st-bad"));
                }
                list.Children.Add(row);
            }
            return list;
        }
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("ch.col." + id), text, cell);
        var table = new FoldTable<JsonObject>(
        [
            C("name", p => p.S("name"), p => Ui.Row(6, Ui.Text(_chOpen.Contains(p.S("id")) ? "▾" : "▸", "muted"), Ui.Icon("package"), Ui.Text(p.S("name")))),
            C("steps", p => p.Kids("steps").Count.ToString(Culture)) with { Num = true }, C("files", p => Used(p).Count.ToString(Culture)) with { Num = true },
            C("size", p => Size(p) is > 0 and var n ? Fmt.Size(n) : "") with { Num = true, Key = p => Size(p) }, C("status", p => Status(p).Text, p => Ui.Text(Status(p).Text, Status(p).Class)),
            new("", _ => "", p => Ui.Row(4, Small(T("ch.edit"), () => ChainEditor(p), "edit"),
                Small(T("ch.deploy"), () => _ = DeployDialog(p.S("id")), "rocket", p.Kids("steps").Count > 0 && !Found(p).Contains(null)), Small(T("pk.remove"), () => _ = RemoveChain(p)))),
        ], p => p.S("id"), _chOpen, Steps);
        var host = Host();
        var framed = Ui.Boxed(FoldTable<JsonObject>.Scroll(table.View));
        void Draw()
        {
            files.Clear();
            var all = _packages.Where(p => p.S("kind") == "chain" || p.Kids("steps").Count > 0).ToList();
            var rows = all.Where(p => Passes("chains", p.S("id"), p.S("name"))).ToList();
            table.Show([(null, rows)]);
            host.Content = rows.Count > 0 ? framed : Ui.Empty(T("ch.page_empty"));
            PageStatus(T("ch.page_count", ("n", all.Count)));
        }
        _drawPackages = Draw;
        if (_packages.Count > 0) Draw();
        _ = LoadPackages();
        return Page(Ui.PageHead("package", T("nav.chains"), T("ch.page_sub"), Ui.Btn(T("ch.new"), NewChainDialog, "rocket", primary: true), FilterBox("chains", T("page.filter"), Draw)), host);
    }

    private Task RemoveChain(JsonObject p) => Guard(async () =>
    {
        // an older package keeps its files: removing it here removes them from the library too
        var own = p.Kids("files").Count > 0;
        if (!await Confirm(T("ch.remove_confirm", ("name", p.S("name"))) + (own ? "\n\n" + T("ch.remove_files") : ""), safe: own)) return;
        await Task.Run(() => Service.PackageRemove(p.S("id")));
        _chOpen.Remove(p.S("id"));
        await LoadPackages();
    });

    /// <summary>A new chain: only its name (the ID is made from it); then its editor opens.</summary>
    private void NewChainDialog()
    {
        var name = new TextBox();
        Layer? layer = null;
        void Go() => _ = Guard(async () =>
        {
            var n = (name.Text ?? "").Trim();
            if (n.Length == 0)
            {
                name.Focus();
                return;
            }
            var id = FreeId("Chain", n);
            await Task.Run(() => Service.PackageCreate(id, n, kind: "chain"));
            layer!.Close();
            await LoadPackages();
            _chOpen.Add(id);
            if (_packages.Find(p => p.S("id") == id) is { } made) ChainEditor(made);
        });
        name.OnEnter(Go);
        layer = Dialog(T("ch.new_title"), Ui.Col(8, Ui.Field(T("ch.name"), name), Ui.Wrapped(T("ch.new_hint"), "faint")), [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("d.create"), Go, primary: true)], 560);
        FocusSoon(name);
    }

    private static JsonObject NewStep(string type, List<ChainFile> files)
    {
        var s = new JsonObject { ["type"] = type };
        switch (type)
        {
            case "install":
                var f = files.Find(x => x.Installer);
                s["file"] = f?.Path ?? "";
                if (f is not null && ArgsField.Extension(f.Path).Length > 0) s["args"] = ArgsField.Presets(f.Path)[0];
                break;
            case "copy":
                s["file"] = files.Count > 0 ? files[0].Path : "";
                s["path"] = @"C:\ProgramData\";
                break;
            case "delete": s["path"] = @"C:\"; break;
            case "reboot":
                s["seconds"] = 30;
                s["wait"] = true;
                break;
            case "shutdown": s["seconds"] = 30; break;
            case "wol": s["seconds"] = 300; break;
            case "wait": s["seconds"] = 60; break;
            case "message":
                s["text"] = "";
                s["seconds"] = 300;
                break;
            case "powershell" or "cmd": s["script"] = ""; break;
        }
        return s;
    }

    /// <summary>The chain editor: an ordered list of steps, each with the fields of its type, move / remove buttons and "continue on
    /// error". Saved as a whole (the service checks every step).</summary>
    private void ChainEditor(JsonObject p)
    {
        var steps = p.Kids("steps").ConvertAll(s => (JsonObject)s.DeepClone());
        var files = ChainFiles(p);
        var list = Ui.Col(6);
        var scroll = new ScrollViewer { Content = list };
        var count = Ui.Text("", "faint");

        ComboBox FilePick(JsonObject s, bool installers)
        {
            var current = s.S("file");
            List<Choice> options = [.. files.Where(f => !installers || f.Installer).GroupBy(f => f.Group).SelectMany(g => g).Select(f => new Choice(f.Path, f.Label, f.Group))];
            if (current.Length > 0 && !files.Exists(f => f.Path == current)) options.Insert(0, new Choice(current, T("ch.missing_file", ("file", FileName(current)))));
            if (options.Count == 0) options.Add(new Choice("", T(installers ? "ch.no_installer" : "ch.no_file")));
            return Pick(options, current, v =>
            {
                s["file"] = v;
                if (installers)
                {
                    if (ArgsField.Extension(v).Length > 0) s["args"] = ArgsField.Presets(v)[0];
                    else s.Remove("args");
                }
                DrawSoon();
            });
        }
        TextBox Box(JsonObject s, string key, string placeholder, bool mono = false, int max = 0)
        {
            var b = new TextBox { Text = s.S(key), PlaceholderText = placeholder, MaxLength = max }.Cls(mono ? "mono" : "");
            b.TextChanged += (_, _) => s[key] = b.Text ?? "";
            return b;
        }
        TextBox Lines(JsonObject s, string key, string placeholder, int rows, bool mono = false, int max = 0)
        {
            var b = Ui.Area(s.S(key), rows, placeholder, max).Cls(mono ? "mono" : "");
            b.TextChanged += (_, _) => s[key] = (b.Text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal);
            return b;
        }
        StackPanel Seconds(JsonObject s, string label, int fallback, int min, int max)
        {
            if (s["seconds"] is null) s["seconds"] = fallback;
            var b = new NumericUpDown { Value = s.Int("seconds"), Minimum = min, Maximum = max, Increment = 1, FormatString = "0", Width = 120, MinHeight = 26, FontSize = 13, ClipValueToMinMax = true };
            b.ValueChanged += (_, _) => s["seconds"] = (int)(b.Value ?? fallback);
            return Ui.Row(6, Ui.Text(T(label)), b, Ui.Text("s"));
        }
        CheckBox Flag(JsonObject s, string key, string label, bool on, string tip = "", bool enabled = true, bool redraw = false)
        {
            var c = Ui.Check(T(label), on, v =>
            {
                s[key] = v;
                if (redraw) DrawSoon();
            }).Tip(tip.Length > 0 ? T(tip) : null);
            c.IsEnabled = enabled;
            c.Margin = new Thickness(0, 0, 12, 0);
            return c;
        }
        Control CopyFields(JsonObject s)
        {
            var secret = files.Find(f => f.Path == s.S("file"))?.Secret == true;
            if (secret) s["acl"] = "admins";                                   // the service refuses anything else for a secret file
            var admins = s.S("acl") == "admins";
            if (!admins) s.Remove("reader");
            var acl = Pick([new("inherit", T("ch.acl.inherit")), new("admins", T("ch.acl.admins"))], admins ? "admins" : "inherit", v => { s["acl"] = v; DrawSoon(); }).Tip(T("ch.acl_tip"));
            acl.IsEnabled = !secret;
            var overwrite = s.Bool("overwrite") != false;
            return Ui.Col(6, ConditionRow("*,*", FilePick(s, false), Box(s, "path", T("ch.dest"), mono: true)),
                admins ? ConditionRow("*,*", acl, Box(s, "reader", T("ch.reader"), mono: true)) : ConditionRow("*,*", acl),
                new WrapPanel
                {
                    Children =
                    {
                        Flag(s, "overwrite", "ch.overwrite", overwrite, redraw: true), Flag(s, "backup", "ch.backup", s.Bool("backup") == true && overwrite, "ch.backup_tip", overwrite),
                        Flag(s, "system_path", "ch.system_path", s.Bool("system_path") == true, "ch.system_path_tip"),
                    },
                }, Ui.Wrapped(T(secret ? "ch.copy_secret_hint" : "ch.copy_hint"), "faint"));
        }
        Control Fields(JsonObject s) => s.S("type") switch
        {
            "install" => ConditionRow("*,*", FilePick(s, true), IsUpdateFile(s.S("file")) ? Ui.Wrapped(T("ch.wu_hint"), "faint") : Box(s, "args", T("dp.args"), mono: true)),
            "copy" => CopyFields(s),
            "delete" => Box(s, "path", T("ch.del_path"), mono: true),
            // the optional message Windows shows before it goes down (empty: "ADmiral")
            "reboot" => Ui.Col(6, Ui.Row(12, Seconds(s, "ch.delay", 30, 15, 3600), Flag(s, "wait", "ch.wait_back", s.Bool("wait") != false)), Box(s, "text", T("ch.power_msg_ph"), max: 512)),
            "shutdown" => Ui.Col(6, Ui.Row(12, Seconds(s, "ch.delay", 30, 15, 3600), Flag(s, "only_if_woken", "ch.only_woken", s.Truthy("only_if_woken"), "ch.only_woken_tip")),
                Box(s, "text", T("ch.power_msg_ph"), max: 512)),
            "wol" => Seconds(s, "ch.wol_wait", 300, 0, 3600),
            "wait" => Seconds(s, "ch.wait_for", 60, 1, 14400),
            "message" => Ui.Col(6, Lines(s, "text", T("ch.msg_ph"), 2, max: 500), Seconds(s, "ch.msg_time", 300, 10, 86400)),
            "powershell" or "cmd" => Lines(s, "script", T("ch.ph." + s.S("type")), 4, mono: true),
            _ => Ui.Wrapped(T("ch.scan_hint"), "faint"),
        };
        void DrawSoon() => Dispatcher.UIThread.Post(Draw);                     // never replace a control inside its own event
        void Draw()
        {
            list.Children.Clear();
            for (var i = 0; i < steps.Count; i++)
            {
                var (at, s) = (i, steps[i]);
                Button Move(string text, int d, string name)
                {
                    var b = Small(text, () =>
                    {
                        (steps[at], steps[at + d]) = (steps[at + d], steps[at]);
                        DrawSoon();
                    }, enabled: at + d >= 0 && at + d < steps.Count);
                    Avalonia.Automation.AutomationProperties.SetName(b, T(name));
                    return b;
                }
                var name = Ui.Text(T("ch.type." + s.S("type")));
                name.FontWeight = FontWeight.Bold;
                var tools = Ui.Row(4, Ui.Check(T("ch.continue"), s.Truthy("continue_on_error"), on => s["continue_on_error"] = on).Tip(T("ch.continue_tip")), Move("▲", -1, "dl.up"), Move("▼", 1, "dl.down"),
                                   RemoveButton(() => { steps.RemoveAt(at); DrawSoon(); }));
                var row = ConditionRow("28,150,*,Auto", Ui.Text($"{i + 1}.", "muted"), Ui.Row(6, Ui.Icon(StepIcon(s.S("type"))), name), Fields(s), tools);
                row.ColumnSpacing = 8;
                foreach (var c in row.Children) c.VerticalAlignment = VerticalAlignment.Top;
                list.Children.Add(Ui.Boxed(row, "Panel", "BorderSoft", padding: new Thickness(8, 6)));
            }
            if (steps.Count == 0) list.Children.Add(Ui.Empty(T("ch.empty")));
            count.Text = T("ch.count", ("n", steps.Count));
        }
        Draw();
        var add = new WrapPanel { Children = { Ui.Text(T("ch.add") + " ", "muted") } };
        foreach (var (type, icon) in StepTypes)
        {
            var b = Ui.Btn(T("ch.type." + type), () =>
            {
                steps.Add(NewStep(type, files));
                Draw();
                Dispatcher.UIThread.Post(scroll.ScrollToEnd, DispatcherPriority.Loaded);
            }, icon);
            b.Margin = new Thickness(0, 0, 6, 6);
            add.Children.Add(b);
        }
        var body = new Grid { RowDefinitions = new RowDefinitions("Auto,*,Auto"), RowSpacing = 10 };
        body.Children.AddRange([Ui.Wrapped(T("ch.hint"), "faint").At(0), scroll.At(1), add.At(2)]);
        Layer? layer = null;
        layer = Dialog(T("ch.title", ("name", p.S("name"))), body,
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("d.save"), () => _ = Guard(async () =>
            {
                if (steps.Count > Chain.MaxSteps) throw new ArgumentException(I18n.T("err.chain_many", ("n", Chain.MaxSteps)));
                var typed = steps.ConvertAll(s => s.Deserialize<PackageStep>()!);
                var id = p.S("id");
                await Task.Run(() => Service.PackageSetSteps(id, typed));
                layer!.Close();
                Toast(T("ch.saved", ("n", typed.Count)));
                await LoadPackages();
            }), primary: true),
        ], 1100, left: [count], big: true);
    }
}
