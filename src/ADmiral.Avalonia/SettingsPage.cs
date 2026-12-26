using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>The Settings page: one group of sections at a time; <see cref="Nav"/>, in the
/// place of the tree, lists the groups with their sections. Nothing is saved before "Save" - or before a button that needs
/// the typed values (test, import, check ...), which saves first.</summary>
internal sealed class SettingsPage
{
    private static readonly (string Id, string[] Keys)[] Groups =
    [
        ("general", ["appearance", "messages", "remote"]), ("connections", ["directory", "proxy", "mail"]),
        ("inventory", ["scanning", "collect", "winrm", "offline", "logins", "retry", "lifecycle"]), ("security", ["vulns", "updates"]),
        ("deploy", ["packages", "deploy"]), ("troubleshoot", ["diag", "logs"]), (UpdateGroup, ["appupd"]),
    ];

    private const string UpdateGroup = "appupd";                       // one item on its own, at the bottom of the column
    private static string _group = "general";                          // remembered until the program ends

    private readonly MainWindow _main;
    private readonly JsonObject _cfg;
    /// <summary>The read scope being edited (saved with the rest of the form).</summary>
    private List<AdScope> _scopes = [], _userScopes = [];
    private readonly bool _editable;
    private readonly string _home;
    private readonly Dictionary<string, Control> _fields = [];
    private readonly Dictionary<string, (Border Box, string Title)> _sections = [];
    private readonly List<(Border Item, string Group, string? Key)> _nav = [];
    private readonly ScrollViewer _scroll = new() { Padding = new Thickness(0, 0, 8, 12) };
    private readonly TextBlock _paths = new() { TextWrapping = TextWrapping.Wrap };
    private Action _refreshUpdates = () => { };

    public Control View => _scroll;
    public Control Nav { get; }
    public Control[] Actions { get; }

    private AdmiralService Service => _main.Service;

    public SettingsPage(MainWindow main)
    {
        _main = main;
        _cfg = J.Obj(Service.SettingsView());
        _editable = _cfg.Truthy("editable");
        List<string> Dns(string key) => [.. ((_cfg["ldap"] as JsonObject)?[key] as JsonArray ?? []).Select(J.Text)];
        List<AdScope> Scopes(string prefix) => [.. Dns(prefix + "scope_trees").Select(d => new AdScope(d, true)), .. Dns(prefix + "scope_ous").Select(d => new AdScope(d, false))];
        (_scopes, _userScopes) = (Scopes(""), Scopes("user_"));
        _home = Path.GetDirectoryName(Path.GetFullPath(Service.ConfigPath ?? Service.Settings.DbPath)) ?? ".";

        Section("appearance", T("s.appearance"), Appearance());
        Section("messages", T("s.messages"), Num("messages.history_keep", "s.msg_keep"), Hint("s.msg_hint"));
        Section("remote", T("s.remote"), Txt("remote.cmrc_path", "s.cmrc_path", hint: @"C:\Tools\CmRcViewer\CmRcViewer.exe"), Hint("s.cmrc_hint"));
        Section("directory", T("s.directory"), Ldap());
        Section("proxy", T("s.proxy"), Proxy());
        Section("mail", T("s.mail"), Mail());
        Section("scanning", T("s.scanning"),
            Cols(2, Txt("scan.ports", "s.ports", string.Join(", ", (_cfg["scan"]!["ports"] as JsonArray ?? []).Select(J.Text)), mono: true), Num("scan.timeout", "s.timeout"),
                 Num("scan.workers", "s.probes"), Num("scan.interval_minutes", "s.ping_interval")),
            Hint("s.ping_hint"), Cols(2, Num("stale_days", "s.stale")));
        Section("collect", T("s.collect"),
            Cols(2, Sel("collect.method", "s.collect_method", ("pdq", T("s.collect_pdq")), ("winrm", "WinRM")), Num("collect.smb_timeout", "s.collect_timeout"),
                 Num("collect.response_timeout", "s.collect_response"), Num("collect.cleanup_delay", "s.collect_delay")),
            Chk("collect.winrm_fallback", "s.collect_fb"), Hint("s.collect_hint"));
        Section("winrm", T("s.winrm"), WinRm());
        Section("offline", T("s.offline"), OfflineFiles());
        Section("logins", T("s.logins"), LoginTracking());
        Section("retry", T("s.retry"), RetryService());
        Section("lifecycle", T("s.lifecycle"),
            Cols(2, Num("lifecycle.replace_years", "s.replace_years"), Num("lifecycle.battery_min_percent", "s.battery_min_percent"),
                 Num("lifecycle.warranty_warn_days", "s.warranty_warn_days"), Num("lifecycle.cert_warn_days", "s.cert_warn_days")),
            Hint("s.lifecycle_hint"));
        Section("vulns", T("s.vulns"), Vulns());
        Section("updates", T("s.updates"), SecurityUpdates());
        Section("packages", T("s.packages"), Packages());
        Section("deploy", T("s.deploy"), Num("deploy.timeout_minutes", "s.dep_timeout"), Hint("s.dep_hint"));
        Section("diag", T("s.diag"), Diagnostics());
        Section("logs", T("s.logs"), Logs());
        Section("appupd", T("s.appupd"), ProgramUpdate());
        _paths.Cls("faint").Text = (_cfg.S("config_path") is { Length: > 0 } p ? $"{T("s.config")}: {p}\n" : "") + $"{T("s.data")}: {_cfg.S("db_path")}\n"
                                   + T(_cfg.Truthy("passwords_persist") ? "s.pw_dpapi" : "s.pw_mem");

        var host = new StackPanel { Spacing = 10 };
        if (!_editable) host.Children.Add(Ui.Callout(T("s.readonly")));
        foreach (var key in Groups.SelectMany(g => g.Keys)) host.Children.Add(_sections[key].Box);
        host.Children.Add(_paths);
        _scroll.Content = host;
        _scroll.ScrollChanged += (_, _) => MarkVisible();
        Nav = BuildNav();
        Actions = BuildActions();
        Show(_group, null);
    }

    /// <summary>The typed values stay; only what the program reports is read again (after a job).</summary>
    public void RefreshStatus()
    {
        _refreshUpdates();
    }

    // ------------------------------------------------------------------ navigation
    private void Section(string key, string title, params Control[] body)
    {
        var head = Ui.Text(title, wrap: TextWrapping.Wrap);
        head.FontWeight = FontWeight.SemiBold;
        var content = new StackPanel { Spacing = 10, Margin = new Thickness(10) };
        content.Children.AddRange(body);
        var box = Ui.Boxed(new DockPanel { Children = { Ui.Boxed(head, "Head", lines: new Thickness(0, 0, 0, 1), padding: new Thickness(10, 6)).Docked(Dock.Top), content } });
        _sections[key] = (box, title);
    }

    private Border BuildNav()
    {
        Border Item(string text, string group, string? key)
        {
            var label = Ui.Text(text, key is null ? "" : "muted");
            if (key is null) label.FontWeight = FontWeight.SemiBold;
            var b = new Border { Child = label }.Cls("snav").Clickable(() => Show(group, key));
            if (key is not null) b.Padding = new Thickness(24, 4, 10, 4);
            else if (_nav.Count > 0) b.Margin = new Thickness(0, 4, 0, 0);
            _nav.Add((b, group, key));
            return b;
        }
        var list = new StackPanel();
        foreach (var (id, keys) in Groups.Where(g => g.Id != UpdateGroup))
        {
            list.Children.Add(Item(T("sg." + id), id, null));
            foreach (var k in keys) list.Children.Add(Item(_sections[k].Title, id, k));
        }
        var bottom = Ui.Boxed(Item(_sections["appupd"].Title, UpdateGroup, null), lines: new Thickness(0, 1, 0, 0));
        return Ui.Boxed(new DockPanel
        {
            Children = { bottom.Docked(Dock.Bottom), new ScrollViewer { Content = list, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled } },
        }, padding: new Thickness(0, 2));
    }

    /// <summary>Show a group from its top, or scrolled to one of its sections.</summary>
    public void Show(string group, string? key)
    {
        _group = group;
        var keys = Groups.First(g => g.Id == group).Keys;
        foreach (var (k, s) in _sections) s.Box.IsVisible = keys.Contains(k);
        _paths.IsVisible = group is "general" or UpdateGroup;              // the data paths: with the general settings
        Mark(group, key);
        Dispatcher.UIThread.Post(() =>
        {
            _scroll.Offset = new Vector(0, key is null ? 0 : _sections[key].Box.Bounds.Y);
            Mark(group, key);
        }, DispatcherPriority.Loaded);
    }

    private void Mark(string group, string? key)
    {
        foreach (var (item, g, k) in _nav) item.Classes.Set("sel", g == group && k == key);
    }

    /// <summary>While scrolling: highlight the section being read.</summary>
    private void MarkVisible()
    {
        if (_group == UpdateGroup) return;
        var cur = Groups.First(g => g.Id == _group).Keys.LastOrDefault(k => _sections[k].Box.Bounds.Y <= _scroll.Offset.Y + 12);
        if (_scroll.Offset.Y > 0) Mark(_group, cur);
    }

    private Control[] BuildActions()
    {
        var outp = new List<Control> { Ui.Btn(T("m.shortcuts"), _main.ShortcutsDialog), Ui.Btn(T("m.about"), _main.AboutDialog) };
        if (Service.Store.HiddenCount() > 0)
        {
            Button? b = null;
            b = Act("m.restore_computers", async () =>
            {
                await _main.RestoreComputers();
                b!.IsVisible = Service.Store.HiddenCount() > 0;
            }, always: true);
            outp.Add(b);
        }
        outp.Add(Act("s.open_folder", () => _main.OpenFolder(_home), always: true));
        if (_editable) outp.Add(Act("s.save", SaveAsync, primary: true));
        return [.. outp];
    }

    // ------------------------------------------------------------------ fields ("section.key" = where the value lives)
    private JsonNode? Value(string id)
    {
        var dot = id.IndexOf('.');
        return dot < 0 ? _cfg[id] : (_cfg[id[..dot]] as JsonObject)?[id[(dot + 1)..]];
    }

    private Control Field(string id, string label, Control input)
    {
        input.IsEnabled = _editable;
        _fields[id] = input;
        return Ui.Field(T(label), input);
    }

    private Control Txt(string id, string label, string? value = null, string hint = "", bool mono = false) =>
        Field(id, label, new TextBox { Text = value ?? J.Text(Value(id)), PlaceholderText = hint }.Cls(mono ? "mono" : ""));

    private Control Num(string id, string label) => Field(id, label, new TextBox { Text = J.Text(Value(id)), Tag = T(label) });

    /// <summary>A secret is never shown; the placeholder says whether one is saved. Empty = keep the saved one.</summary>
    private Control Secret(string id, string label) =>
        Field(id, label, new TextBox { PasswordChar = '●', PlaceholderText = T(Value(id + "_set")?.GetValue<bool>() == true ? "s.pw_saved" : "s.pw_none") });

    private Control Sel(string id, string label, params (string Value, string Text)[] options) => Field(id, label, new ComboBox
    {
        ItemsSource = options.Select(o => o.Text).ToList(), Tag = options.Select(o => o.Value).ToArray(),
        SelectedIndex = Math.Max(0, Array.FindIndex(options, o => o.Value == J.Text(Value(id)))),
    });

    private CheckBox Chk(string id, string label, bool? on = null)
    {
        var box = new CheckBox { Content = new TextBlock { Text = T(label), TextWrapping = TextWrapping.Wrap }, IsChecked = on ?? J.Text(Value(id)) == "true", IsEnabled = _editable };
        _fields[id] = box;
        return box;
    }

    private static TextBlock Hint(string key) => Ui.Text(T(key), "faint", wrap: TextWrapping.Wrap);

    /// <summary>A line for results; it takes no room while it is empty.</summary>
    private static TextBlock Out(string cls = "faint")
    {
        var tb = Ui.Text("", cls, wrap: TextWrapping.Wrap);
        tb.IsVisible = false;
        tb.PropertyChanged += (_, e) => { if (e.Property == TextBlock.TextProperty) tb.IsVisible = !string.IsNullOrEmpty(tb.Text); };
        return tb;
    }

    private static void Say(TextBlock tb, string text, string cls = "faint")
    {
        foreach (var c in new[] { "faint", "muted", "st-ok", "st-bad", "st-warn" }) tb.Classes.Set(c, c == cls);
        tb.Text = text;
    }

    private static WrapPanel Wrap(params Control[] kids)
    {
        var p = new WrapPanel { ItemSpacing = 10, LineSpacing = 6 };
        p.Children.AddRange(kids);
        return p;
    }

    private static Grid Cols(int n, params Control[] kids)
    {
        var g = new Grid { ColumnSpacing = 10, RowSpacing = 10 };
        for (var i = 0; i < n; i++) g.ColumnDefinitions.Add(new ColumnDefinition(1, GridUnitType.Star));
        for (var i = 0; i < kids.Length; i++)
        {
            if (i % n == 0) g.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            g.Children.Add(kids[i].At(i / n, i % n));
        }
        return g;
    }

    /// <summary>A button whose work is guarded and that cannot be pressed again meanwhile.</summary>
    private Button Act(string label, Func<Task> work, string? icon = null, bool primary = false, bool always = false)
    {
        Button? b = null;
        b = Ui.Btn(T(label), () => _ = Run(), icon, primary);
        b.IsEnabled = always || _editable;
        return b;

        async Task Run()
        {
            b!.IsEnabled = false;
            await _main.Guard(work);
            b.IsEnabled = true;
        }
    }

    private TextBox Box(string id) => (TextBox)_fields[id];
    private string V(string id) => _fields[id] is ComboBox c ? ((string[])c.Tag!)[Math.Max(0, c.SelectedIndex)] : (Box(id).Text ?? "").Trim();
    private bool C(string id) => ((CheckBox)_fields[id]).IsChecked == true;

    /// <summary>A number field. Emptied: <paramref name="empty"/>, or the number in use stays.</summary>
    private JsonNode? N(string id, int? empty = null)
    {
        var s = V(id).Replace(',', '.');
        if (s.Length == 0) return empty ?? Value(id)?.DeepClone();
        if (long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var l)) return l;
        if (double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && double.IsFinite(d)) return d;
        throw new ArgumentException(T("av.bad_number", ("label", Box(id).Tag), ("value", V(id))));
    }

    /// <summary>The whole form as the service takes it. Secrets only when one was typed.</summary>
    internal JsonObject Collect()
    {
        static JsonArray Dns(List<AdScope> scopes, bool subtree) => new([.. scopes.Where(s => s.Subtree == subtree).Select(s => (JsonNode)s.Dn)]);
        var ports = new JsonArray();
        foreach (var p in V("scan.ports").Split([' ', '\t', ',', ';'], StringSplitOptions.RemoveEmptyEntries))
            ports.Add(int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : throw new ArgumentException(T("av.bad_number", ("label", T("s.ports")), ("value", p))));
        var body = new JsonObject
        {
            ["mode"] = _cfg.S("mode"), ["stale_days"] = N("stale_days"), ["language"] = V("language"), ["theme"] = V("theme"), ["activity_map"] = C("activity_map"), ["debug_log"] = C("debug_log"),
            ["ldap"] = new JsonObject
            {
                ["server"] = V("ldap.server"), ["base_dn"] = V("ldap.base_dn"), ["auth"] = V("ldap.auth"), ["ntlm_fallback"] = C("ldap.ntlm_fallback"), ["user"] = V("ldap.user"),
                ["search_filter"] = V("ldap.search_filter"), ["port"] = N("ldap.port", 0), ["use_ssl"] = C("ldap.use_ssl"), ["verify_cert"] = C("ldap.verify_cert"), ["ca_file"] = V("ldap.ca_file"),
                ["scope_trees"] = Dns(_scopes, true), ["scope_ous"] = Dns(_scopes, false),
                ["user_scope_trees"] = Dns(_userScopes, true), ["user_scope_ous"] = Dns(_userScopes, false),
            },
            ["winrm"] = new JsonObject
            {
                ["user"] = V("winrm.user"), ["transport"] = V("winrm.transport"), ["ntlm_fallback"] = C("winrm.ntlm_fallback"), ["workers"] = N("winrm.workers"),
                ["use_https"] = C("winrm.use_https"), ["verify_cert"] = C("winrm.verify_cert"),
            },
            ["collect"] = new JsonObject
            {
                ["method"] = V("collect.method"), ["winrm_fallback"] = C("collect.winrm_fallback"), ["smb_timeout"] = N("collect.smb_timeout"),
                ["response_timeout"] = N("collect.response_timeout"), ["cleanup_delay"] = N("collect.cleanup_delay"),
            },
            ["vulns"] = new JsonObject { ["enabled"] = C("vulns.enabled"), ["refresh_days"] = N("vulns.refresh_days") },
            ["filecollect"] = new JsonObject { ["inbox"] = V("filecollect.inbox"), ["offline_allow_users"] = C("filecollect.offline_allow_users") },
            ["logins"] = new JsonObject { ["enabled"] = C("logins.enabled"), ["path"] = V("logins.path"), ["interval_minutes"] = N("logins.interval_minutes"), ["retention_days"] = N("logins.retention_days") },
            ["packages"] = new JsonObject { ["folder"] = V("packages.folder"), ["choco_enabled"] = C("packages.choco_enabled"), ["choco_check_hours"] = N("packages.choco_check_hours") },
            ["deploy"] = new JsonObject { ["timeout_minutes"] = N("deploy.timeout_minutes") },
            ["messages"] = new JsonObject { ["history_keep"] = N("messages.history_keep") },
            ["remote"] = new JsonObject { ["cmrc_path"] = V("remote.cmrc_path").Trim('"') },
            ["lifecycle"] = new JsonObject
            {
                ["replace_years"] = N("lifecycle.replace_years"), ["warranty_warn_days"] = N("lifecycle.warranty_warn_days"),
                ["cert_warn_days"] = N("lifecycle.cert_warn_days"), ["battery_min_percent"] = N("lifecycle.battery_min_percent"),
            },
            ["mail"] = new JsonObject { ["host"] = V("mail.host"), ["port"] = N("mail.port"), ["security"] = V("mail.security"), ["from"] = V("mail.from"), ["user"] = V("mail.user") },
            ["proxy"] = new JsonObject { ["url"] = V("proxy.url"), ["pac"] = V("proxy.pac"), ["user"] = V("proxy.user"), ["allow_untrusted_pac"] = C("proxy.allow_untrusted_pac") },
            ["appupdate"] = new JsonObject { ["enabled"] = C("appupdate.enabled"), ["use_proxy"] = C("appupdate.use_proxy") },
            ["updates"] = new JsonObject { ["enabled"] = C("updates.enabled"), ["refresh_hours"] = N("updates.refresh_hours"), ["grace_days"] = N("updates.grace_days") },
            ["retry"] = new JsonObject { ["interval_minutes"] = N("retry.interval_minutes"), ["offline"] = C("retry.offline"), ["failed"] = C("retry.failed") },
            ["scan"] = new JsonObject { ["ports"] = ports, ["timeout"] = N("scan.timeout"), ["workers"] = N("scan.workers"), ["interval_minutes"] = N("scan.interval_minutes", 0) },
        };
        foreach (var (sect, key) in Config.SecretFields)
            if (Box($"{sect}.{key}").Text is { Length: > 0 } secret) body[sect]![key] = secret;
        return body;
    }

    /// <summary>Save what is typed (the buttons that need it do this first).</summary>
    private async Task StoreAsync()
    {
        var body = Collect();
        await Task.Run(() => Service.UpdateSettings(body));
    }

    private async Task SaveAsync()
    {
        var before = Service.Settings.Mode;
        await StoreAsync();
        Lang = Service.Settings.Language == "en" ? "en" : "hu";
        App.ApplyTheme(Service.Settings.Theme);
        _main.Toast(T(before != Service.Settings.Mode ? "s.saved_sync" : "s.saved"));
        _main.RenderAll();
    }

    // ------------------------------------------------------------------ general, connections
    private StackPanel Appearance()
    {
        var g = Cols(3, Sel("language", "s.language", ("hu", "Magyar"), ("en", "English")),
                     Sel("theme", "s.theme", ("system", T("m.theme_system")), ("light", T("m.theme_light")), ("dark", T("m.theme_dark"))));
        ((ComboBox)_fields["theme"]).SelectionChanged += (_, _) => App.ApplyTheme(V("theme"));        // live preview
        return Ui.Col(10, g, Chk("activity_map", "s.activity_map"), Hint("s.activity_hint"));
    }

    /// <summary>The NTLMv2 fallback only applies to Kerberos.</summary>
    private void NtlmOnlyWithKerberos(string choice, string fallback)
    {
        void Draw() => _fields[fallback].IsEnabled = _editable && V(choice) == "kerberos";
        ((ComboBox)_fields[choice]).SelectionChanged += (_, _) => Draw();
        Draw();
    }

    private StackPanel Ldap()
    {
        var result = Out("muted");
        var p = Ui.Col(10,
            Cols(3, Txt("ldap.server", "s.dc", hint: "dc01.corp.local"), Txt("ldap.base_dn", "s.base", hint: "DC=corp,DC=local", mono: true), Num("ldap.port", "s.port"),
                 Sel("ldap.auth", "s.ldap_auth", ("kerberos", T("s.auth_kerberos")), ("simple", T("s.auth_simple"))), Txt("ldap.user", "s.bind", hint: @"CORP\svc-admiral"),
                 Secret("ldap.password", "s.bind_pw"), Txt("ldap.search_filter", "s.filter", mono: true)),
            Wrap(Chk("ldap.use_ssl", "s.ldaps"), Chk("ldap.verify_cert", "s.verify"), Chk("ldap.ntlm_fallback", "s.ntlm_fb")),
            Txt("ldap.ca_file", "s.ca", hint: @"C:\certs\corp-root.pem"),
            Act("s.test", async () =>
            {
                Say(result, T("s.testing"), "muted");
                var body = Collect();                       // the unsaved values, without saving them
                try
                {
                    Say(result, "✓ " + await Task.Run(() => Service.TestSettings(body)), "st-ok");
                }
                catch (Exception exc) when (exc is not OutOfMemoryException)
                {
                    Say(result, "✕ " + MainWindow.ErrorText(exc), "st-bad");
                }
            }, "ping", always: true),
            result, Hint("s.ad_hint"), Scope(false), Scope(true));
        NtlmOnlyWithKerberos("ldap.auth", "ldap.ntlm_fallback");
        if (_cfg.S("mode") == "demo") p.Opacity = 0.55;
        return p;
    }

    /// <summary>The OUs the computers (or the users) are read from (empty: the whole base DN); chosen in the AD browser.</summary>
    private Control Scope(bool users)
    {
        List<AdScope> Now() => users ? _userScopes : _scopes;
        void Set(List<AdScope> l)
        {
            if (users) _userScopes = l;
            else _scopes = l;
            Draw();
        }
        var list = new StackPanel { Spacing = 2 };
        void Draw()
        {
            list.Children.Clear();
            foreach (var s in Now())
                list.Children.Add(Ui.Row(6, Ui.Icon("ou"), new SelectableTextBlock { Text = s.Dn }.Cls("mono"), Ui.Text(s.Subtree ? $"({T("ad.below")})" : "", "faint")));
            if (Now().Count == 0) list.Children.Add(Ui.Text(T("s.scope_all"), "faint"));
        }
        Draw();
        var pick = Ui.Btn(T("s.scope_pick"), () => _ = _main.OuPickerDialog(Now(), Set, users), "ou");
        var clear = Ui.Btn(T("s.scope_clear"), () => Set([]));
        pick.IsEnabled = clear.IsEnabled = _editable;
        var head = Ui.Heading(T(users ? "s.scope_users" : "s.scope"));
        head.Margin = new Thickness(0, 0, 0, 2);
        // its own part of the AD settings, below the connection and its test
        return new Border
        {
            BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(0, 12, 0, 0), Margin = new Thickness(0, 6, 0, 0),
            Child = Ui.Col(6, head, list, Ui.Row(8, pick, clear), Hint(users ? "s.scope_hint_users" : "s.scope_hint")),
        }.Res(Border.BorderBrushProperty, "BorderSoft");
    }

    /// <summary>The mail server scheduled reports go through, and a test mail.</summary>
    private StackPanel Mail()
    {
        var result = Out("muted");
        var to = new TextBox { PlaceholderText = "admin@contoso.local", Width = 260, IsEnabled = _editable };
        return Ui.Col(10,
            Cols(2, Txt("mail.host", "s.mail_host", hint: "smtp.contoso.local"), Num("mail.port", "s.mail_port"),
                 Sel("mail.security", "s.mail_security", ("starttls", T("s.mail_starttls")), ("none", T("s.mail_none"))), Txt("mail.from", "s.mail_from", hint: "admiral@contoso.local"),
                 Txt("mail.user", "s.mail_user"), Secret("mail.password", "s.mail_pw")),
            Hint("s.mail_hint"),
            Ui.Row(8, to, Act("s.mail_test", async () =>
            {
                Say(result, T("s.mail_testing"), "muted");
                try
                {
                    await StoreAsync();
                    var address = to.Text ?? "";
                    var r = J.Obj(await Task.Run(() => Service.TestMail(address)));
                    Say(result, r.S("message"), r.Truthy("ok") ? "st-ok" : "st-bad");
                }
                catch (Exception exc) when (exc is ConfigError or ArgumentException)
                {
                    Say(result, exc.Message, "st-bad");
                }
            }, "message")),
            result);
    }

    private StackPanel Proxy()
    {
        var result = Out("muted");
        var pac = Chk("proxy.allow_untrusted_pac", "s.proxy_untrusted_pac");
        // trusting a PAC file from the network hands the proxy password to whoever answers that request: an explicit yes
        pac.IsCheckedChanged += async (_, _) =>
        {
            if (pac.IsChecked != true) return;
            if (!await _main.Confirm(T("s.proxy_untrusted_pac_warn"), safe: true, T("s.proxy_untrusted_pac_title"), T("s.proxy_untrusted_pac_yes"))) pac.IsChecked = false;
        };
        return Ui.Col(10,
            Cols(2, Txt("proxy.url", "s.proxy_url", hint: "http://proxy.corp.local:8080"), Txt("proxy.pac", "s.proxy_pac", hint: @"C:\wpad.dat / http://wpad/wpad.dat / auto"),
                 Txt("proxy.user", "s.proxy_user"), Secret("proxy.password", "s.proxy_pw")),
            Hint("s.proxy_hint"), pac,
            Act("s.proxy_test", async () =>
            {
                Say(result, T("s.proxy_testing"), "muted");
                try
                {
                    await StoreAsync();
                    var r = J.Obj(await Task.Run(Service.TestProxy));
                    Say(result, r.S("message"), r.Truthy("ok") ? "st-ok" : "st-bad");
                }
                catch
                {
                    Say(result, "");
                    throw;
                }
            }, "ping"), result);
    }

    // ------------------------------------------------------------------ inventory
    private StackPanel WinRm()
    {
        var p = Ui.Col(10,
            Cols(2, Txt("winrm.user", "s.winrm_user", hint: @"CORP\svc-admiral"), Secret("winrm.password", "s.bind_pw"),
                 Sel("winrm.transport", "s.auth", ("kerberos", T("s.auth_kerberos")), ("ntlm", "NTLM"), ("credssp", "CredSSP"), ("basic", "Basic")), Num("winrm.workers", "s.parallel")),
            Wrap(Chk("winrm.use_https", "s.https"), Chk("winrm.verify_cert", "s.verify"), Chk("winrm.ntlm_fallback", "s.ntlm_fb")), Hint("s.auth_hint"));
        NtlmOnlyWithKerberos("winrm.transport", "winrm.ntlm_fallback");
        return p;
    }

    /// <summary>The advised NTFS permissions of a drop folder every computer writes into (ADmiral refuses an unsafe one).</summary>
    private static Control ShareAcl() => Ui.Callout(T("s.acl_title") + "\n" + string.Join('\n', T("s.acl_items").Split('\n').Select(x => "•  " + x)));

    /// <summary>The outcome of an import; new data is shown everywhere at once.</summary>
    private async Task ShowImport(TextBlock result, JsonObject r, string text, string none)
    {
        if (r.S("error").Length > 0) Say(result, r.S("error"), "st-bad");
        else Say(result, r.Truthy("configured") ? text : T(none));
        if (r.Truthy("imported")) await _main.Reload();
    }

    private StackPanel OfflineFiles()
    {
        var result = Out();
        return Ui.Col(10, Txt("filecollect.inbox", "s.off_inbox", hint: @"\\server\admiral-inbox", mono: true), Hint("s.off_hint"), ShareAcl(),
            Chk("filecollect.offline_allow_users", "s.off_users"), Hint("s.off_users_hint"), result,
            Wrap(Act("s.off_run", async () =>
                {
                    await StoreAsync();
                    var r = await Task.Run(Service.ImportOffline);
                    await ShowImport(result, J.Obj(r), T("s.off_result", ("imported", r.Imported), ("found", r.Found), ("unknown", r.Unknown.Count), ("failed", r.Failed.Count)), "s.off_none");
                }),
                Act("s.off_script", () => _main.SaveText(Offline.ScriptName, Offline.RenderScript()), always: true)));
    }

    private StackPanel LoginTracking()
    {
        var result = Out();
        return Ui.Col(10, Chk("logins.enabled", "s.lg_enabled"),
            Cols(2, Txt("logins.path", "s.lg_path", hint: @"\\server\logins$", mono: true), Num("logins.interval_minutes", "s.lg_interval"), Num("logins.retention_days", "s.lg_retention")),
            Hint("s.lg_hint"), ShareAcl(), result,
            Wrap(Act("s.lg_run", async () =>
                {
                    await StoreAsync();
                    var r = await Task.Run(Service.ImportLogins);
                    await ShowImport(result, J.Obj(r), T("s.lg_result", ("imported", r.Imported), ("found", r.Found), ("unknown", r.Unknown), ("failed", r.Failed)), "s.lg_none");
                }),
                Act("s.lg_script", async () =>
                {
                    await StoreAsync();
                    var s = await Task.Run(Service.LoginsScript);
                    await _main.SaveText(s["filename"], s["content"]);
                })));
    }

    private StackPanel RetryService()
    {
        var status = Ui.Row(0);
        var buttons = Wrap();
        TextBox account = new() { PlaceholderText = @"CORP\svc-admiral" }, password = new() { PasswordChar = '●', PlaceholderText = T("s.pw_none") };
        var install = Cols(2, Ui.Field(T("s.svc_account"), account), Ui.Field(T("s.svc_pw"), password));
        install.IsVisible = false;
        void Draw(RetryServiceStatus st)
        {
            status.Children.Clear();
            buttons.Children.Clear();
            install.IsVisible = st.Supported && !st.Installed && _editable;
            if (!st.Supported)
            {
                status.Children.Add(Ui.Text(T("s.svc_unsupported"), "faint"));
                return;
            }
            var state = Ui.Text(T(!st.Installed ? "s.svc_none" : st.Running ? "s.svc_running" : "s.svc_stopped"), !st.Installed ? "faint" : st.Running ? "st-ok" : "st-warn");
            state.FontWeight = FontWeight.Bold;
            status.Children.AddRange([Ui.Text(T("s.svc_state") + ": "), state, Ui.Text(st.Installed && st.Account.Length > 0 ? " · " + st.Account : "")]);
            Button B(string label, string action, bool primary = false, bool enabled = true)
            {
                var b = Act(label, () => Call(action), primary: primary);
                b.IsEnabled &= enabled;
                return b;
            }
            // install and delete are always there (the one that does not apply is greyed out)
            buttons.Children.Add(B("s.svc_install", "install", !st.Installed, !st.Installed));
            if (st.Installed) buttons.Children.Add(st.Enabled ? B("s.svc_off", "disable") : B("s.svc_on", "enable", primary: true));
            buttons.Children.Add(B("s.svc_delete", "delete", enabled: st.Installed));
        }
        async Task Call(string action)
        {
            if (action == "delete" && !await _main.Confirm(T("s.svc_confirm_delete"))) return;
            string user = action == "install" ? (account.Text ?? "").Trim() : "", pw = action == "install" ? password.Text ?? "" : "";
            var st = await Task.Run(() => Service.RetryServiceAction(action, user, pw));
            if (action == "install") account.Text = password.Text = "";
            Draw(st);
        }
        _ = _main.Guard(async () => Draw(await Task.Run(() => Service.RetryServiceAction())));
        return Ui.Col(10, Cols(2, Num("retry.interval_minutes", "s.retry_interval")), Wrap(Chk("retry.offline", "s.retry_offline"), Chk("retry.failed", "s.retry_failed")),
                      Hint("s.retry_hint"), status, install, buttons);
    }

    // ------------------------------------------------------------------ security, packages
    private StackPanel Vulns() => Ui.Col(10, Chk("vulns.enabled", "s.vuln_enabled"), Cols(2, Num("vulns.refresh_days", "s.vuln_days"), Secret("vulns.api_key", "s.vuln_key")), Hint("s.vuln_hint"),
        StartAfterSave("s.vuln_run", "vulns"));

    private Button StartAfterSave(string label, string job)
    {
        var b = Act(label, async () =>
        {
            await StoreAsync();                              // e.g. the proxy just typed in
            await _main.StartJob(job);
        });
        b.HorizontalAlignment = HorizontalAlignment.Left;
        return b;
    }

    private StackPanel SecurityUpdates()
    {
        var status = Out();
        _refreshUpdates = () => _ = _main.Guard(async () =>
        {
            var u = J.Obj(await Task.Run(Service.UpdatesStatus));
            if (u.S("error").Length > 0) Say(status, u.S("error"), "st-bad");
            else Say(status, u.S("fetched_at").Length == 0 ? T("s.upd_never") : T("s.upd_ok", ("when", Fmt.Date(u.S("fetched_at"))), ("n", u.S("builds")), ("months", u.S("months"))));
        });
        _refreshUpdates();
        return Ui.Col(10, Chk("updates.enabled", "s.upd_enabled"), Cols(2, Num("updates.refresh_hours", "s.upd_hours"), Num("updates.grace_days", "s.upd_grace")), Hint("s.upd_hint"), status,
                      StartAfterSave("s.upd_run", "updates"));
    }

    private StackPanel Packages()
    {
        var choco = Chk("packages.choco_enabled", "s.pk_choco_enabled");
        var opts = Ui.Col(10, Num("packages.choco_check_hours", "s.pk_choco_hours"), Hint("s.pk_choco_hint"));
        opts.IsVisible = choco.IsChecked == true;
        choco.IsCheckedChanged += (_, _) => opts.IsVisible = choco.IsChecked == true;
        return Ui.Col(10, Txt("packages.folder", "s.pk_folder", hint: @"D:\ADmiral\packages", mono: true), Hint("s.pk_hint"), choco, Hint("s.pk_choco_enabled_hint"), opts);
    }

    // ------------------------------------------------------------------ troubleshooting
    private static TextBox LogBox(double height) =>
        new TextBox { IsReadOnly = true, AcceptsReturn = true, IsVisible = false, Height = height, VerticalContentAlignment = VerticalAlignment.Top, TextWrapping = TextWrapping.NoWrap }.Cls("mono");

    private StackPanel Diagnostics()
    {
        var text = LogBox(220);
        var info = Out("muted");
        async Task Load()
        {
            var r = J.Obj(await Task.Run(Service.Diagnostics));
            text.Text = r.S("text");
            text.IsVisible = true;
            info.Text = r.Truthy("records") ? $"{r.S("records")} {T("s.diag_records")}" : T("s.diag_none");
        }
        return Ui.Col(10, Hint("s.diag_hint"), Wrap(Act("s.diag_show", Load, always: true), Act("s.diag_copy", async () =>
            {
                if (string.IsNullOrEmpty(text.Text)) await Load();
                await _main.SetClipboard(text.Text ?? "");
                info.Text = T("s.diag_copied");
            }, always: true), Act("s.diag_clear", async () =>
            {
                await Task.Run(Service.ClearDiagnostics);
                text.Text = "";
                text.IsVisible = false;
                info.Text = T("s.diag_cleared");
            }, always: true), info), text);
    }

    private StackPanel Logs()
    {
        var file = new ComboBox { ItemsSource = Diag.LogFiles.ToList(), SelectedIndex = 0, Width = 200 }.Tip(T("s.logs_file"));
        var text = LogBox(290);
        TextBlock info = Out("muted"), packInfo = Out("muted");
        var pack = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        async Task Load()
        {
            var name = (string)file.SelectedItem!;
            var r = await Task.Run(() => Service.ReadLog(name));
            text.Text = r.Exists ? r.Text : "";
            text.IsVisible = true;
            info.Text = !r.Exists ? T("s.logs_none") : $"{r.Size / 1024.0:0} KB" + (r.Truncated ? " · " + T("s.logs_tail") : "");
            text.CaretIndex = text.Text.Length;                         // the newest lines are at the end
        }
        file.SelectionChanged += (_, _) => _ = _main.Guard(Load);
        return Ui.Col(10, Hint("s.logs_hint"), Chk("debug_log", "s.logs_debug"),
            Wrap(file, Act("s.logs_show", Load, always: true), Act("s.diag_copy", async () =>
                {
                    if (string.IsNullOrEmpty(text.Text)) await Load();
                    await _main.SetClipboard(text.Text ?? "");
                    info.Text = T("s.diag_copied");
                }, always: true),
                Act("s.logs_open", () => _main.OpenFolder(DesktopLogic.LogsFolder(Diag.InstalledFolder, _home, null)), always: true), info),
            text, Hint("s.lp_hint"),
            Wrap(Act("s.lp_make", async () =>
            {
                packInfo.Text = T("s.lp_working");
                try
                {
                    var r = await Task.Run(Service.BuildLogPackage);
                    packInfo.Text = T("s.lp_done", ("n", r.Files.Count));
                    pack.Content = PackageResult(r);
                }
                catch
                {
                    packInfo.Text = "";
                    throw;
                }
            }, always: true), packInfo), pack);
    }

    private StackPanel PackageResult(LogPackage r)
    {
        var counts = string.Join(", ", r.Counts.Select(kv => $"{kv.Value} {T("s.lp_kind_" + kv.Key)}"));
        var url = $"{r.IssueUrl}?title={Uri.EscapeDataString("Log package " + r.Id)}&body={Uri.EscapeDataString(T("s.lp_issue_body", ("id", r.Id), ("version", Diag.Version)))}";
        var head = Ui.Text(T("s.lp_id") + ":");
        head.FontWeight = FontWeight.Bold;
        TextBlock Line(string s) => Ui.Text(s, "faint", wrap: TextWrapping.Wrap);
        return Ui.Col(6, Wrap(head, Ui.Text(r.Id, "mono"), Act("s.diag_copy", async () =>
            {
                await _main.SetClipboard(r.Id);
                _main.Toast(T("s.diag_copied"));
            }, always: true)),
            Line($"{T("s.lp_folder")}: {r.Folder}"), Line($"{T("s.lp_replaced")}: {(counts.Length > 0 ? counts : T("s.lp_nothing"))}"), Line(T("s.lp_steps")),
            Wrap(Act("s.lp_open", async () =>
                {
                    var zip = await Task.Run(() => DesktopLogic.LogPackageZip(Diag.InstalledFolder, _home, r.Id));
                    if (await _main.SaveFile(r.Id + ".zip", zip) is { } path) _main.Toast(T("s.lp_saved", ("path", path)));
                }, always: true),
                Ui.Btn(T("s.lp_issue"), () => _main.OpenUrl(url), primary: true)));
    }

    // ------------------------------------------------------------------ ADmiral's own updates (signed manifest)
    private StackPanel ProgramUpdate()
    {
        TextBlock status = Out(), last = Out("muted");
        Button? install = null, rollback = null;
        void Draw(JsonObject u)
        {
            last.Text = T("s.au_last", ("when", u.S("checked") is { Length: > 0 } at ? Fmt.Date(at) : T("s.au_last_never")));
            bool available = u.Truthy("available"), can = u.Truthy("can_install");
            if (u.S("error").Length > 0) Say(status, u.S("error"), "st-bad");
            else if (u.S("checked").Length == 0) Say(status, T("s.au_never", ("v", u.S("current"))));
            else if (!available) Say(status, T("s.au_ok", ("v", u.S("current"))));
            else Say(status, T("s.au_new", ("v", u.S("latest")), ("cur", u.S("current"))) + (u.S("notes") is { Length: > 0 } n ? " – " + n : "") + (can ? "" : $" ({T("s.au_cannot")})"), "st-warn");
            install!.IsVisible = available && can;
            install.Content = T("s.au_install", ("v", u.S("latest")));
            rollback!.IsVisible = u.S("previous").Length > 0 && can;
            rollback.Content = T("s.au_rollback", ("v", u.S("previous")));
        }
        async Task Install(bool back)
        {
            var u = J.Obj(await Task.Run(Service.AppUpdateState));
            if (!await _main.Confirm(T(back ? "s.au_confirm_rb" : "s.au_confirm", ("v", u.S(back ? "previous" : "latest"))))) return;
            Say(status, T("s.au_downloading"));
            try
            {
                var r = J.Obj(await Task.Run(() => Service.AppUpdateInstall(back)));
                Say(status, T("s.au_installing", ("v", r.S("version"))));
            }
            catch
            {
                Draw(u);
                throw;
            }
        }
        install = Act("s.au_install", () => Install(false), primary: true);
        rollback = Act("s.au_rollback", () => Install(true));
        install.IsVisible = rollback.IsVisible = false;
        _ = _main.Guard(async () => Draw(J.Obj(await Task.Run(Service.AppUpdateState))));
        return Ui.Col(10, Wrap(Chk("appupdate.enabled", "s.au_enabled"), Chk("appupdate.use_proxy", "s.au_proxy")), Hint("s.au_hint"), status,
            Wrap(Act("s.au_check", async () =>
            {
                await StoreAsync();
                Say(status, T("s.au_checking"));
                Draw(J.Obj(await Task.Run(Service.AppUpdateCheck)));
            }), last, install, rollback));
    }
}
