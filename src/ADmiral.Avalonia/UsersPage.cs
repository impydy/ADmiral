using System.Text.Json.Nodes;
using Avalonia.Controls;
using Avalonia.Input;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Users: the people seen in the computers' logon history, with their Active Directory data and the computers they used.
internal sealed partial class MainWindow
{
    private Table<JsonObject>? _users;

    internal static string UserLabel(JsonObject u) => u.S("display_name") is { Length: > 0 } d ? d : u.S("name");
    internal static string UserAccount(JsonObject u) => u.S("domain") is { Length: > 0 } d ? $"{d}\\{u.S("name")}" : u.S("name");
    internal static (string Class, string Text) AdState(JsonObject u) =>
        !u.Truthy("in_ad") ? ("faint", T("u.not_in_ad")) : u.Bool("enabled") == false ? ("st-bad", T("v.disabled")) : ("st-ok", T("v.enabled"));

    private DockPanel UsersPage()
    {
        var host = Host();
        List<JsonObject> all = [];
        var picked = _users?.Selection.Select(u => u.S("key")).ToHashSet() ?? [];
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("ucol." + id), text, cell, Id: id);
        var table = _users = new Table<JsonObject>(
        [
            C("name", UserLabel, u => Ui.Row(6, Ui.Icon("user"), Ui.Text(UserLabel(u)))), C("account", UserAccount), C("department", u => u.S("department")),
            C("title", u => u.S("title")), C("mail", u => u.S("mail")),
            C("computers", u => u.S("computers")) with { Num = true }, C("logons", u => u.S("logons")) with { Num = true },
            C("last_logon", u => Fmt.Date(u.S("last_logon"))) with { Key = u => u.S("last_logon") }, C("last_computer", u => u.S("last_computer")),
            C("ad_state", u => AdState(u).Text, u => Ui.Text(AdState(u).Text, AdState(u).Class)),
        ], StoredSort("usort", "name")) { Open = u => OpenUser(u.S("key")), Sorted = s => State.Store.Set("usort", s) };
        table.View.KeyDown += (_, e) =>
        {
            if (e.Key != Key.Delete || table.Selection.Count == 0) return;
            e.Handled = true;
            _ = RemoveUsers(table.Selection);
        };
        void Draw()
        {
            var rows = all.Where(u => Passes("users", u.S("name"), u.S("display_name"), u.S("domain"), u.S("department"), u.S("title"), u.S("mail"), u.S("last_computer"))).ToList();
            table.Show(rows, picked.Count > 0 ? u => picked.Contains(u.S("key")) : null);
            picked = [];
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T("u.empty"));
            PageStatus(T("sb.users", ("n", rows.Count)));
        }
        Task Load() => LoadPage(() => J.List(Service.Users()), list => { all = list; Draw(); });
        PageStatus(T("u.loading"));
        _ = Load();
        return Page(Ui.PageHead("users", T("tree.users"), T("u.sub"),
            Ui.Btn(T("u.refresh"), () => _ = Guard(async () =>
            {
                Toast(T("u.refreshed", ("n", await Task.Run(() => Service.SyncUsers(force: true)))));
                await Load();
            }), "sync"),
            Ui.Btn(T("u.import"), () => _ = AdBrowserDialog(users: true), "sync"),
            Ui.Btn(T("tb.details"), () => { if (table.Selection.Count > 0) OpenUser(table.Selection[0].S("key")); }, "details"),
            Ui.Btn(T("u.remove"), () => _ = RemoveUsers(table.Selection), "block"),
            FilterBox("users", T("page.filter"), Draw, 200)), host);
    }

    private void OpenUser(string key) => OpenWindow(new UserWindow(this, [.. (_users?.Shown ?? []).Select(u => u.S("key"))], key));

    /// <summary>Take users off the list (their stored logons are deleted; a later logon lists them again).</summary>
    public async Task<bool> RemoveUsers(IReadOnlyList<JsonObject> users)
    {
        if (users.Count == 0)
        {
            Toast(T("u.remove_none"), bad: true);
            return false;
        }
        var text = users.Count == 1 ? T("u.remove_confirm_one", ("name", $"{UserLabel(users[0])} ({UserAccount(users[0])})")) : T("u.remove_confirm", ("n", users.Count));
        if (!await Confirm(text, safe: true, yesText: T("u.remove"))) return false;
        return await Guard(async () =>
        {
            Toast(T("u.removed", ("n", await Task.Run(() => Service.RemoveUsers([.. users.Select(u => u.S("key"))])))));
            if (State.Section == "users") RenderPage();
        });
    }
}

/// <summary>Everything known about one user.</summary>
internal sealed class UserWindow : DetailWindow
{
    private static string _lastCat = "general";
    private JsonObject? _u;

    public UserWindow(MainWindow main, List<string> list, string key) : base(main, list, key, _lastCat)
    {
        AddSteps("u.prev", "u.next");
        AddSep();
        AddTool("copy", "copy", "tb.copy", b => _ = Main.Guard(() => Main.CopyText(MainWindow.UserAccount(_u!), 1)));
        AddTool("remove", "block", "u.remove", async void (_) => { if (await Main.RemoveUsers([_u!])) Layer?.Close(); });
        AddTool("close", "back", "cw.close", _ => Layer?.Close(), needsData: false);
    }

    protected override bool Loaded => _u is not null;
    protected override void Forget() => _u = null;
    protected override void CatChosen(string id) => _lastCat = id;

    public override async Task LoadAsync()
    {
        var key = Key;
        JsonObject? data = null;
        await Main.Guard(async () => data = await Task.Run(() => J.Obj(Main.Service.User(key))));
        if (data is null || key != Key) return;
        var u = _u = data;
        DrawTitle("u.title", "name", MainWindow.UserLabel(u));
        DrawCats([
            ("general", "user", T("u.cat.general"), -1, false), ("computers", "computers", T("u.cat.computers"), u.Kids("computer_list").Count, false),
            ("logons", "log", T("u.cat.logons"), u.Kids("events").Count, false), ("ad_groups", "group", T("u.cat.ad_groups"), u["ad"].Texts("member_of").Count, false),
        ]);
        var (cls, label) = MainWindow.AdState(u);
        DrawHead("user", false, Ui.Text(MainWindow.UserLabel(u), size: 15), Ui.Text(MainWindow.UserAccount(u), "faint"), Ui.Text(label, cls));
        Message.Content = u.Truthy("in_ad") ? null : Ui.Callout(T("u.no_ad"));
        Status.Text = u.Truthy("last_logon") ? $"{T("u.last_seen")}: {Fmt.Date(u.S("last_logon"))} – {u.S("last_computer")}" : "";
        DrawContent();
    }

    private static string Types(JsonObject c) => string.Join(", ", c.Texts("types").Select(t => T("lt." + t)));

    private TextBlock Computer(string guid, string name) => Ui.Link(name, () =>
    {
        Layer?.Close();
        Main.OpenComputer(guid);
    });

    protected override void DrawContent()
    {
        if (_u is not { } u) return;
        NewPage();
        if (Cat == "general")
        {
            Content.Content = General(u);
            return;
        }
        var len = Cat == "logons" ? ComputerWindow.SessionLengths(u.Kids("events")) : [];
        Content.Content = new Border
        {
            Padding = new Avalonia.Thickness(12, 8, 12, 12),
            Child = Cat switch
            {
                "computers" => List(u.Kids("computer_list"), true, new("t.computer", c => c.S("name"), c => Computer(c.S("guid"), c.S("name"))), new("t.logons", c => c.S("count"), Num: true),
                    new("t.first", c => Fmt.Date(c.S("first")), Key: c => c.S("first")), new("t.last", c => Fmt.Date(c.S("last")), Key: c => c.S("last")), new("t.logon_type", Types)),
                "logons" => List(u.Kids("events"), true, new("t.time", e => Fmt.Date(e.S("time")), Key: e => e.S("time")), new("t.computer", e => e.S("computer"), e => Computer(e.S("guid"), e.S("computer"))),
                    new("t.event", ComputerWindow.LogonEvent), new("t.logon_type", ComputerWindow.LogonType), new("t.session", e => len.TryGetValue(e, out var s) ? Fmt.Uptime(s) : ""), F("t.source_ip", "ip")),
                _ => List(u["ad"].Texts("member_of"), true, new("t.group", ComputerWindow.GroupName), new("t.dn", g => g)),
            },
        };
    }

    private static ScrollViewer General(JsonObject u)
    {
        var ad = u["ad"];
        StackPanel left = new(), right = new();
        var at = left;
        void Head(string key) => at.Children.Add(Section(key));
        void Put(string id, string value, string cls = "", bool mono = false, bool wrap = false) => at.Children.Add(Field(T("u.f." + id), value, cls, mono, wrap));
        void Ad(string id, bool wrap = false) => Put(id, ad.S(id), wrap: wrap);
        Head("u.sec.person");
        Ad("display_name"); Ad("given_name"); Ad("surname"); Put("account", MainWindow.UserAccount(u), mono: true); Ad("upn"); Ad("mail"); Ad("phone"); Ad("mobile");
        Head("u.sec.org");
        Ad("title"); Ad("department"); Ad("company"); Ad("office"); Ad("manager"); Ad("description", wrap: true);
        at = right;
        Head("u.sec.account");
        var (cls, label) = MainWindow.AdState(u);
        Put("state", label, cls);
        Put("ad_logon", Fmt.Date(ad.S("last_logon"))); Put("created", Fmt.Date(ad.S("created"))); Put("pwd_set", Fmt.Date(ad.S("password_set")));
        Put("ou", string.Join('/', ad.S("ou").Split('/').Skip(1)) is { Length: > 0 } ou ? ou : ad.S("ou")); Put("dn", ad.S("dn"), mono: true); Put("synced", Fmt.Date(ad.S("synced_at")));
        Head("u.sec.usage");
        Put("computers", u.S("computers")); Put("logons", u.S("logons")); Put("last_logon", Fmt.Date(u.S("last_logon"))); Put("last_computer", u.S("last_computer"));
        Put("types", string.Join(", ", u.Kids("computer_list").SelectMany(c => c.Texts("types")).Distinct().OrderBy(t => t, StringComparer.Ordinal).Select(t => T("lt." + t))));
        return Form(left, right);
    }
}
