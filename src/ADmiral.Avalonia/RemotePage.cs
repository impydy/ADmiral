using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Remote assistance: find a user, see where and when they logged on, offer help with one click; or type a computer name.
internal sealed partial class MainWindow
{
    private JsonObject? _raUser;

    private void Assist(string name) => _ = Guard(async () =>
    {
        if (name.Length == 0) return;
        await Task.Run(() => Service.RemoteAssist(name));
        Toast(T("ra.started", ("name", name)));
    });

    private DockPanel RemotePage()
    {
        var byName = State.Store.Get("ra_byname", false);
        var body = Host();
        List<JsonObject> users = [];
        Col<JsonObject> Connect(string field) => new("", _ => "", r =>
        {
            var b = Ui.Btn(T("ra.connect"), () => Assist(r.S(field)), "ra");
            b.Padding = new Thickness(6, 0);
            b.IsEnabled = r.S(field).Length > 0;
            return b;
        });
        Control Online(string guid, string name) => State.ByGuid.GetValueOrDefault(guid) is { } c ? Ui.Row(6, Ui.OnlineDot(c.Online), Ui.Text(name)) : Ui.Row(6, Ui.OnlineDot(null), Ui.Text(name));

        TextBox? search = null;
        void Draw()
        {
            if (byName) body.Content = Ui.Empty(T("ra.hint_host"));
            else if (_raUser is { } u) body.Content = UserView(u);
            else if (_filters.GetValueOrDefault("ra", "").Trim().Length == 0) body.Content = Ui.Empty(T("ra.hint"));
            else
            {
                var rows = users.Where(x => Passes("ra", x.S("name"), x.S("display_name"), x.S("domain"), x.S("mail"), x.S("department"))).Take(50).ToList();
                var table = new Table<JsonObject>(
                [
                    new(T("ra.col.u"), UserLabel, x => Ui.Row(6, Ui.Icon("user"), Ui.Text(UserLabel(x)))), new(T("ra.col.acc"), UserAccount), new(T("ra.col.dep"), x => x.S("department")),
                    new(T("ra.col.last"), x => Fmt.Date(x.S("last_logon")), Key: x => x.S("last_logon")), new(T("ra.col.comp"), x => x.S("last_computer")),
                ]) { Click = x => _ = LoadPage(() => J.Obj(Service.User(x.S("key"))), data => { _raUser = data; Draw(); }) };
                table.Show(rows);
                body.Content = rows.Count > 0 ? table.View : Ui.Empty(T("ra.no_user"));
            }
        }
        DockPanel UserView(JsonObject u)
        {
            var comps = u.Kids("computer_list").Where(c => c.S("name").Length > 0).ToList();
            var events = u.Kids("events").Where(e => e.S("computer").Length > 0).Take(300).ToList();
            var name = Ui.Text(UserLabel(u));
            name.FontWeight = Avalonia.Media.FontWeight.Bold;
            var head = Ui.Row(10, Ui.Icon("user"), name, Ui.Text(UserAccount(u) + (u.Truthy("mail") ? " · " + u.S("mail") : ""), "faint"), Ui.Btn(T("ra.other_user"), () =>
            {
                _raUser = null;
                Draw();
                search?.Focus();
            }));
            var list = new Table<JsonObject>(
            [
                Connect("name"), new(T("t.computer"), c => c.S("name"), c => Online(c.S("guid"), c.S("name"))), new(T("t.last"), c => Fmt.Date(c.S("last")), Key: c => c.S("last")),
                new(T("t.first"), c => Fmt.Date(c.S("first")), Key: c => c.S("first")), new(T("t.logons"), c => c.S("count"), Num: true), new(T("t.logon_type"), c => string.Join(", ", c.Texts("types").Select(t => T("lt." + t)))),
            ]);
            list.View.MaxHeight = Math.Max(120, Bounds.Height * 0.3);
            list.Show(comps);
            var logons = new Table<JsonObject>(
            [
                Connect("computer"), new(T("t.time"), e => Fmt.Date(e.S("time")), Key: e => e.S("time")), new(T("t.computer"), e => e.S("computer"), e => Online(e.S("guid"), e.S("computer"))),
                new(T("t.event"), ComputerWindow.LogonEvent), new(T("t.logon_type"), ComputerWindow.LogonType), new(T("t.source_ip"), e => e.S("ip")),
            ]);
            logons.Show(events);
            return new DockPanel
            {
                Children =
                {
                    Ui.Col(0, head, Ui.Heading($"{T("ra.computers")} ({comps.Count})"), comps.Count > 0 ? list.View : Ui.Empty(T("ra.no_history")), Ui.Heading($"{T("ra.logons")} ({events.Count})")).Docked(Dock.Top),
                    events.Count > 0 ? logons.View : new Panel(),
                },
            };
        }

        search = FilterBox("ra", T("ra.search_user"), () => { _raUser = null; Draw(); }, 320);
        var host = new AutoCompleteBox
        {
            ItemsSource = State.Computers.Select(c => c.Name).ToList(), FilterMode = AutoCompleteFilterMode.Contains, MinimumPrefixLength = 1, PlaceholderText = T("ra.host_ph"), Width = 260,
        };
        host.KeyDown += (_, e) => { if (e.Key == Avalonia.Input.Key.Enter && !host.IsDropDownOpen) Assist((host.Text ?? "").Trim()); };
        var hostBox = Ui.Row(8, host, Ui.Btn(T("ra.connect"), () => Assist((host.Text ?? "").Trim()), "ra", primary: true));
        void Mode()
        {
            search.IsVisible = !byName;
            hostBox.IsVisible = byName;
            Draw();
            FocusSoon(byName ? host : search);
        }
        var bar = Ui.Row(12, Ui.Check(T("ra.by_name"), byName, on =>
        {
            byName = on;
            State.Store.Set("ra_byname", on);
            Mode();
        }), search, hostBox);
        bar.HorizontalAlignment = HorizontalAlignment.Left;
        bar.Margin = new Thickness(0, 0, 0, 8);
        Mode();
        _ = LoadPage(() => J.List(Service.Users()), list => { users = list; Draw(); });
        return Page(Ui.PageHead("ra", T("nav.remote"), T("ra.sub")), Page(bar, body));
    }
}
