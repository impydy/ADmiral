using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>What is being written on the Messages page: it survives a redraw, not leaving the page.</summary>
internal sealed class MessageForm
{
    public HashSet<string> Computers { get; } = [];
    public HashSet<string> Fleets { get; } = [];
    public HashSet<string> Ous { get; } = [];
    public string Tab { get; set; } = "pc";
    public string Text { get; set; } = "";
    public string Seconds { get; set; } = "300";
    public JsonObject? Last { get; init; }
    public long? Open { get; set; }
}

// Messages for the users logged on to the chosen computers (one by one, from collections, from OUs), and their history.
internal sealed partial class MainWindow
{
    private MessageForm _msg = new();
    private Action? _sendMessage;

    private List<CheckRow> FleetRows() => [.. State.Fleets.Select(f => new CheckRow(f.S("id"), f.S("name"), f.S("count"), f.S("kind") == "dynamic" ? "coll_dyn" : "coll_stat"))];
    private HashSet<string> FleetMembers(HashSet<string> fleets) => [.. State.Fleets.Where(f => fleets.Contains(f.S("id"))).SelectMany(f => f.Texts("guids"))];
    private List<Comp> ByName() => [.. State.Computers.OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase)];
    private static CheckRow ComputerRow(Comp c) => new(c.Guid, c.Name, c.Online == true ? "" : T("v.offline"));

    private DockPanel MessagePage()
    {
        var m = _msg;
        var comps = ByName();
        HashSet<string> Covered() => [.. FleetMembers(m.Fleets), .. comps.Where(c => m.Ous.Contains(c.Ou)).Select(c => c.Guid)];
        var text = Ui.Area(m.Text, 3, T("ch.msg_ph"), 500);
        text.TextChanged += (_, _) => m.Text = text.Text ?? "";
        var secs = new TextBox { Text = m.Seconds, Width = 90 };
        secs.TextChanged += (_, _) => m.Seconds = secs.Text ?? "";

        var count = Ui.Text("", "faint");
        void Count()
        {
            var n = m.Computers.Union(Covered()).Count();
            count.Text = T("dp.selected", ("n", n));
            PageStatus(count.Text);
        }
        static void Put(HashSet<string> set, string id, bool on)
        {
            if (on) set.Add(id);
            else set.Remove(id);
        }
        var covered = Covered();
        var pcs = new CheckList(g => (m.Computers.Contains(g) || covered.Contains(g), covered.Contains(g)), (g, on) => { Put(m.Computers, g, on); Count(); }, 260);
        var fleets = new CheckList(f => (m.Fleets.Contains(f), false), (f, on) => { Put(m.Fleets, f, on); Count(); }, 260);
        fleets.Show(FleetRows());
        var ous = new CheckList(o => (m.Ous.Contains(o), false), (o, on) => { Put(m.Ous, o, on); Count(); }, 260);
        ous.Show([.. comps.Where(c => c.Ou.Length > 0).GroupBy(c => c.Ou).OrderBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase).Select(g => new CheckRow(g.Key, g.Key, g.Count().ToString(Culture), "ou"))]);
        var none = Ui.Empty(T("msg.no_pcs"));
        void DrawPcs()
        {
            covered = Covered();
            pcs.Show([.. comps.Where(c => Passes("msg", c.Name)).Select(ComputerRow)]);
            pcs.View.IsVisible = pcs.Rows.Count > 0;
            none.IsVisible = pcs.Rows.Count == 0;
            Count();
        }
        void All(bool on)
        {
            foreach (var r in pcs.Rows) Put(m.Computers, r.Id, on);
            DrawPcs();
        }
        var filter = FilterBox("msg", T("dp.filter"), DrawPcs, 260);
        var panes = new Dictionary<string, Control>
        {
            ["pc"] = Ui.Col(8, Ui.Row(8, filter, Ui.Btn(T("dp.all"), () => All(true)), Ui.Btn(T("dp.none"), () => All(false))), pcs.View, none),
            ["col"] = fleets.Rows.Count > 0 ? fleets.View : Ui.Empty(T("msg.no_cols")), ["ou"] = ous.Rows.Count > 0 ? ous.View : Ui.Empty(T("msg.no_ous")),
        };
        var tabs = Ui.Row(4);
        void Tab(string id)
        {
            m.Tab = id;
            foreach (var (k, p) in panes) p.IsVisible = k == id;
            foreach (var b in tabs.Children) b.Classes.Set("primary", (string)b.Tag! == id);
            if (id == "pc") DrawPcs();
        }
        foreach (var (id, icon, key) in new[] { ("pc", "computer", "msg.by_pc"), ("col", "coll_dyn", "msg.by_col"), ("ou", "ou", "msg.by_ou") })
        {
            var b = Ui.Btn(T(key), () => Tab(id), icon);
            b.Tag = id;
            tabs.Children.Add(b);
        }

        async Task Send()
        {
            var message = (text.Text ?? "").Trim();
            if (message.Length == 0)
            {
                text.Focus();
                return;
            }
            // OU members are sent as computers; collections by ID (the service reads their members fresh)
            List<string> ids = [.. m.Computers.Union(comps.Where(c => m.Ous.Contains(c.Ou)).Select(c => c.Guid))];
            List<long> fleetIds = [.. m.Fleets.Select(f => long.Parse(f, System.Globalization.CultureInfo.InvariantCulture))];
            var pv = J.Obj(await Task.Run(() => Service.DeploymentPreview(ids, fleetIds)));
            List<string> targets = pv.Texts("ids"), names = pv.Texts("names");
            if (targets.Count == 0)
            {
                Toast(T("dp.pick_computers"), bad: true);
                return;
            }
            if (!await Confirm($"{T("msg.confirm", ("n", targets.Count))}\n\n„{message}”\n\n{FirstNames(names)}", title: T("nav.message"))) return;
            int? seconds = int.TryParse(m.Seconds, out var s) && s > 0 ? s : 300;
            var job = await Task.Run(() => Service.SendMessage(targets, [], message, seconds));
            await Follow(job.Id);
            if (Service.Jobs.Get(job.Id) is not { Status: "done" } done) return;
            // sent: the selection starts over, the outcome stays in view (and in the history)
            _msg = State.Section == "message" ? new MessageForm { Last = J.Obj(done.Result) } : new MessageForm();
            if (State.Section == "message") RenderPage();
        }
        _sendMessage = () => _ = Guard(Send);
        var go = Ui.Btn(T("msg.send"), _sendMessage, "message", primary: true);
        go.HorizontalAlignment = HorizontalAlignment.Left;

        var history = new ContentControl { Content = Ui.Text(T("msg.h.loading"), "faint"), HorizontalContentAlignment = HorizontalAlignment.Stretch };
        var detail = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
        var form = Ui.Col(8, Ui.Field(T("msg.text"), text), Ui.Row(6, Ui.Text(T("ch.msg_time")), secs, Ui.Text("s")),
            new DockPanel { Children = { count.Docked(Dock.Right), tabs } }, panes["pc"], panes["col"], panes["ou"], Ui.Wrapped(T("msg.hint"), "faint"), go);
        if (m.Last is { } last && last["results"] is not null) form.Children.Add(MessageResults(last));
        form.Children.AddRange([Ui.Heading(T("msg.h.title")), history, detail]);
        form.MaxWidth = 900;
        form.HorizontalAlignment = HorizontalAlignment.Left;
        form.Margin = new Thickness(10, 4, 10, 12);
        var width = new Grid { ColumnDefinitions = { new ColumnDefinition(1, GridUnitType.Star) { MaxWidth = 920 } }, Children = { form } };
        form.HorizontalAlignment = HorizontalAlignment.Stretch;
        Tab(m.Tab);
        _ = LoadPage(() => J.List(Service.MessageHistory()), rows => DrawHistory(rows, history, detail));
        return Page(Ui.PageHead("message", T("nav.message"), T("msg.sub")), new ScrollViewer { Content = width });
    }

    /// <summary>The first 40 names, and how many more there are.</summary>
    private static string FirstNames(List<string> names) => string.Join(", ", names.Take(40)) + (names.Count > 40 ? " " + T("dp.more", ("n", names.Count - 40)) : "");

    private static (string, object?)[] Vars(JsonObject o) => [.. o.Where(kv => kv.Value is JsonValue).Select(kv => (kv.Key, (object?)J.Text(kv.Value)))];

    /// <summary>Who got the message, who had nobody logged on, which computers failed.</summary>
    private StackPanel MessageResults(JsonObject r)
    {
        var table = new Table<JsonObject>(
        [
            new(T("wu.col.computer"), x => x.S("name"), x => Ui.Row(6, Ui.Icon("computer"), Ui.Text(x.S("name")))),
            new(T("msg.col.result"), x => T("msg.out." + x.S("outcome")), x => Ui.Text(T("msg.out." + x.S("outcome")), x.S("outcome") switch { "ok" => "st-ok", "failed" => "st-bad", "unreachable" => "st-warn", _ => "faint" })),
            new(T("msg.col.detail"), x => x.S("detail")),
        ]);
        table.View.MaxHeight = Math.Max(160, Bounds.Height * 0.4);
        table.Show(r.Kids("results"));
        return Ui.Col(6, Ui.Heading(T("msg.results")), Ui.Text(T("res.message", Vars(r)), "faint"), table.View);
    }

    private void DrawHistory(List<JsonObject> rows, ContentControl host, ContentControl detail)
    {
        if (rows.Count == 0)
        {
            host.Content = Ui.Text(T("msg.h.empty"), "faint");
            return;
        }
        Task Load(JsonObject r, Action<JsonObject> then) => LoadPage(() => J.Obj(Service.MessageHistoryEntry((long)r.Num("id")!)), then);
        void Show(JsonObject r) => _ = Load(r, m =>
        {
            _msg.Open = (long)m.Num("id")!;
            var pending = m.Kids("targets").Select(x => x.S("name")).Except(m.Kids("results").Select(x => x.S("name"))).ToList();
            var box = Ui.Col(6, Ui.Heading(T("msg.h.detail", ("when", Fmt.Date(m.S("ts"))))), Ui.Boxed(new SelectableTextBlock { Text = m.S("text"), TextWrapping = TextWrapping.Wrap }, "Panel", "BorderSoft", padding: new Thickness(8, 6)));
            if (m.S("status") == "error") box.Children.Add(Ui.Wrapped(m.S("error"), "st-bad"));
            if (m.Kids("results").Count > 0) box.Children.Add(MessageResults(m));
            if (pending.Count > 0) box.Children.Add(Ui.Wrapped(T("msg.h.no_result", ("names", string.Join(", ", pending))), "faint"));
            detail.Content = box;
            Avalonia.Threading.Dispatcher.UIThread.Post(() => box.BringIntoView(), Avalonia.Threading.DispatcherPriority.Loaded);
        });
        // the form gets the message and its computers (those still in the list)
        void Reuse(JsonObject r, bool send) => _ = Load(r, m =>
        {
            _msg = new MessageForm { Text = m.S("text"), Seconds = m.Truthy("seconds") ? m.S("seconds") : "300" };
            var gone = new List<string>();
            foreach (var x in m.Kids("targets"))
            {
                if (State.ByGuid.ContainsKey(x.S("guid"))) _msg.Computers.Add(x.S("guid"));
                else gone.Add(x.S("name"));
            }
            RenderPage();
            if (gone.Count > 0) Toast(T("msg.h.gone", ("n", gone.Count), ("names", string.Join(", ", gone))), bad: true);
            if (send) _sendMessage?.Invoke();                      // asks for the confirmation as always
        });
        Button Small(string key, Action click, string? icon = null)
        {
            var b = Ui.Btn(T(key), click, icon);
            b.Padding = new Thickness(8, 0);
            return b;
        }
        var table = new Table<JsonObject>(
        [
            new(T("msg.h.when"), r => Fmt.Date(r.S("ts")), Key: r => r.S("ts")), new(T("msg.text"), r => r.S("text").ReplaceLineEndings(" "), r => new TextBlock { Text = r.S("text").ReplaceLineEndings(" "), MaxWidth = 300, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }.Tip(r.S("text"))),
            new(T("msg.h.pcs"), r => r.S("total"), Num: true), new(T("msg.col.result"), r => r.S("status"), MessageStatus),
            new("", _ => "", r => Ui.Row(4, Small("msg.h.show", () => Show(r)), Small("msg.h.load", () => Reuse(r, false)), Small("msg.h.resend", () => Reuse(r, true), "message"))),
        ]) { Single = true, Open = Show };
        table.View.MaxHeight = Math.Max(160, Bounds.Height * 0.38);
        table.Show(rows, r => r.Num("id") == _msg.Open);
        host.Content = table.View;
        if (_msg.Open is { } open && rows.Find(r => r.Num("id") == open) is { } again) Show(again);
    }

    private static Control MessageStatus(JsonObject r)
    {
        switch (r.S("status"))
        {
            case "running": return Ui.Text(T("msg.h.running"), "faint");
            case "interrupted": return Ui.Text(T("msg.h.interrupted"), "st-warn");
            case "error": return Ui.Text(T("msg.h.error"), "st-bad").Tip(r.S("error"));
        }
        var bad = r.Int("failed") + r.Int("unreachable");
        var row = Ui.Row(4, Ui.Text(T("msg.h.sum", ("ok", r.S("ok")), ("total", r.S("total")))));
        if (bad > 0) row.Children.Add(Ui.Text(T("msg.h.bad", ("n", bad)), "st-bad"));
        return row.Tip(T("res.message", Vars(r)));
    }
}
