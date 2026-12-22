using System.Globalization;
using System.Text.Json.Nodes;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// USB sticks: the ones lent out (watched), and on which computers they were plugged in according to the inventories.
internal sealed partial class MainWindow
{
    private long _usbPicked;
    private Action? _usbReload;

    /// <summary>USB\VID_0781&amp;PID_5581\4C53..., or the serial number alone when only that is known.</summary>
    private static string UsbInstance(JsonObject d) => d.S("vid").Length == 0 ? d.S("serial") : $@"USB\VID_{d.S("vid")}&PID_{d.S("pid")}\{d.S("serial")}";
    internal static string UsbModel(JsonObject d)
    {
        var name = d.S("name").Replace(" USB Device", "", StringComparison.OrdinalIgnoreCase);
        if (name.Length == 0) name = d.S("vid").Length > 0 ? $"{d.S("vid")}:{d.S("pid")}" : "?";
        return name + (d.S("label") is { Length: > 0 } l ? $" „{l}”" : "") + (d.Truthy("size_gb") ? $", {Fmt.Gb(d.Num("size_gb"))}" : "");
    }
    private static Control UsbSerial(JsonObject d) => !d.Truthy("unique") ? Ui.Text(T("usb.no_serial"), "faint").Tip(T("usb.no_serial_tip"))
        : d.Truthy("weak") ? Ui.Text(d.S("serial"), "st-warn").Tip(T("usb.weak_tip")) : Ui.Text(d.S("serial")).Cls("mono");

    private DockPanel UsbPage()
    {
        var host = Host();
        List<JsonObject> all = [];
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("usb.col." + id), text, cell, Id: id);
        var table = new Table<JsonObject>(
        [
            C("name", w => w.S("name"), w =>
            {
                var row = Ui.Row(6, Ui.Icon("usb"), Ui.Text(w.S("name")));
                if (w.Truthy("alert")) row.Children.Add(Ui.Text(T("usb.new", ("computer", w.S("alert"))), "st-bad"));
                return row;
            }),
            C("holder", w => w.S("holder")),
            C("lent", w => Fmt.Day(w.S("lent_at"))) with { Key = w => w.S("lent_at") },
            C("computers", w => w.S("computers")) with { Num = true, Key = w => w.Num("computers") ?? 0 },
            C("last_computer", w => w.S("last_computer")),
            C("last_arrival", w => Fmt.Date(w.S("last_arrival"))) with { Key = w => w.S("last_arrival") },
            C("model", w => w.S("model").Replace(" USB Device", "", StringComparison.OrdinalIgnoreCase)),
            C("serial", w => w.S("serial"), UsbSerial),
            C("note", w => w.S("note").Replace("\n", " · ", StringComparison.Ordinal)),
        ], StoredSort("usbsort", "name"))
        {
            Single = true, Sorted = s => State.Store.Set("usbsort", s), Open = w => _ = UsbHistory(w),
            Picked = sel => _usbPicked = sel.Count > 0 ? (long)sel[0].Num("id")! : 0,
            Menu = w =>
            [
                Ui.Item(T("usb.history"), "log", () => _ = UsbHistory(w)), Ui.Item(T("usb.edit"), "edit", () => UsbDialog(w)),
                Ui.Item(T("usb.delete"), "block", () => _ = DeleteUsb(w)),
            ],
        };
        void Draw()
        {
            var rows = all.Where(w => Passes("usb", w.S("name"), w.S("holder"), w.S("serial"), w.S("note"), w.S("last_computer"), w.S("model"))).ToList();
            table.Show(rows, w => w.Num("id") == _usbPicked);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T(all.Count > 0 ? "page.empty" : "usb.empty"));
            PageStatus(T("usb.count", ("n", rows.Count)));
        }
        void Load() => _ = LoadPage(() => J.List(Service.UsbWatches()), list => { all = list; Draw(); });
        _usbReload = Load;
        PageStatus(T("u.loading"));
        Load();
        JsonObject? Sel() => all.Find(w => w.Num("id") == _usbPicked);
        return Page(Ui.PageHead("usb", T("nav.usb"), T("usb.sub"), Ui.Btn(T("usb.add"), () => UsbDialog(null), "usb", primary: true),
            Ui.Btn(T("usb.seen"), () => _ = UsbSeenDialog(d => UsbDialog(null, d)), "details"),
            Ui.Btn(T("usb.history"), () => { if (Sel() is { } w) _ = UsbHistory(w); else Toast(T("usb.pick_first"), bad: true); }, "log"),
            FilterBox("usb", T("page.filter"), Draw)), host);
    }

    private void ReloadUsb()
    {
        if (State.Section == "usb") _usbReload?.Invoke();
    }

    /// <summary>Say which watched devices turned up since somebody last looked at them.</summary>
    private async Task UsbAlerts()
    {
        List<JsonObject> found = [];
        await Guard(async () => found = await Task.Run(() => J.List(Service.UsbWatches().Where(w => w["alert"] is not null).ToList())));
        if (found.Count == 0) return;
        const int max = 3;
        foreach (var w in found.Take(max)) Toast(T("usb.alert", ("name", w.S("name")), ("computer", w.S("alert"))), bad: true);
        if (found.Count > max) Toast(T("usb.alert_more", ("n", found.Count - max)), bad: true);
        ReloadUsb();
    }

    private async Task DeleteUsb(JsonObject w)
    {
        if (!await Confirm(T("usb.delete_confirm", ("name", w.S("name"))), safe: true, yesText: T("usb.delete"))) return;
        await Guard(async () =>
        {
            await Task.Run(() => Service.UsbWatchDelete((long)w.Num("id")!));
            ReloadUsb();
        });
    }

    // ------------------------------------------------------------------ add, edit
    private void UsbDialog(JsonObject? w, JsonObject? device = null)
    {
        var id = new TextBox { Text = w is not null ? UsbInstance(w) : device is not null ? UsbInstance(device) : "", IsReadOnly = w is not null, PlaceholderText = @"4C530001230101117284" }.Cls("mono");
        var name = new TextBox { Text = w is not null ? w.S("name") : device is not null ? UsbModel(device) : "", MaxLength = 200 };
        var holder = new TextBox { Text = w.S("holder"), MaxLength = 200 };
        var lent = DatePick(DateTime.Today);
        lent.SelectedDate = w is null ? DateTime.Today : DateTime.TryParseExact(w.S("lent_at"), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
        var note = Ui.Area(w.S("note"), 2);
        void Take(JsonObject found)
        {
            id.Text = UsbInstance(found);
            if (string.IsNullOrWhiteSpace(name.Text)) name.Text = UsbModel(found);
        }
        var body = Ui.Col(10);
        if (w is null)
        {
            body.Children.Add(Ui.Callout(T("usb.add_hint")));
            Button? read = null;
            read = Ui.Btn(T("usb.read_local"), async void () =>
            {
                read!.IsEnabled = false;
                var done = Busy(T("usb.reading"));
                List<JsonObject> found = [];
                var ok = await Guard(async () => found = await Task.Run(() => J.List(Service.UsbLocal())));
                done();
                read.IsEnabled = true;
                if (!ok) return;
                if (found.Count == 0) Toast(T("usb.none_local"), bad: true);
                else if (found.Count == 1 && found[0].Truthy("unique")) Take(found[0]);
                else UsbListDialog(T("usb.read_local"), found, Take);
            }, "usb");
            body.Children.Add(Ui.Row(8, read, Ui.Btn(T("usb.pick_seen"), () => _ = UsbSeenDialog(Take), "details")));
        }
        body.Children.AddRange([Ui.Field(T("usb.f.device"), id), TwoColumns(Ui.Field(T("usb.f.name"), name), Ui.Field(T("usb.f.holder"), holder), Ui.Field(T("usb.f.lent"), lent)), Ui.Field(T("usb.f.note"), note)]);
        Layer? layer = null;
        layer = Dialog(T(w is null ? "usb.title_add" : "usb.title_edit"), body,
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T(w is null ? "d.add" : "d.save"), () => _ = Guard(async () =>
            {
                var data = new JsonObject
                {
                    ["device"] = id.Text ?? "", ["name"] = name.Text ?? "", ["holder"] = holder.Text ?? "", ["note"] = (note.Text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal),
                    ["lent_at"] = lent.SelectedDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "",
                };
                var no = await Task.Run(() =>
                {
                    if (w is null) return Service.UsbWatchAdd(data);
                    Service.UsbWatchUpdate((long)w.Num("id")!, data);
                    return (long)w.Num("id")!;
                });
                layer!.Close();
                _usbPicked = no;
                ReloadUsb();
            }), primary: true),
        ]);
        FocusSoon(w is null && device is null ? id : name);
    }

    /// <summary>Every USB storage device found on the computers so far.</summary>
    private async Task UsbSeenDialog(Action<JsonObject> chosen)
    {
        List<JsonObject>? all = null;
        await Guard(async () => all = await Task.Run(() => J.List(Service.UsbDevices())));
        if (all is not null) UsbListDialog(T("usb.seen_title"), all, chosen);
    }

    private void UsbListDialog(string title, List<JsonObject> all, Action<JsonObject> chosen)
    {
        Layer? layer = null;
        void Choose(JsonObject d)
        {
            if (!d.Truthy("unique") || d.Truthy("watched"))
            {
                Toast(T(d.Truthy("watched") ? "usb.already" : "usb.no_serial_tip"), bad: true);
                return;
            }
            layer!.Close();
            chosen(d);
        }
        var table = new Table<JsonObject>(
        [
            new(T("usb.col.model"), UsbModel, d => Ui.Row(6, Ui.Icon("usb"), Ui.Text(UsbModel(d)))), new(T("usb.col.serial"), d => d.S("serial"), UsbSerial),
            new(T("usb.col.computers"), d => d.S("computers"), Num: true, Key: d => d.Num("computers") ?? 0), new(T("usb.col.last_computer"), d => d.S("last_computer")),
            new(T("usb.col.last_arrival"), d => Fmt.Date(d.S("last_arrival")), Key: d => d.S("last_arrival")), new(T("usb.col.watched"), d => d.Truthy("watched") ? T("v.yes") : ""),
        ]) { Single = true, Open = Choose };
        table.View.MaxHeight = Math.Max(200, Bounds.Height * 0.55);
        var host = Host();
        host.MinHeight = 160;
        var filter = Ui.Search(T("page.filter"), 260);
        filter.HorizontalAlignment = HorizontalAlignment.Left;
        void Draw()
        {
            var q = (filter.Text ?? "").Trim();
            var rows = all.Where(d => q.Length == 0 || $"{UsbModel(d)} {UsbInstance(d)} {d.S("last_computer")}".Contains(q, StringComparison.CurrentCultureIgnoreCase)).ToList();
            table.Show(rows);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T(all.Count > 0 ? "page.empty" : "usb.seen_empty"));
        }
        filter.TextChanged += (_, _) => Draw();
        Draw();
        layer = Dialog(title, Ui.Col(8, Ui.Wrapped(T("usb.seen_hint"), "faint"), filter, host),
        [
            Ui.Btn(T("d.cancel"), () => layer!.Close()),
            Ui.Btn(T("usb.watch_this"), () => { if (table.View.SelectedItem is JsonObject d) Choose(d); else Toast(T("usb.pick_first"), bad: true); }, primary: true),
        ], width: 1000);
    }

    // ------------------------------------------------------------------ history
    private async Task UsbHistory(JsonObject watch)
    {
        JsonObject? h = null;
        var id = (long)watch.Num("id")!;
        await Guard(async () => h = await Task.Run(() =>
        {
            var r = J.Obj(Service.UsbHistory(id));
            Service.UsbWatchSeen(id);
            return r;
        }));
        if (h is null) return;
        ReloadUsb();
        if (h["watch"] is not JsonObject w) return;
        List<JsonObject> computers = h.Kids("computers"), events = h.Kids("events");
        var body = Ui.Col(8, Ui.Wrapped(string.Join(" · ", new[]
        {
            w.S("holder") is { Length: > 0 } who ? $"{T("usb.f.holder")}: {who}" : "", w.S("lent_at") is { Length: > 0 } l ? $"{T("usb.f.lent")}: {Fmt.Day(l)}" : "", $"{T("usb.col.serial")}: {w.S("serial")}",
        }.Where(x => x.Length > 0))));
        if (w.Truthy("weak")) body.Children.Add(Ui.Callout(T("usb.weak_tip"), "warn"));
        if (computers.Count == 0) body.Children.Add(Ui.Empty(T("usb.not_found")));
        else
        {
            Layer? layer = null;
            // after it was lent: what the question is about, so it stands out
            static TextBlock When(JsonObject x, string key) => Ui.Text(Fmt.Date(x.S(key)), x.Truthy("after") ? "st-bad" : "");
            Control Pc(JsonObject x, bool listed) => listed ? Ui.Link(x.S("computer"), () => { layer?.Close(); OpenComputer(x.S("guid")); }) : Ui.Text(x.S("computer"));
            var where = new Table<JsonObject>(
            [
                new(T("t.computer"), c => c.S("computer"), c => Pc(c, c.Truthy("listed"))), new(T("usb.col.first"), c => Fmt.Date(c.S("first_install")), Key: c => c.S("first_install")),
                new(T("usb.col.last_arrival"), c => Fmt.Date(c.S("last_arrival")), c => When(c, "last_arrival"), Key: c => c.S("last_arrival")),
                new(T("usb.col.removed"), c => c.Num("connected") == 1 ? T("usb.connected") : Fmt.Date(c.S("last_removal")), Key: c => c.S("last_removal")),
                new(T("usb.col.user"), c => c.S("user")), new(T("usb.col.found"), c => Fmt.Date(c.S("last_found")), Key: c => c.S("last_found")),
            ]);
            where.View.MaxHeight = 260;
            where.Show(computers);
            var times = new Table<JsonObject>(
            [
                new(T("t.time"), e => Fmt.Date(e.S("time")), e => When(e, "time"), Key: e => e.S("time")), new(T("t.event"), e => T("usb.ev." + e.S("event"))),
                new(T("t.computer"), e => e.S("computer")),
            ]);
            times.View.MaxHeight = 260;
            times.Show(events);
            body.Children.AddRange([Ui.Heading(T("usb.where")), where.View]);
            if (w.Truthy("lent_at")) body.Children.Add(Ui.Wrapped(T("usb.after_hint"), "faint"));
            body.Children.AddRange([Ui.Heading(T("usb.when")), times.View]);
            body.Children.Add(Ui.Wrapped(T("usb.proof_hint"), "faint"));
            layer = Dialog(T("usb.hist_title", ("name", w.S("name"))), body, width: 1000);
            return;
        }
        Dialog(T("usb.hist_title", ("name", w.S("name"))), body, width: 1000);
    }
}
