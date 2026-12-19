using System.Globalization;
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

// Hardware: disk / battery health, age, warranty and certificates of every computer; uninstalling programs; deployments
// that start by themselves in a maintenance window.
internal sealed partial class MainWindow
{
    private string _hwFocus = "";
    private Table<JsonObject>? _hardware;

    // ------------------------------------------------------------------ hardware and lifecycle
    private static string Model(JsonObject r) => string.Join(' ', new[] { r.S("manufacturer"), r.S("model") }.Where(x => x.Length > 0));

    private static bool InFocus(JsonObject r, string focus)
    {
        var hw = r["hardware"];
        return focus switch
        {
            "issues" => hw.S("level") != "ok",
            "replace" => hw.Truthy("replace"),
            "disks" => hw.S("disks") is "warn" or "bad",
            "battery" => hw.Kids("findings").Any(f => f.S("code") == "battery"),
            "warranty" => hw.S("warranty") is "expired" or "soon",
            "certs" => hw.Int("certs_expired") + hw.Int("certs_soon") > 0,
            _ => true,
        };
    }

    private static Control LevelCell(JsonObject r)
    {
        var level = r["hardware"].S("level");
        var icon = Ui.Icon(level == "ok" ? "computer" : "warn", 16, level == "ok" && r.Bool("online") != true);
        return Ui.Row(6, icon, Ui.Text(r.S("name"), level switch { "bad" => "st-bad", "warn" => "st-warn", _ => "" }));
    }

    private static string DiskText(JsonNode? hw) => hw.S("disks") switch
    {
        "" => "",
        var s => T("hw.disk." + s) + (hw.Truthy("wear") || hw.S("wear") == "0" ? $" ({T("hw.wear_n", ("n", hw.S("wear")))})" : ""),
    };

    private static string WarrantyText(JsonObject r) => r.S("warranty_end").Length == 0 ? "" : Fmt.Day(r.S("warranty_end"));

    private DockPanel HardwarePage()
    {
        var host = Host();
        List<JsonObject> all = [];
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("hwcol." + id), text, cell, Id: id);
        List<Col<JsonObject>> cols =
        [
            C("name", r => r.S("name"), LevelCell) with { Key = r => r.S("name").ToLowerInvariant() },
            C("model", Model), C("serial", r => r.S("serial")),
            C("age", r => AgeText(r["hardware"]), r => Ui.Text(AgeText(r["hardware"]), r["hardware"].Truthy("replace") ? "st-warn" : "")) with { Key = r => r["hardware"].Num("age_years") ?? -1 },
            C("purchase", r => Fmt.Day(r.S("purchase_date"))) with { Key = r => r.S("purchase_date") },
            C("warranty", WarrantyText, r => Ui.Text(WarrantyText(r), r["hardware"].S("warranty") switch { "expired" => "st-bad", "soon" => "st-warn", _ => "" })) with { Key = r => r.S("warranty_end") },
            C("disks", r => DiskText(r["hardware"]), r => Ui.Text(DiskText(r["hardware"]), r["hardware"].S("disks") switch { "bad" => "st-bad", "warn" => "st-warn", "ok" => "st-ok", _ => "faint" }))
                with { Key = r => (r["hardware"].S("disks") switch { "bad" => 3, "warn" => 2, "ok" => 1, _ => 0 }) * 1000 + (r["hardware"].Num("wear") ?? 0) },
            C("battery", r => r["hardware"].Truthy("battery") ? r["hardware"].S("battery") + "%" : "") with { Num = true, Key = r => r["hardware"].Num("battery") ?? 999 },
            C("certs", r => CertText(r["hardware"]), r => Ui.Text(CertText(r["hardware"]), r["hardware"].Int("certs_expired") > 0 ? "st-bad" : "st-warn")),
            C("findings", r => string.Join(" · ", r["hardware"].Kids("findings").Select(ComputerWindow.FindingText)),
                r => new TextBlock { Text = string.Join(" · ", r["hardware"].Kids("findings").Select(ComputerWindow.FindingText)), TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }.Cls("faint")),
        ];
        Table<JsonObject> table = null!;
        table = _hardware = new Table<JsonObject>(cols, StoredSort("hwsort", "name"))
        {
            Sorted = s => State.Store.Set("hwsort", s), Open = r => OpenComputer(r.S("guid")),
            Menu = r => [Ui.Item(T("tb.details"), "details", () => OpenComputer(r.S("guid"))), Ui.Item(T("hw.edit_dates"), "edit", () => DatesDialog(Picked(r)))],
        };
        List<JsonObject> Picked(JsonObject? r = null)
        {
            var sel = table.View.SelectedItems.OfType<JsonObject>().ToList();
            return r is null || sel.Contains(r) ? sel : [r];
        }
        var cards = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        void Draw()
        {
            cards.Children.Clear();
            foreach (var (id, cls) in new[] { ("issues", "st-warn"), ("replace", "st-warn"), ("disks", "st-bad"), ("battery", "st-warn"), ("warranty", "st-warn"), ("certs", "st-bad") })
            {
                var n = all.Count(r => InFocus(r, id));
                cards.Children.Add(new Border { Margin = new Thickness(0, 0, 8, 0), Child = Ui.Col(0, Ui.Text(T("hw.card." + id), "muted", 11.5), Ui.Text(n.ToString(Culture), n > 0 ? cls : "faint", 20)) }
                    .Cls("vcard", _hwFocus == id ? "on" : "").Tip(T("hw.card_tip." + id)).Clickable(() =>
                    {
                        _hwFocus = _hwFocus == id ? "" : id;
                        Draw();
                    }));
            }
            var rows = all.Where(r => InFocus(r, _hwFocus) && Passes("hardware", r.S("name"), Model(r), r.S("serial"), r.S("ou"))).ToList();
            table.Show(rows);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T(all.Count > 0 ? "page.empty" : "hw.empty"));
            PageStatus(T("hw.count", ("n", rows.Count)));
        }
        void Load() => _ = LoadPage(() => J.List(Service.HardwareReport()), list => { all = list; Draw(); });
        _hwReload = Load;
        PageStatus(T("u.loading"));
        Load();
        var dates = Ui.Btn(T("hw.edit_dates"), () =>
        {
            if (Picked() is { Count: > 0 } sel) DatesDialog(sel);
            else Toast(T("hw.pick_first"), bad: true);
        }, "edit");
        var export = Ui.Btn(T("page.export"), () => _ = Guard(() => SaveText("ADmiral-hardware.csv", Csv(cols.Select(c => c.Header), table.Shown.Select(r => cols.Select(c => c.Text(r) ?? ""))))), "export");
        return Page(Ui.PageHead("hardware", T("nav.hardware"), T("hw.sub"), dates, export, FilterBox("hardware", T("hw.search"), Draw)),
                    Page(Ui.Col(0, cards, Ui.Wrapped(T("hw.hint"), "faint")), host));
    }

    private Action? _hwReload;

    private static string CertText(JsonNode? hw) =>
        string.Join(", ", new[] { hw.Int("certs_expired") > 0 ? T("hw.certs_expired", ("n", hw.Int("certs_expired"))) : "", hw.Int("certs_soon") > 0 ? T("hw.certs_soon", ("n", hw.Int("certs_soon"))) : "" }.Where(x => x.Length > 0));

    private static string AgeText(JsonNode? hw) => ComputerWindow.AgeText(hw);

    /// <summary>Set the purchase date / warranty end of the chosen computers at once; a box left as "keep" changes nothing.</summary>
    private void DatesDialog(List<JsonObject> rows)
    {
        if (rows.Count == 0) return;
        var one = rows.Count == 1 ? rows[0] : null;
        TextBox purchase = new() { Text = one?.S("purchase_date") ?? "", PlaceholderText = one is null ? T("hw.keep") : "yyyy-mm-dd", Width = 170 },
                warranty = new() { Text = one?.S("warranty_end") ?? "", PlaceholderText = one is null ? T("hw.keep") : "yyyy-mm-dd", Width = 170 };
        CheckBox clearP = new() { Content = T("hw.clear") }, clearW = new() { Content = T("hw.clear") };
        Layer? layer = null;
        async Task Save()
        {
            string? P(TextBox b, CheckBox clear) => clear.IsChecked == true ? "" : (b.Text ?? "").Trim() is { Length: > 0 } t ? t : one is not null ? "" : null;
            string? p = P(purchase, clearP), w = P(warranty, clearW);
            List<string> guids = [.. rows.Select(r => r.S("guid"))];
            var n = await Task.Run(() => Service.SetLifecycle(guids, p, w));
            layer!.Close();
            Toast(T("hw.saved", ("n", n)));
            _hwReload?.Invoke();
        }
        var body = Ui.Col(10,
            Ui.Field(T("f.purchase"), one is null ? Ui.Row(10, purchase, clearP) : purchase),
            Ui.Field(T("f.warranty_end"), one is null ? Ui.Row(10, warranty, clearW) : warranty),
            Ui.Wrapped(T(one is null ? "hw.dates_hint_many" : "hw.dates_hint"), "faint"));
        layer = Dialog(one is null ? T("hw.edit_title_n", ("n", rows.Count)) : T("hw.edit_title", ("name", one.S("name"))), body,
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("d.save"), () => _ = Guard(Save), primary: true)], width: 500);
    }

    // ------------------------------------------------------------------ uninstall
    /// <summary>Remove a program (<paramref name="detail"/>: the Software window's data) from the chosen computers that have it.</summary>
    internal void UninstallDialog(JsonObject detail, Action started)
    {
        var devices = detail.Kids("all_versions").SelectMany(v => v.Kids("devices").Select(x => (Guid: x.S("guid"), Name: x.S("name"), Version: v.S("version"))))
            .GroupBy(x => x.Guid).Select(g => (g.Key, g.First().Name, Versions: string.Join(", ", g.Select(x => x.Version).Distinct()))).OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        HashSet<string> sel = [];
        var count = Ui.Text("", "faint");
        void Count() => count.Text = T("dp.selected", ("n", sel.Count));
        var list = new CheckList(g => (sel.Contains(g), false), (g, on) => { if (on) sel.Add(g); else sel.Remove(g); Count(); }, 260);
        list.Show([.. devices.Select(x => new CheckRow(x.Key, x.Name, x.Versions, "computer"))]);
        void All(bool on)
        {
            sel.Clear();
            if (on) sel.UnionWith(list.Rows.Select(r => r.Id));
            list.Redraw();
            Count();
        }
        Count();
        var switches = new TextBox { PlaceholderText = T("un.switches_ph") }.Cls("mono");
        var names = new ContentControl();
        var key = detail.S("key");
        _ = Guard(async () =>
        {
            var info = J.Obj(await Task.Run(() => Service.UninstallInfo(key)));
            names.Content = Ui.Wrapped(T("un.names", ("names", string.Join(" | ", info.Texts("names")))), "faint");
        });
        Layer? layer = null;
        async Task Start()
        {
            if (sel.Count == 0)
            {
                Toast(T("dp.pick_computers"), bad: true);
                return;
            }
            List<string> ids = [.. sel];
            if (!await Confirm(T("un.confirm", ("name", detail.S("name")), ("n", ids.Count)) + "\n\n" + FirstNames([.. devices.Where(d => sel.Contains(d.Key)).Select(d => d.Name)]),
                               title: T("un.title", ("name", detail.S("name"))), yesText: T("un.yes"))) return;
            var args = switches.Text ?? "";
            layer!.Close();
            started();
            await Deploy(false, ids, () => Service.StartUninstall(key, ids, args));
        }
        var body = Ui.Col(8, Ui.Callout(T("un.hint"), "info"), names, Ui.Field(T("un.switches"), switches), Ui.Wrapped(T("un.switches_hint"), "faint"),
            Ui.Row(8, count, Ui.Btn(T("dp.all"), () => All(true)), Ui.Btn(T("dp.none"), () => All(false))), list.View);
        layer = Dialog(T("un.title", ("name", detail.S("name"))), body,
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("un.start"), () => _ = Guard(Start), "delete", primary: true)],
            left: [Ui.Btn(T("sch.schedule"), () =>
            {
                layer!.Close();
                _ = ScheduleDialog(null, new SchedulePrefill("uninstall", key, "", [.. sel], []));
            }, "sync")]);
    }

    // ------------------------------------------------------------------ schedules
    private List<JsonObject> _schedules = [];
    private Func<Task>? _schReload;

    private static string WeekdayName(int bit) => Culture.DateTimeFormat.AbbreviatedDayNames[(bit + 1) % 7];

    /// <summary>When a schedule runs, in words.</summary>
    internal static string WhenText(JsonObject s)
    {
        var time = s.S("start_time");
        var end = TimeOnly.TryParseExact(time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) ? t.AddMinutes(s.Int("window_minutes")).ToString("HH:mm", CultureInfo.InvariantCulture) : "";
        var window = $"{time}–{end}";
        return s.S("repeat") switch
        {
            "once" => T("sch.when.once", ("date", Fmt.Day(s.S("start_date"))), ("window", window)),
            "daily" => T("sch.when.daily", ("window", window)),
            "weekly" => T("sch.when.weekly", ("days", string.Join(", ", Enumerable.Range(0, 7).Where(i => (s.Int("days") & (1 << i)) != 0).Select(WeekdayName))), ("window", window)),
            _ => T("sch.when.monthly", ("day", s.S("days")), ("window", window)),
        };
    }

    private static string WhatText(JsonObject s) => T("sch.action." + s.S("action")) + ": " + s.S("label") + (s.S("action") == "install" && s.S("file").Length > 0 ? $" — {FileName(s.S("file"))}" : "");

    private static string TargetText(JsonObject s) =>
        string.Join(", ", new[] { s.Texts("computers").Count > 0 ? T("dp.devices", ("n", s.Texts("computers").Count)) : "", s.Texts("fleets").Count > 0 ? T("sch.n_collections", ("n", s.Texts("fleets").Count)) : "" }.Where(x => x.Length > 0));

    private static (string Text, string Cls) LastText(JsonObject s)
    {
        if (s.S("last_error").Length > 0) return (s.S("last_error"), "st-bad");
        if (s.S("last_deployment").Length == 0) return (s.Truthy("last_run") ? Fmt.Date(s.S("last_run")) : "–", "faint");
        return ($"#{s.S("last_deployment")} {T("dp.st." + s.S("last_status"))}", s.S("last_status") switch { "failed" => "st-bad", "partial" => "st-warn", "running" => "st-run", _ => "st-ok" });
    }

    private DockPanel SchedulesPage()
    {
        var host = Host();
        static Col<JsonObject> C(string id, Func<JsonObject, string> text, Func<JsonObject, Control>? cell = null) => new(T("schcol." + id), text, cell, Id: id);
        var table = new Table<JsonObject>(
        [
            C("name", s => s.S("name"), s => Ui.Row(6, Ui.Icon("sync", 16, !s.Truthy("enabled")), Ui.Text(s.S("name"), s.Truthy("enabled") ? "" : "faint"))),
            C("what", WhatText), C("when", WhenText), C("targets", TargetText),
            C("next", s => s.Truthy("enabled") ? s.Truthy("next_run") ? Fmt.Date(s.S("next_run")) : T("sch.done") : T("sch.off")) with { Key = s => s.S("next_run") },
            C("last", s => LastText(s).Text, s => new TextBlock { Text = LastText(s).Text, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center }.Cls(LastText(s).Cls).Tip(LastText(s).Text)),
        ], ("name", 1))
        {
            Single = true, Open = s => _ = ScheduleDialog(s),
            Menu = s =>
            [
                Ui.Item(T("sch.edit"), "edit", () => _ = ScheduleDialog(s)),
                Ui.Item(T("sch.run_now"), "rocket", () => _ = RunScheduleNow(s)),
                Ui.Item(T(s.Truthy("enabled") ? "sch.disable" : "sch.enable"), "block", () => _ = Guard(async () =>
                {
                    var id = (long)s.Num("id")!;
                    var on = !s.Truthy("enabled");
                    await Task.Run(() => Service.SetScheduleEnabled(id, on));
                    await ReloadSchedules();
                })),
                Ui.Item(T("sch.open_last"), "details", () => { _dpPicked = (long)s.Num("last_deployment")!; SetSection("deployments"); }, s.Truthy("last_deployment")),
                new Separator(),
                Ui.Item(T("sch.delete"), "delete", () => _ = DeleteSchedule(s)),
            ],
        };
        void Draw()
        {
            var rows = _schedules.Where(s => Passes("schedules", s.S("name"), s.S("label"), WhenText(s))).ToList();
            table.Show(rows);
            host.Content = rows.Count > 0 ? table.View : Ui.Empty(T(_schedules.Count > 0 ? "page.empty" : "sch.empty"));
            PageStatus(T("sch.count", ("n", rows.Count)));
        }
        Task Load() => LoadPage(() => J.List(Service.ScheduleList()), list => { _schedules = list; Draw(); });
        _schReload = Load;
        PageStatus(T("u.loading"));
        _ = Load();
        return Page(Ui.PageHead("sync", T("nav.schedules"), T("sch.sub"), Ui.Btn(T("sch.new"), () => _ = ScheduleDialog(null), primary: true), FilterBox("schedules", T("page.filter"), Draw)),
                    Page(Ui.Wrapped(T("sch.hint"), "faint"), host));
    }

    private Task ReloadSchedules() => State.Section == "schedules" && _schReload is { } r ? r() : Task.CompletedTask;

    private async Task RunScheduleNow(JsonObject s)
    {
        if (!await Confirm(T("sch.run_confirm", ("name", s.S("name"))))) return;
        await Guard(async () =>
        {
            var id = (long)s.Num("id")!;
            _dpPicked = (long)J.Obj(await Task.Run(() => Service.RunScheduleNow(id))).Num("id")!;
            Toast(T("dp.started"));
            SetSection("deployments");
        });
    }

    private async Task DeleteSchedule(JsonObject s)
    {
        if (!await Confirm(T("sch.delete_confirm", ("name", s.S("name"))), title: T("sch.delete"))) return;
        await Guard(async () =>
        {
            var id = (long)s.Num("id")!;
            await Task.Run(() => Service.DeleteSchedule(id));
            await ReloadSchedules();
        });
    }

    /// <summary>What a new schedule starts with (from the deployment or uninstall dialog).</summary>
    internal sealed record SchedulePrefill(string Action, string PackageId, string Path, List<string> Computers, List<string> Fleets);

    private static CalendarDatePicker DatePick(DateTime value) => new CalendarDatePicker
    {
        SelectedDate = value, SelectedDateFormat = CalendarDatePickerFormat.Custom, CustomDateFormatString = Lang == "hu" ? "yyyy. MM. dd." : "MM/dd/yyyy", Width = 150, MinHeight = 26, FontSize = 13,
        FirstDayOfWeek = Culture.DateTimeFormat.FirstDayOfWeek,
    }.Res(TemplatedControl.BorderBrushProperty, "FieldBorder").Res(TemplatedControl.BackgroundProperty, "Panel");

    /// <summary>Create (<paramref name="existing"/> null) or change a schedule.</summary>
    internal async Task ScheduleDialog(JsonObject? existing, SchedulePrefill? prefill = null)
    {
        List<JsonObject> packages = [], programs = [];
        if (!await Guard(async () =>
        {
            packages = (await Task.Run(() => J.Obj(Service.PackagesStatus()))).Kids("packages");
            programs = await Task.Run(() => J.List(Service.SoftwareList()));
        })) return;
        var options = DeployOptions(packages);
        var action = existing?.S("action") ?? prefill?.Action ?? "install";
        var uninstall = action == "uninstall";

        var name = new TextBox { Text = existing?.S("name") ?? "", MaxLength = Schedules.MaxNameChars };
        // what: a deployment option of the library, or a program of the Software list
        string pkgId = existing?.S("package_id") ?? prefill?.PackageId ?? "", path = existing?.S("file") ?? prefill?.Path ?? "";
        DeployOption? option = uninstall ? null : options.Find(o => o.PackageId.Equals(pkgId, StringComparison.OrdinalIgnoreCase) && (action == "chain" ? o.Steps is not null : o.Path == path));
        var program = uninstall ? pkgId : "";
        var args = new ArgsField();
        var unArgs = new TextBox { PlaceholderText = T("un.switches_ph"), Text = uninstall ? existing?.S("args") ?? "" : "" }.Cls("mono");
        var argsBox = new ContentControl();
        void ShowArgs()
        {
            argsBox.Content = uninstall ? Ui.Col(4, Ui.Field(T("un.switches"), unArgs), Ui.Wrapped(T("un.switches_hint"), "faint"))
                : option is { Update: false, Steps: null } ? args.View : null;
        }
        var pickPkg = Pick(options.Select((o, i) => new Choice(i.ToString(CultureInfo.InvariantCulture), o.Label)), option is null ? "" : options.IndexOf(option).ToString(CultureInfo.InvariantCulture), v =>
        {
            option = options[int.Parse(v, CultureInfo.InvariantCulture)];
            if (option is { Update: false, Steps: null }) args.For(option.Path);
            ShowArgs();
        });
        pickPkg.PlaceholderText = T("dp.pick_package_ph");
        if (option is { Update: false, Steps: null })
        {
            args.For(option.Path);
            if (existing is not null) args.Set(existing.S("args"));
        }
        var pickProgram = Pick(programs.Select(p => new Choice(p.S("key"), $"{p.S("name")} ({T("dp.devices", ("n", p.S("devices")))})")), program, v => program = v);
        pickProgram.PlaceholderText = T("un.pick_ph");
        var whatBox = new ContentControl();
        var mode = Pick([new("install", T("sch.action.install")), new("uninstall", T("sch.action.uninstall"))], uninstall ? "uninstall" : "install", v =>
        {
            uninstall = v == "uninstall";
            whatBox.Content = uninstall ? pickProgram : pickPkg;
            ShowArgs();
        });
        whatBox.Content = uninstall ? pickProgram : pickPkg;
        ShowArgs();

        // targets
        HashSet<string> sel = [.. existing?.Texts("computers") ?? prefill?.Computers ?? []], fleetSel = [.. existing?.Texts("fleets") ?? prefill?.Fleets ?? []];
        var covered = FleetMembers(fleetSel);
        var count = Ui.Text("", "faint");
        void Count() => count.Text = T("dp.selected", ("n", sel.Union(covered).Count()));
        var list = new CheckList(g => (sel.Contains(g) || covered.Contains(g), covered.Contains(g)), (g, on) => { if (on) sel.Add(g); else sel.Remove(g); Count(); }, 180);
        var fleets = new CheckList(f => (fleetSel.Contains(f), false), (f, on) =>
        {
            if (on) fleetSel.Add(f);
            else fleetSel.Remove(f);
            covered = FleetMembers(fleetSel);
            list.Redraw();
            Count();
        }, 110);
        fleets.Show(FleetRows());
        var filter = Ui.Search(T("dp.filter"), 220);
        var comps = ByName();
        void DrawList()
        {
            var q = (filter.Text ?? "").Trim();
            list.Show([.. comps.Where(c => c.Name.Contains(q, StringComparison.CurrentCultureIgnoreCase)).Select(ComputerRow)]);
            Count();
        }
        filter.TextChanged += (_, _) => DrawList();
        DrawList();

        // when
        var repeat = existing?.S("repeat") ?? "weekly";
        var startDate = DatePick(existing is not null && DateTime.TryParseExact(existing.S("start_date"), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var sd) ? sd : DateTime.Today);
        var time = new TextBox { Text = existing?.S("start_time") ?? "22:00", Width = 80, PlaceholderText = "HH:mm" };
        var window = new NumericUpDown { Value = existing?.Int("window_minutes") ?? 180, Minimum = Schedules.MinWindowMinutes, Maximum = Schedules.MaxWindowMinutes, Increment = 15, FormatString = "0", Width = 130 };
        var dayBits = existing is not null && repeat == "weekly" ? existing.Int("days") : 0x1F;              // Monday-Friday
        var weekdays = new WrapPanel();
        for (var i = 0; i < 7; i++)
        {
            var bit = i;
            var cb = new CheckBox { Content = WeekdayName(bit), IsChecked = (dayBits & (1 << bit)) != 0, Margin = new Thickness(0, 0, 10, 0) };
            cb.IsCheckedChanged += (_, _) => dayBits = cb.IsChecked == true ? dayBits | (1 << bit) : dayBits & ~(1 << bit);
            weekdays.Children.Add(cb);
        }
        var monthDay = new NumericUpDown { Value = existing is not null && repeat == "monthly" ? existing.Int("days") : 1, Minimum = 1, Maximum = 31, FormatString = "0", Width = 110 };
        var dateLabel = Ui.Text(T("sch.start_date"), "muted", 12.5);
        var dateField = Ui.Col(3, dateLabel, startDate);
        var weekField = Ui.Field(T("sch.weekdays"), weekdays);
        var monthField = Ui.Field(T("sch.month_day"), Ui.Row(8, monthDay, Ui.Text(T("sch.month_day_hint"), "faint")));
        void ShowRepeat()
        {
            weekField.IsVisible = repeat == "weekly";
            monthField.IsVisible = repeat == "monthly";
            dateLabel.Text = T(repeat == "once" ? "sch.date" : "sch.start_date");
        }
        var pickRepeat = Pick(Schedules.Repeats.Select(r => new Choice(r, T("sch.repeat." + r))), repeat, v => { repeat = v; ShowRepeat(); });
        ShowRepeat();
        var skip = new CheckBox { Content = T("sch.skip_current"), IsChecked = existing?.Bool("skip_current") ?? true };
        var enabled = new CheckBox { Content = T("sch.enabled"), IsChecked = existing?.Bool("enabled") ?? true };

        var body = Ui.Col(8,
            Ui.Field(T("sch.name"), name),
            Ui.Field(T("sch.what"), Ui.Col(6, mode, whatBox)), argsBox,
            Ui.Heading(T("sch.when")),
            Ui.Row(16, Ui.Field(T("sch.repeat"), pickRepeat), dateField, Ui.Field(T("sch.time"), time), Ui.Field(T("sch.window"), window)),
            weekField, monthField, Ui.Wrapped(T("sch.window_hint"), "faint"),
            Ui.Heading(T("sch.targets")));
        if (State.Fleets.Count > 0) body.Children.Add(Ui.Field(T("dp.collections"), fleets.View));
        body.Children.AddRange([Ui.Row(8, filter, count), list.View, skip, Ui.Wrapped(T("sch.skip_hint"), "faint"), enabled]);

        Layer? layer = null;
        async Task Save()
        {
            if (!TimeOnly.TryParseExact((time.Text ?? "").Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var at))
            {
                Toast(T("sch.bad_time"), bad: true);
                return;
            }
            string act, pid, file = "", switches;
            if (uninstall)
            {
                if (program.Length == 0) { Toast(T("un.pick_ph"), bad: true); return; }
                (act, pid, switches) = ("uninstall", program, unArgs.Text ?? "");
            }
            else
            {
                if (option is not { } o) { Toast(T("dp.pick_package_ph"), bad: true); return; }
                (act, pid, file, switches) = o.Steps is not null ? ("chain", o.PackageId, "", "") : ("install", o.PackageId, o.Path, o.Update ? "" : args.Text);
            }
            var s = new DeploySchedule
            {
                Id = existing is null ? 0 : (long)existing.Num("id")!,
                Name = (name.Text ?? "").Trim() is { Length: > 0 } n ? n : (uninstall ? T("sch.action.uninstall") + ": " + (programs.Find(p => p.S("key") == program)?.S("name") ?? program) : option!.Label),
                Action = act, PackageId = pid, File = file, Args = switches, Computers = [.. sel], Fleets = [.. fleetSel.Select(f => long.Parse(f, CultureInfo.InvariantCulture))],
                Repeat = repeat, Days = repeat == "weekly" ? dayBits : repeat == "monthly" ? (int)(monthDay.Value ?? 1) : 0,
                StartDate = DateOnly.FromDateTime(startDate.SelectedDate ?? DateTime.Today), StartTime = at, WindowMinutes = (int)(window.Value ?? 180),
                SkipCurrent = skip.IsChecked == true, Enabled = enabled.IsChecked == true,
            };
            var saved = await Task.Run(() => Service.SaveSchedule(s));
            layer!.Close();
            Toast(saved.NextRun is { } next ? T("sch.saved_next", ("when", Fmt.Date(next.ToString("O", CultureInfo.InvariantCulture)))) : T("sch.saved"));
            if (State.Section == "schedules") await ReloadSchedules();
            else SetSection("schedules");
        }
        layer = Dialog(T(existing is null ? "sch.new" : "sch.edit_title"), new ScrollViewer { Content = body, MaxHeight = 640 },
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("d.save"), () => _ = Guard(Save), primary: true)], width: 760);
    }
}
