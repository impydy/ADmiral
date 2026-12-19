using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

// Windows updates: the newest Microsoft security release per Windows build, and how many computers run which build.
internal sealed partial class MainWindow
{
    private sealed record InstalledBuild(string Installed, string Os, JsonObject First, List<JsonObject> Computers);

    private JsonObject? _winUpdates;
    private string _wuBuild = "";

    private static string StateClass(string state) => state switch { "current" => "st-ok", "missing" => "st-bad", "pending" => "st-warn", _ => "faint" };
    private static string StateText(JsonObject c) => T("sec." + (c.S("state") is var s and ("current" or "missing" or "pending") ? s : "unknown"));

    private static StackPanel StateCell(JsonObject c)
    {
        var row = Ui.Row(6, Ui.Text(StateText(c), StateClass(c.S("state"))));
        if (c.S("state") == "missing" && c.Truthy("latest")) row.Children.Add(Ui.Text("→ " + c.S("latest"), "faint"));
        return row;
    }

    private static string MostCommon(IEnumerable<string> values) => values.GroupBy(v => v).OrderByDescending(g => g.Count()).FirstOrDefault()?.Key ?? "";

    private DockPanel WinUpdatesPage()
    {
        var host = Host();
        List<InstalledBuild> shown = [];
        void Draw()
        {
            if (_winUpdates is not { } d) return;
            var status = d["status"];
            List<JsonObject> reference = d.Kids("reference"), computers = d.Kids("computers");
            static string Fam(JsonObject x) => x.S("family") is { Length: > 0 } f ? f : "client";
            // one reference row per build and family: Windows 11 24H2 and Windows Server 2025 share 10.0.26100, not their updates
            static string FamKey(JsonObject x) => $"{x.S("build")}|{Fam(x)}";
            var byFam = computers.ToLookup(FamKey);
            var showEmpty = State.Store.Get("wuempty", false);
            var empty = reference.Count(r => !byFam.Contains(FamKey(r)));

            var known = computers.Count(c => c.Truthy("installed"));
            var info = status.Truthy("error") ? status.S("error") : status.Truthy("fetched_at")
                ? T("s.upd_ok", ("when", Fmt.Date(status.S("fetched_at"))), ("n", status.S("builds")), ("months", string.Join(", ", status.Texts("months")))) : T("wu.never");
            var body = Ui.Col(0, new WrapPanel
            {
                Children =
                {
                    Ui.Wrapped(info + " · ", status.Truthy("error") ? "st-bad" : "faint"),
                    Ui.Wrapped(T("wu.summary", ("known", known), ("total", computers.Count), ("missing", computers.Count(c => c.S("state") == "missing"))), "faint"),
                },
            });

            var refHead = Ui.Row(12, Ui.Heading(T("wu.ref_title")));
            if (empty > 0) refHead.Children.Add(Ui.Check(T("wu.show_empty", ("n", empty)), showEmpty, on => { State.Store.Set("wuempty", on); Draw(); }));
            body.Children.Add(refHead);
            int Missing(JsonObject r) => byFam[FamKey(r)].Count(c => c.S("state") == "missing");
            var refs = reference.Where(r => showEmpty || byFam.Contains(FamKey(r))).ToList();
            static Col<T1> C<T1>(string id, Func<T1, string> text, Func<T1, Control>? cell = null) => new(T("wu.col." + id), text, cell);
            var refTable = new Table<JsonObject>(
            [
                C<JsonObject>("build", r => r.S("build"), r => Ui.Row(6, Ui.Icon("patch"), Ui.Text(r.S("build")), Ui.Text(T("wu.fam." + Fam(r)), "faint"))), C<JsonObject>("latest", r => r.S("build") + "." + r.S("ubr")),
                C<JsonObject>("kb", r => r.S("kb")), C<JsonObject>("product", r => r.S("product")), C<JsonObject>("month", r => r.S("month")), C<JsonObject>("released", r => r.S("released")),
                C<JsonObject>("devices", r => byFam[FamKey(r)].Count().ToString(Culture)) with { Num = true },
                C<JsonObject>("missing", r => Missing(r).ToString(Culture), r => Ui.Text(Missing(r).ToString(Culture), Missing(r) > 0 ? "st-bad" : "")) with { Num = true },
            ])
            {
                Single = true,
                Click = r =>
                {
                    _wuBuild = _wuBuild == r.S("build") ? "" : r.S("build");
                    Draw();
                },
            };
            refTable.Show(refs, r => r.S("build") == _wuBuild);
            body.Children.Add(refs.Count > 0 ? refTable.View : Ui.Empty(T(reference.Count > 0 ? "wu.none_used" : "wu.no_ref")));

            var instHead = Ui.Row(6, Ui.Heading(T("wu.inst_title")));
            if (_wuBuild.Length > 0)
                instHead.Children.AddRange([Ui.Text($"({_wuBuild}", "faint"), Ui.Link("✕", () => { _wuBuild = ""; Draw(); }), Ui.Text(")", "faint")]);
            body.Children.Add(instHead);
            shown = [.. computers.Where(c => c.Truthy("installed") && (_wuBuild.Length == 0 || c.S("build") == _wuBuild) && Passes("winupdates", c.S("installed"), c.S("os"), c.S("name")))
                .GroupBy(c => c.S("installed")).Select(g => new InstalledBuild(g.Key, MostCommon(g.Select(c => c.S("os"))), g.First(), [.. g]))
                .OrderByDescending(g => g.Computers.Count).ThenByDescending(g => g.Installed, StringComparer.Ordinal)];
            var inst = new Table<InstalledBuild>(
            [
                C<InstalledBuild>("installed", g => g.Installed, g => Ui.Row(6, Ui.Icon("computer"), Ui.Text(g.Installed))), C<InstalledBuild>("os", g => g.Os),
                C<InstalledBuild>("state", g => StateText(g.First), g => StateCell(g.First)), C<InstalledBuild>("devices", g => g.Computers.Count.ToString(Culture)) with { Num = true },
            ]) { Single = true, Click = BuildComputers };
            inst.Show(shown);
            body.Children.Add(shown.Count > 0 ? inst.View : Ui.Empty(T("wu.empty")));
            host.Content = new ScrollViewer { Content = body };
            PageStatus(T("wu.count", ("n", shown.Count)));
        }
        PageStatus(T("u.loading"));
        Draw();
        _ = LoadPage(() => J.Obj(Service.WinUpdates()), d => { _winUpdates = d; Draw(); });
        return Page(Ui.PageHead("patch", T("nav.winupdates"), T("wu.sub"),
            Ui.Btn(T("wu.refresh"), () => _ = StartJob("updates"), "sync"),
            Ui.Btn(T("page.export"), () => _ = Guard(() => SaveText("windows-updates.csv", Csv(new[] { "computer", "os", "ou", "installed", "latest", "state" }.Select(k => T("wu.col." + k)),
                shown.SelectMany(g => g.Computers).Select(c => new[] { c.S("name"), c.S("os"), c.S("ou"), c.S("installed"), c.S("latest"), StateText(c) })))), "export"),
            FilterBox("winupdates", T("page.filter"), Draw)), host);
    }

    private void BuildComputers(InstalledBuild g)
    {
        var rows = g.Computers.OrderBy(c => c.S("name"), StringComparer.CurrentCultureIgnoreCase).ToList();
        Layer? layer = null;
        var table = new Table<JsonObject>(
        [
            new(T("wu.col.computer"), c => c.S("name"), c => Ui.Row(6, Ui.Icon("computer"), Ui.Text(c.S("name")))), new(T("wu.col.os"), c => c.S("os")), new(T("wu.col.ou"), c => c.S("ou")),
            new(T("wu.col.state"), StateText, StateCell),
        ])
        {
            Open = c =>
            {
                layer!.Close();
                SetSection("devices");
                OpenComputer(c.S("guid"));
            },
        };
        table.View.MaxHeight = Math.Max(200, Bounds.Height * 0.55);
        table.Show(rows);
        layer = Dialog($"{g.Installed} – {T("wu.devices_n", ("n", rows.Count))}", Ui.Col(6, table.View, Ui.Text(T("wu.dbl"), "faint")),
            left: [Ui.Btn(T("tb.copy"), () => _ = Guard(() => CopyText(string.Join("\r\n", rows.Select(c => c.S("name"))), rows.Count)))]);
    }
}
