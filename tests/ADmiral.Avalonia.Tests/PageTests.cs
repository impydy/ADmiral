using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ADmiral.Core;
using ADmiral.Ui;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Headless;
using Avalonia.VisualTree;
using static ADmiral.Ui.Strings;

namespace ADmiral.Avalonia.Tests;

/// <summary>The pages right of the rail, with the demo domain.</summary>
public sealed partial class WindowTests
{
    [GeneratedRegex(@"^[a-z]{1,8}\.[a-z_0-9.]+$")] private static partial Regex RawKeyRe();

    /// <summary>Open a page, wait for its data, and check that every text has a translation.</summary>
    private static async Task Open(MainWindow w, string section, string? shot = null)
    {
        w.SetSection(section);
        await Settle(700);
        Check(w, shot ?? section);
    }

    private static void Check(MainWindow w, string shot)
    {
        Shot(w, shot);
        var raw = w.GetVisualDescendants().OfType<TextBlock>().Select(t => t.Text ?? "").Where(t => RawKeyRe().IsMatch(t) && t.Split('.')[0] is not ("contoso" or "www" or "smtp")).Distinct().ToList();
        Assert.True(raw.Count == 0, shot + ": " + string.Join(", ", raw));
    }

    private static List<object> Items(MainWindow w, int table = 0) => [.. w.GetVisualDescendants().OfType<DataGrid>().ElementAt(table).ItemsSource.Cast<object>()];
    private static void Escape(MainWindow w) => w.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);

    private async Task Cats(MainWindow w, string name)
    {
        var cats = w.GetVisualDescendants().OfType<ListBox>().Last(l => l.Classes.Contains("cats"));
        for (var i = 0; i < cats.ItemCount; i++)
        {
            cats.SelectedIndex = i;
            await Settle(150);
            Check(w, $"{name}-{i}");
        }
        cats.SelectedIndex = 0;
    }

    [Fact]
    public Task ActivityOfTheOverviewPage() => Run(async w =>
    {
        Heatmap Map() => w.GetVisualDescendants().OfType<Heatmap>().Single();
        void Click(int row, int hour)
        {
            var p = Map().TranslatePoint(Map().CellRect(row, hour).Center, w)!.Value;
            w.MouseMove(p);
            w.MouseDown(p, MouseButton.Left);
            w.MouseUp(p, MouseButton.Left);
        }
        ComboBox Pick(int i) => w.GetVisualDescendants().OfType<ComboBox>().ElementAt(i);
        void Choose(int combo, string id) => Pick(combo).SelectedItem = Pick(combo).Items.OfType<ComboBoxItem>().Single(x => x.Tag as string == id);

        await Settle(700);
        Assert.Equal(7 * 24 + 18, Map().Bounds.Height);
        Click(1, 10);                                                       // Tuesday 10-11
        await Settle();
        Check(w, "activity-list");
        Assert.True(Items(w).Count > 50);
        Escape(w);
        await Settle();
        Choose(0, "compare");
        await Settle();
        Assert.Equal(_service.Fleets().Count, Map().Shown);
        Check(w, "activity-compare");
        Choose(0, "1");
        Choose(1, "90");
        await Settle(500);
        Check(w, "activity-collection");
        Click(0, 10);
        await Settle();
        Assert.InRange(Items(w).Count, 1, 5);
        Escape(w);
        App.ApplyTheme("dark");
        await Settle();
        Choose(0, "all");
        App.ApplyTheme("light");
        await Settle();
        App.ApplyTheme("dark");                                             // the drawn map follows the theme
        await Settle();
        Check(w, "activity-dark");
        App.ApplyTheme("light");

        // a one-row list in a dialog: the horizontal scroll bar must not cover the row
        var wide = new Table<JsonObject>([.. Enumerable.Range(0, 12).Select(i => new Col<JsonObject>("column " + i, _ => new string('x', 40)))]);
        wide.View.MaxHeight = 400;
        wide.Show([new JsonObject()]);
        var one = w.Dialog("one row", wide.View, width: 500);
        await Settle(300);
        Shot(w, "one-row");
        var row = wide.View.GetVisualDescendants().OfType<DataGridRow>().Single();
        var bar = wide.View.GetVisualDescendants().OfType<global::Avalonia.Controls.Primitives.ScrollBar>().First(b => b.Orientation == global::Avalonia.Layout.Orientation.Horizontal && b.IsEffectivelyVisible);
        Assert.True(row.TranslatePoint(new Point(0, row.Bounds.Height), w)!.Value.Y <= bar.TranslatePoint(default, w)!.Value.Y + 0.5);
        one.Close();
    });

    [Fact]
    public Task TheOverviewFitsTheWindowAndTheMapCanBeSwitchedOff() => Run(async w =>
    {
        var start = _service.Fleets().Count;
        for (var i = 0; i < 25; i++) _service.CreateFleet($"Gyűjtemény {i:00}", "static", "", members: [.. _service.Computers().Skip(i * 7).Take(7).Select(c => (string)c["guid"]!)]);
        await w.Reload();
        foreach (var (width, height) in new[] { (960, 620), (1360, 880), (1900, 1040) })
            foreach (var view in new[] { "all", "compare" })
            {
                (w.Width, w.Height) = (width, height);
                w.State.Store.Set("activity", view);
                w.SetSection("overview");
                await Settle(700);
                Check(w, $"overview-{width}-{view}");
                var page = w.GetVisualDescendants().OfType<OverviewPanel>().Single();
                Assert.Empty(page.GetVisualAncestors().OfType<ScrollViewer>());
                var map = page.GetVisualDescendants().OfType<Heatmap>().Single();
                Assert.True(map.TranslatePoint(new Point(0, map.Bounds.Height), page)!.Value.Y <= page.Bounds.Height);
                if (view == "all") Assert.Equal(7, map.Shown);
                else Assert.InRange(map.Shown, 5, start + 24);
                foreach (var list in page.GetVisualDescendants().OfType<FitRows>())
                    for (var i = 0; i < list.Shown; i++)
                        Assert.True(list.Children[i].TranslatePoint(new Point(0, list.Children[i].Bounds.Height), page)!.Value.Y <= page.Bounds.Height + 0.5);
                if (height > 800) Assert.All(page.GetVisualDescendants().OfType<FitRows>(), l => Assert.True(l.Shown >= 3));
            }
        (w.Width, w.Height) = (1360, 880);
        w.SetSection("settings");
        await Settle(500);
        w.GetVisualDescendants().OfType<Border>().Single(b => b.Classes.Contains("snav") && b.Child is TextBlock t && t.Text == Strings.T("s.appearance")).Focus();
        w.KeyPress(Key.Enter, RawInputModifiers.None, PhysicalKey.Enter, null);
        await Settle();
        Check(w, "settings-appearance");
        w.GetVisualDescendants().OfType<CheckBox>().Single(c => c.Content is TextBlock t && t.Text == Strings.T("s.activity_map")).IsChecked = false;
        await ClickText(w, "s.save");
        await Settle(500);
        Assert.False(_service.Settings.ActivityMap);
        await Open(w, "overview", "overview-no-map");
        Assert.Empty(w.GetVisualDescendants().OfType<Heatmap>());
    });

    [Fact]
    public Task TheScrollBarOfTheMenuCoversNoText() => Run(async w =>
    {
        ScrollViewer Scroll() => w.GetVisualDescendants().OfType<Border>().Where(b => b.Classes.Contains("rail-it")).Select(b => b.FindAncestorOfType<ScrollViewer>()).First(v => v is not null)!;
        double Rail() => Scroll().FindAncestorOfType<Border>()!.Bounds.Width;
        async Task Size(int height)
        {
            (w.Width, w.Height) = (960, height);
            await Settle();
        }
        void Fits()
        {
            var s = Scroll();
            foreach (var c in s.GetVisualDescendants().Where(v => v is TextBlock or SvgView && v.FindAncestorOfType<global::Avalonia.Controls.Primitives.ScrollBar>() is null).Cast<Control>())
                Assert.True(c.TranslatePoint(new Point(c.DesiredSize.Width - c.Margin.Left - c.Margin.Right, 0), s)!.Value.X <= s.Viewport.Width + 0.5, (c as TextBlock)?.Text ?? "icon");
        }
        await Size(880);
        Assert.Equal(188, Rail());
        Fits();
        await Size(620);
        Assert.True(Scroll().Extent.Height > Scroll().Viewport.Height);
        Assert.True(Rail() > 188);
        Fits();
        Check(w, "rail-low");
        w.State.Store.Set("rail.collapsed", true);
        Invoke(w, "RenderRail");
        await Settle();
        Fits();
        Check(w, "rail-low-folded");
        w.State.Store.Set("rail.collapsed", false);
        Invoke(w, "RenderRail");
        List<string> bad = [];
        foreach (var section in new[] { "settings", "users", "printers", "software", "vulns", "winupdates", "deployments", "chains", "packages", "remote", "message", "devices" })
        {
            await Open(w, section, "low-" + section);
            // the title line of the page: nothing outside the window, nothing on the title
            var title = w.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.FontSize == 18 && t.IsEffectivelyVisible);
            if (title?.FindAncestorOfType<DockPanel>() is not { } head) continue;
            var end = title.TranslatePoint(new Point(title.Bounds.Width, 0), w)!.Value.X;
            foreach (var c in head.GetVisualDescendants().Where(v => v is global::Avalonia.Controls.Button or TextBox).Cast<Control>().Where(c => c.IsEffectivelyVisible))
            {
                double x0 = c.TranslatePoint(default, w)!.Value.X, x1 = x0 + c.Bounds.Width;
                if (x0 < end || x1 > w.Bounds.Width) bad.Add($"{section}: {Math.Round(x0)}-{Math.Round(x1)}, title ends at {Math.Round(end)}");
            }
        }
        Assert.True(bad.Count == 0, string.Join("\n", bad));
        w.SetSection("deployments");
        await Settle(500);
        var bar = w.GetVisualDescendants().OfType<TwoSides>().Single();
        Assert.False(bar.Children[0].Bounds.Intersects(bar.Children[1].Bounds));
        Assert.All(bar.Children, c => Assert.True(c.Bounds.Right <= bar.Bounds.Width + 0.5));
        w.SetSection("winupdates");
        await Settle(500);
        var scroller = w.GetVisualDescendants().OfType<ScrollViewer>().First(v => v.Content is StackPanel p && p.Children[0] is WrapPanel);
        Assert.All(((WrapPanel)((StackPanel)scroller.Content!).Children[0]).Children, c => Assert.True(c.Bounds.Right <= scroller.Viewport.Width + 0.5));
        await Size(880);
        Assert.Equal(188, Rail());
    });

    [Fact]
    public Task UsersAreListedAndOpen() => Run(async w =>
    {
        await Open(w, "users");
        Assert.Equal(_service.Users().Count, Items(w).Count);
        Invoke(w, "OpenUser", ((JsonObject)Items(w)[0]).S("key"));
        await Settle(500);
        await Cats(w, "user");
        Escape(w);
        var n = _service.Users().Count;
        var task = w.RemoveUsers([(JsonObject)Items(w)[0]]);
        await Settle();
        await ClickText(w, "u.remove", last: true);
        Assert.True(await task);
        Assert.Equal(n - 1, _service.Users().Count);
    });

    [Fact]
    public Task SoftwareAndVulnerabilitiesOpen() => Run(async w =>
    {
        await Open(w, "software");
        Assert.Equal(_service.SoftwareList().Count, Items(w).Count);
        _service.RefreshVulns();
        Invoke(w, "OpenSoftware", ((JsonObject)Items(w)[0]).S("key"));
        await Settle(500);
        await Cats(w, "software");
        Escape(w);
        await Open(w, "vulns");
        var rows = Items(w).Cast<JsonObject>().ToList();
        Assert.NotEmpty(rows);
        var scores = rows.Select(v => v.Num("score") ?? -1).ToList();
        Assert.Equal(scores.OrderDescending(), scores);
        w.OpenVuln(rows[0].S("cve"));
        await Settle(500);
        Check(w, "vuln");
    });

    [Fact]
    public Task WindowsUpdatesShowTheBuilds() => Run(async w =>
    {
        _service.RefreshUpdates();
        await Open(w, "winupdates");
        Assert.Equal(_service.Computers().Count, Items(w, 1).Sum(g => ((System.Collections.ICollection)g.GetType().GetProperty("Computers")!.GetValue(g)!).Count) + J.Obj(_service.WinUpdates()).Kids("computers").Count(c => !c.Truthy("installed")));
    });

    [Fact]
    public Task PrintersCanBeAddedAndShowTheirHistory() => Run(async w =>
    {
        await Open(w, "printers");
        var before = _service.PrinterList().Count;
        await Click(w, "pr.add");
        await Settle();
        var box = w.GetVisualDescendants().OfType<TextBox>().Last(t => t.IsFocused);
        box.Text = "192.0.2.77";
        Check(w, "printer-add");
        await ClickText(w, "d.add");
        for (var i = 0; i < 40 && Shows(w, Strings.T("pr.title_add")); i++) await Settle();          // the new printer is read right away
        await Settle(3000);
        Assert.Equal(before + 1, _service.PrinterList().Count);
        Check(w, "printers-2");
        await Click(w, "pr.scan");
        await Settle();
        Check(w, "printer-scan");
        Escape(w);
        for (var i = 0; i < 20; i++)
            _service.Store.SavePrinterSample("192.0.2.77", DateTime.Today.AddDays(i - 20).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), 12000 + i * 35, [90 - i * 2, 70 - i, 60, 55 - i / 2]);
        Invoke(w, "PrinterHistory", (JsonObject)Items(w)[0]);
        await Settle(500);
        Check(w, "printer-history");
    });

    [Fact]
    public Task RemoteAssistanceFindsAUser() => Run(async w =>
    {
        var u = J.List(_service.Users())[0];
        await Open(w, "remote");
        w.GetVisualDescendants().OfType<TextBox>().First(t => t.PlaceholderText == Strings.T("ra.search_user")).Text = u.S("name");
        await Settle(500);
        Check(w, "remote-search");
        Assert.Contains(Items(w).Cast<JsonObject>(), x => x.S("key") == u.S("key"));
    });

    [Fact]
    public Task AMessageIsSentAndTheFormStartsOver() => Run(async w =>
    {
        await Open(w, "message", "message-empty");
        w.GetVisualDescendants().OfType<TextBox>().First(t => t.AcceptsReturn).Text = "Karbantartás 17 órakor";
        await ClickText(w, "dp.all");
        await Settle();
        Check(w, "message-all");
        await ClickText(w, "msg.send");
        await Settle(500);
        Assert.Empty(_service.MessageHistory());                       // nothing is sent before the confirmation
        await ClickText(w, "d.ok", last: true);
        await Settle(4000);
        Assert.Single(_service.MessageHistory());
        Assert.Equal("", w.GetVisualDescendants().OfType<TextBox>().First(t => t.AcceptsReturn).Text ?? "");
        Check(w, "message-sent");
    });

    private void AddInstaller(string id = "Manual.7-Zip", string file = "7z2408-x64.msi")
    {
        using var up = _service.UploadPackage(id, file, "24.08", "7-Zip");
        up.Write(Encoding.ASCII.GetBytes("not a real installer"));
        up.Commit();
    }

    [Fact]
    public Task PackagesOpenAndAChainIsEdited() => Run(async w =>
    {
        AddInstaller();
        await Open(w, "packages");
        w.GetVisualDescendants().OfType<Border>().First(b => b.Classes.Contains("fold")).Focus();
        w.KeyPress(Key.Enter, RawInputModifiers.None, PhysicalKey.Enter, null);
        await Settle();
        Check(w, "packages-open");
        Assert.Contains(w.GetVisualDescendants().OfType<TextBlock>(), t => t.Text == "7z2408-x64.msi");

        _service.PackageCreate("Chain.Proba", "Próba", kind: "chain");
        await Open(w, "chains");
        await ClickText(w, "ch.edit");
        await Settle();
        foreach (var t in Chain.StepTypes) await ClickText(w, "ch.type." + t);
        await Settle();
        Check(w, "chain-editor");
        Escape(w);
        await Settle();
        await ClickText(w, "ch.edit");
        await Settle();
        await ClickText(w, "ch.type.install");
        await ClickText(w, "ch.type.wait");
        await Settle();
        await ClickText(w, "d.save");
        await Settle(700);
        var steps = J.Obj(_service.PackagesStatus()).Kids("packages").First(p => p.S("id") == "Chain.Proba").Kids("steps");
        Assert.Equal(["install", "wait"], steps.Select(s => s.S("type")));
        Assert.Equal("/qn /norestart", steps[0].S("args"));
        Check(w, "chains");
    });

    [Fact]
    public Task ADeploymentNeedsAConfirmationAndIsFollowed() => Run(async w =>
    {
        AddInstaller();
        var guids = _service.Computers().Take(4).Select(c => (string)c["guid"]!).ToList();
        await Open(w, "deployments", "deployments-empty");
        await w.DeployDialog("Manual.7-Zip", J.Obj(_service.PackagesStatus()).Kids("packages").First(p => p.S("id") == "Manual.7-Zip").Kids("files")[0].S("path"), guids);
        await Settle();
        Check(w, "deploy-dialog");
        await ClickText(w, "dp.start");
        await Settle(500);
        Check(w, "deploy-confirm");
        Assert.Empty(_service.Store.Deployments());
        await ClickText(w, "d.ok", last: true);
        await Settle(5000);
        var d = J.Obj(_service.Store.Deployment((long)J.List(_service.Store.Deployments())[0].Num("id")!));
        Assert.Equal(guids.Order(), d.Kids("targets").Select(x => x.S("guid")).Order());
        Assert.Equal(4, Items(w, 1).Count);
        Check(w, "deployments");
    });

    [Fact]
    public Task HardwareSchedulesAndUninstallPagesWork() => Run(async w =>
    {
        await Open(w, "hardware");
        Assert.Equal(_service.HardwareReport().Count, Items(w).Count);
        w.OpenComputer(((JsonObject)Items(w)[0]).S("guid"));
        await Settle(500);
        await Cats(w, "hw-computer");
        Escape(w);
        await Settle();

        await Open(w, "schedules", "schedules-empty");
        AddInstaller();
        var guids = _service.Computers().Take(2).Select(c => (string)c["guid"]!).ToList();
        var path = J.Obj(_service.PackagesStatus()).Kids("packages").First(p => p.S("id") == "Manual.7-Zip").Kids("files")[0].S("path");
        await w.ScheduleDialog(null, new MainWindow.SchedulePrefill("install", "Manual.7-Zip", path, guids, []));
        await Settle();
        Check(w, "schedule-dialog");
        await ClickText(w, "d.save", last: true);
        await Settle(800);
        var s = Assert.Single(_service.ScheduleList());
        Assert.Equal("install", s["action"]);
        Assert.Equal("weekly", s["repeat"]);
        Assert.Equal(guids.Order(), ((List<string>)s["computers"]!).Order());
        Assert.NotNull(s["next_run"]);
        Assert.Single(Items(w));
        Check(w, "schedules");

        await Open(w, "software");
        var program = (JsonObject)Items(w).OrderByDescending(r => ((JsonObject)r).Num("devices")).First();
        w.UninstallDialog(J.Obj(_service.SoftwareDetail(program.S("key"))), () => { });
        await Settle(500);
        Check(w, "uninstall-dialog");
        Assert.Empty(_service.Store.Deployments());
        Escape(w);
    });

    [Fact]
    public Task TheCalendarIsDrawnInBothThemes() => Run(async w =>
    {
        foreach (var theme in new[] { "light", "dark" })
        {
            App.ApplyTheme(theme);
            var cal = new Calendar { DisplayDate = new DateTime(2026, 12, 1), SelectedDate = new DateTime(2026, 12, 1) };
            var layer = w.Dialog("calendar", cal, width: 340);
            await Settle(300);
            Shot(w, "calendar-" + theme);
            Assert.True(cal.Bounds.Height > 200);
            layer.Close();
        }
        App.ApplyTheme("light");
    });

    [Fact]
    public Task QuickSearchAndSavedSearchesOpenWhatTheyFind() => Run(async w =>
    {
        var pc = w.State.Computers.First(c => c.Inv is not null);
        w.KeyPress(Key.K, RawInputModifiers.Control, PhysicalKey.K, null);
        await Settle(800);                                            // users, software and printers are read in the background
        var box = w.GetVisualDescendants().OfType<TextBox>().Last(t => t.IsEffectivelyVisible);
        Check(w, "quick-search-empty");
        box.Text = pc.Name;
        await Settle(200);
        Check(w, "quick-search");
        Assert.Contains(w.SearchHits(pc.Name, MainWindow.SearchSources.None), h => h.Title == pc.Name);
        Assert.Contains(w.SearchHits("7-zip", new([], J.List(_service.SoftwareList()), [])), h => h.Icon == "apps");
        Assert.Contains(w.SearchHits(T("nav.hardware"), MainWindow.SearchSources.None), h => h.Title == T("nav.hardware"));
        box.RaiseEvent(new KeyEventArgs { RoutedEvent = InputElement.KeyDownEvent, Key = Key.Enter, Source = box });
        await Settle(600);
        Assert.Contains(w.GetVisualDescendants().OfType<TextBlock>(), t => t.IsEffectivelyVisible && t.Text?.StartsWith(pc.Name + " – ", StringComparison.Ordinal) == true);
        Escape(w);
        await Settle();

        w.Go("os:" + w.State.Computers.First(c => c.S("os").Length > 0).S("os"));
        await Settle();
        w.GetVisualDescendants().OfType<TextBox>().Single(t => t.PlaceholderText == T("page.filter")).Text = "APP";
        await Settle(300);
        w.SaveSearchDialog();
        await Settle();
        Check(w, "save-search");
        await ClickText(w, "d.save", last: true);
        var saved = Assert.Single(w.SavedSearches);
        Assert.Equal("APP", saved.Filter);
        w.Go("all");
        await Settle();
        w.ApplySaved(saved);
        await Settle(400);
        Assert.Equal(saved.Node, w.State.Node);
        Assert.Equal("APP", w.State.Filter);
        Assert.All(Items(w).Cast<Comp>(), c => Assert.Contains("APP", c.Name + c.S("ip") + c.S("os") + c.I("model") + c.Ou + c.S("description"), StringComparison.OrdinalIgnoreCase));
        Assert.Contains(w.SearchHits("", MainWindow.SearchSources.None), h => h.Title == saved.Name);
        w.SavedSearches = [];
    });

    [Fact]
    public Task ReportsAreScheduledAndTheMailSettingsShow() => Run(async w =>
    {
        await Open(w, "reports", "reports-empty");
        w.ReportDialog(null);
        await Settle();
        Check(w, "report-dialog");
        var to = w.GetVisualDescendants().OfType<TextBox>().Single(t => t.AcceptsReturn && t.IsEffectivelyVisible);
        to.Text = "it@contoso.local, boss@contoso.local";
        await ClickText(w, "d.save", last: true);
        await Settle(600);
        var s = Assert.Single(_service.ReportScheduleList());
        Assert.Equal(["it@contoso.local", "boss@contoso.local"], s.Recipients);
        Assert.Equal("computers", s.Report);
        Assert.NotNull(s.NextRun);
        Assert.Single(Items(w));
        Assert.True(Shows(w, "it@contoso.local, boss@contoso.local"));
        Check(w, "reports");
        w.ReportDialog(null, downloadOnly: true);
        await Settle();
        Check(w, "report-download");
        Escape(w);
        _service.DeleteReportSchedule(s.Id);

        w.SetSection("settings");
        await Settle(500);
        w.GetVisualDescendants().OfType<Border>().Single(b => b.Classes.Contains("snav") && b.Child is TextBlock t && t.Text == T("s.mail")).Focus();
        w.KeyPress(Key.Enter, RawInputModifiers.None, PhysicalKey.Enter, null);
        await Settle();
        Assert.Contains(w.GetVisualDescendants().OfType<TextBlock>(), t => t.IsEffectivelyVisible && t.Text == T("s.mail_host"));
        Check(w, "settings-mail");
    });

    [Fact]
    public Task NothingIsChosenInANewDeployment() => Run(async w =>
    {
        AddInstaller();
        await w.DeployDialog();
        await Settle();
        Assert.DoesNotContain(w.GetVisualDescendants().OfType<CheckBox>(), c => c.IsChecked == true);
        Assert.False(w.GetVisualDescendants().OfType<Button>().First(b => Label(b) == Strings.T("dp.start")).IsEnabled);
    });

    [Fact]
    public void ThePrintedPageIsAPdf()
    {
        var rows = Enumerable.Range(1, 200).Select(i => (IReadOnlyList<string>)[$"Alkalmazás {i}", "árvíztűrő tükörfúrógép " + new string('x', i), "1.0"]).ToList();
        var pdf = PrintPdf.Render("PC-01", "Alkalmazások", ["pc-01.contoso.local"], "Nyomtatva", [new PrintContent(["Név", "Leírás", "Verzió"], rows), new PrintContent(null, [["Általános"], ["Név", "PC-01"]])]);
        Assert.Equal("%PDF", Encoding.ASCII.GetString(pdf, 0, 4));
        if (Environment.GetEnvironmentVariable("ADMIRAL_SHOTS") is { Length: > 0 } dir) File.WriteAllBytes(Path.Combine(dir, "print.pdf"), pdf);
    }

    [Fact]
    public Task EveryComputerPagePrints() => Run(async w =>
    {
        var before = Directory.GetDirectories(Path.GetTempPath(), "admiral-print-*").ToHashSet();
        w.Go("all");
        w.OpenComputer(w.State.Computers.First(x => x.Inv is not null && x.Online == true && !x.IsServer).Guid);
        await Settle();
        var cats = w.GetVisualDescendants().OfType<ListBox>().First(l => l.Classes.Contains("cats"));
        for (var i = 0; i < cats.ItemCount; i++)
        {
            cats.SelectedIndex = i;
            await Settle(60);
            await ClickText(w, "cw.print");
            await Settle(250);
        }
        var made = Directory.GetDirectories(Path.GetTempPath(), "admiral-print-*").Except(before).SelectMany(Directory.GetFiles).ToList();
        Assert.Equal(cats.ItemCount, made.Count);
        w.KeyPress(Key.P, RawInputModifiers.Control, PhysicalKey.P, null);                 // the same as the button
        await Settle(250);
        Assert.Equal(cats.ItemCount + 1, Directory.GetDirectories(Path.GetTempPath(), "admiral-print-*").Except(before).Count());
        if (Environment.GetEnvironmentVariable("ADMIRAL_SHOTS") is { Length: > 0 } dir) foreach (var (f, i) in made.OrderBy(File.GetLastWriteTimeUtc).Select((f, i) => (f, i))) File.Copy(f, Path.Combine(dir, $"print-{i}.pdf"), true);
        Assert.All(made, f => Assert.True(new FileInfo(f).Length > 1000));
        w.Close();
        Assert.DoesNotContain(Directory.GetDirectories(Path.GetTempPath(), "admiral-print-*"), d => !before.Contains(d));
    });

    private static string Label(Button b) => b.Content is Control c ? string.Concat(c.GetVisualDescendants().Prepend(c).OfType<TextBlock>().Select(t => t.Text)) : b.Content as string ?? "";

    /// <summary>Press the first (or last) enabled visible button with this text.</summary>
    private static async Task ClickText(MainWindow w, string key, bool last = false)
    {
        var all = w.GetVisualDescendants().OfType<Button>().Where(b => b.IsEffectivelyVisible && b.IsEffectivelyEnabled && Label(b) == Strings.T(key)).ToList();
        Assert.True(all.Count > 0, "no button: " + key);
        (last ? all[^1] : all[0]).RaiseEvent(new global::Avalonia.Interactivity.RoutedEventArgs(global::Avalonia.Controls.Button.ClickEvent));
        await Settle(80);
    }

    private static void Invoke(MainWindow w, string method, params object[] args) =>
        typeof(MainWindow).GetMethod(method, System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.Invoke(w, args);
}
