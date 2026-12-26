using ADmiral.Core;
using ADmiral.Ui;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.LogicalTree;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace ADmiral.Avalonia.Tests;

/// <summary>The real window with the demo domain, without a display.</summary>
public sealed partial class WindowTests : IDisposable
{
    private static readonly HeadlessUnitTestSession Session = HeadlessUnitTestSession.StartNew(typeof(HeadlessApp));
    private readonly string _home = Directory.CreateTempSubdirectory("admiral-window-").FullName;
    private readonly AdmiralService _service;

    public static class HeadlessApp
    {
        public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UseSkia().UseHarfBuzz().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
    }

    public WindowTests()
    {
        _service = DesktopLogic.BuildService(_home, demo: true, applyProcessSettings: false);
        _service.DemoDelayScale = 0;
        _service.UpdateSettings(new System.Text.Json.Nodes.JsonObject { ["appupdate"] = new System.Text.Json.Nodes.JsonObject { ["enabled"] = false } });
        _service.SyncAd();
        _service.FullScan();
        _service.CreateFleet("Pilot gépek", "static", "teszt", members: [.. _service.Computers().Take(5).Select(c => (string)c["guid"]!)]);
    }

    public void Dispose()
    {
        _service.Dispose();
        try { Directory.Delete(_home, true); }
        catch (IOException) { }
    }

    private Task Run(Func<MainWindow, Task> test) => Session.Dispatch(async () =>
    {
        var w = new MainWindow(new AppState(_service, new UiStore(null)));
        w.Show();
        await w.Ready;
        await Settle();
        try { await test(w); }
        finally { w.Close(); }
        return 0;
    }, CancellationToken.None);

    private static async Task Settle(int ms = 300)
    {
        await Task.Delay(ms);
        Dispatcher.UIThread.RunJobs();
    }

    private static void Shot(MainWindow w, string name)
    {
        if (Environment.GetEnvironmentVariable("ADMIRAL_SHOTS") is not { Length: > 0 } dir) return;
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        w.CaptureRenderedFrame()?.Save(Path.Combine(dir, name + ".png"));
    }

    private static DataGrid Grid(MainWindow w) => w.GetVisualDescendants().OfType<DataGrid>().First();
    private static bool Shows(MainWindow w, string text) => w.GetVisualDescendants().OfType<TextBlock>().Any(t => t.IsEffectivelyVisible && t.Text == text);

    [Fact]
    public Task EveryIconIsParsed() => Run(_ =>
    {
        Assert.True(Svg.IconNames.Count() > 60);
        Assert.All(Svg.IconNames, n => Assert.NotEmpty(Svg.Icon(n).Shapes));
        Assert.All(new[] { "logo.svg", "favicon.svg", "kofi.svg" }, n => Assert.NotEmpty(Svg.File(n).Shapes));
        return Task.CompletedTask;
    });

    [Fact]
    public Task PagesShowTheData() => Run(async w =>
    {
        Assert.True(Shows(w, Strings.T("w.computers")));
        Assert.True(Shows(w, _service.Computers().Count.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        Shot(w, "overview");

        w.Go("all");
        await Settle();
        Assert.Equal(_service.Computers().Count, Grid(w).ItemsSource.Cast<object>().Count());
        Shot(w, "devices");

        w.Go("b:servers");
        await Settle();
        Assert.All(Grid(w).ItemsSource.Cast<Comp>(), c => Assert.True(c.IsServer));

        w.Go("my");
        await Settle();
        Assert.True(Shows(w, "Pilot gépek"));
        Shot(w, "collections");

        w.Go("log");
        await Settle();
        Assert.NotEmpty(Grid(w).ItemsSource.Cast<object>());
        Shot(w, "log");

    });

    [Fact]
    public Task SelectionFilterAndSortWork() => Run(async w =>
    {
        w.Go("all");
        await Settle();
        var grid = Grid(w);
        var rows = grid.ItemsSource.Cast<Comp>().ToList();
        Assert.Equal(rows.OrderBy(c => c.Name.ToLowerInvariant(), StringComparer.Ordinal).Select(c => c.Guid), rows.Select(c => c.Guid));
        grid.SelectedItems.Add(rows[1]);
        grid.SelectedItems.Add(rows[3]);
        Assert.Equal(new[] { rows[1].Guid, rows[3].Guid }.Order(), w.State.Selected.Order());
        Shot(w, "selected");

        await w.Reload();                                                   // the selection survives a refresh
        await Settle();
        Assert.Equal(2, Grid(w).SelectedItems.Count);

        w.State.Filter = "sql";
        Assert.All(w.State.List(), c => Assert.Contains("SQL", c.Name + c.Ou, StringComparison.OrdinalIgnoreCase));
        w.Go("f:1");                                                        // another node: no selection, no filter left over
        Assert.Empty(w.State.Selected);
        Assert.Equal(5, w.State.List().Count);
    });

    private static T Tagged<T>(MainWindow w, string label) where T : Control =>
        (T)w.GetLogicalDescendants().OfType<StackPanel>().First(p => p.Children.Count == 2 && p.Children[0] is TextBlock t && t.Text == Strings.T(label) && p.Children[1] is T).Children[1];

    private static Button Button(MainWindow w, string label) =>
        w.GetVisualDescendants().OfType<Button>().First(b => b.IsEffectivelyVisible && (b.Content as string == Strings.T(label) || b.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == Strings.T(label))));

    private static async Task Click(MainWindow w, string label)
    {
        Button(w, label).RaiseEvent(new global::Avalonia.Interactivity.RoutedEventArgs(global::Avalonia.Controls.Button.ClickEvent));
        await Settle();
    }

    private static async Task PickOu(MainWindow w, string name)
    {
        var tree = w.GetVisualDescendants().OfType<TreeView>().Last();
        var top = (TreeViewItem)tree.Items[0]!;
        tree.SelectedItem = top.Items.OfType<TreeViewItem>().First(i => i.Header as string == name);
        await Click(w, "ad.add");
    }

    [Fact]
    public Task SeveralOusAreSavedAsACollection() => Run(async w =>
    {
        _ = w.OuPickerDialog();
        await Settle();
        await PickOu(w, "Lab");
        await PickOu(w, "Workstations");
        await PickOu(w, "Lab");                                                            // once only
        Assert.Equal(2, w.GetVisualDescendants().OfType<CheckBox>().Count(c => c.Content as string == Strings.T("ad.below")));
        w.GetVisualDescendants().OfType<CheckBox>().Last(c => c.Content as string == Strings.T("ad.below")).IsChecked = true;   // Workstations with its sub-OUs
        w.GetVisualDescendants().OfType<TextBox>().First(b => b.PlaceholderText == Strings.T("ad.fleet_name")).Text = "Labor és munkaállomások";
        Shot(w, "ou-picker");
        await Click(w, "ad.save_fleet");
        await Settle();
        var fleet = _service.GetFleet("Labor és munkaállomások");
        var members = _service.FleetMembers((long)fleet["id"]!);
        Assert.Equal(_service.Computers().Count(c => (string)c["ou"]! == "contoso.local/Lab" || ((string)c["ou"]!).StartsWith("contoso.local/Workstations/", StringComparison.Ordinal)), members.Count);
        Assert.NotEmpty(members);
    });

    [Fact]
    public Task ReadScopeIsChosenInTheSettings() => Run(async w =>
    {
        w.SetSection("settings");
        await Settle();
        var page = (SettingsPage)typeof(MainWindow).GetField("_settings", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(w)!;
        page.Show("connections", "directory");
        await Settle();
        Shot(w, "settings-scope");
        await Click(w, "s.scope_pick");
        await Settle();
        await PickOu(w, "Servers");
        w.GetVisualDescendants().OfType<CheckBox>().Last(c => c.Content as string == Strings.T("ad.below")).IsChecked = true;
        await Click(w, "d.ok");
        await Click(w, "s.save");
        Assert.Equal([$"OU=Servers,{Demo.Domain}"], _service.Settings.Ldap.ScopeTrees);
        Assert.Empty(_service.Settings.Ldap.ScopeOus);
        await Click(w, "s.scope_clear");
        await Click(w, "s.save");
        Assert.Empty(_service.Settings.Ldap.ScopeTrees);
    });

    [Fact]
    public Task UsersComeFromTheirOwnScope() => Run(async w =>
    {
        w.SetSection("settings");
        await Settle();
        var page = (SettingsPage)typeof(MainWindow).GetField("_settings", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(w)!;
        page.Show("connections", "directory");
        await Settle();
        var pick = w.GetVisualDescendants().OfType<global::Avalonia.Controls.Button>().Last(b => b.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == Strings.T("s.scope_pick")));
        pick.RaiseEvent(new global::Avalonia.Interactivity.RoutedEventArgs(global::Avalonia.Controls.Button.ClickEvent));
        await Settle();
        await PickOu(w, "Users");
        await PickOu(w, "Lab");
        await Click(w, "d.ok");
        Shot(w, "settings-user-scope");
        await Click(w, "s.save");
        Assert.Equal([$"OU=Users,{Demo.Domain}", $"OU=Lab,{Demo.Domain}"], _service.Settings.Ldap.UserScopeOus);
        Assert.Empty(_service.Settings.Ldap.ScopeOus);

        w.SetSection("users");
        await Settle();
        await Click(w, "u.import");
        await Settle();
        await PickOu(w, "Users");
        Shot(w, "users-ou-picker");
        Assert.True(Shows(w, Strings.T("ad.title_users")));
        await Click(w, "ad.import_ous");
        await Settle(1500);
        Assert.Contains(_service.Store.AdUsers().Values, u => Db.Truthy(u["imported"]));
    });

    [Fact]
    public Task LentStickShowsWhereItWas() => Run(async w =>
    {
        w.SetSection("usb");
        await Settle();
        Assert.True(Shows(w, Strings.T("usb.empty")));
        await Click(w, "usb.add");
        await Settle();
        await Click(w, "usb.read_local");
        await Settle(600);
        w.GetVisualDescendants().OfType<TextBox>().First(b => b.Text?.StartsWith("SanDisk", StringComparison.Ordinal) == true).Text = "Kék pendrive";
        Shot(w, "usb-add");
        await Click(w, "d.add");
        await Settle();
        var row = Assert.Single(_service.UsbWatches());
        Assert.Equal("Kék pendrive", row["name"]);
        Assert.True((int)row["computers"]! > 0);
        Shot(w, "usb");
        await Click(w, "usb.seen");
        await Settle();
        Shot(w, "usb-seen");
        await Click(w, "d.cancel");
        await Click(w, "usb.history");
        await Settle();
        Assert.True(Shows(w, Strings.T("usb.where")));
        Shot(w, "usb-history");
    });

    [Fact]
    public Task SavingUntouchedSettingsChangesNothing() => Run(async w =>
    {
        static string Json(object o) => System.Text.Json.JsonSerializer.Serialize(o);
        var before = Json(_service.SettingsView());
        w.SetSection("settings");
        await Settle();
        await Click(w, "s.save");
        Assert.Equal(before, Json(_service.SettingsView()));
    });

    [Fact]
    public Task SettingsAreSavedAndSecretsStayHidden() => Run(async w =>
    {
        w.SetSection("settings");
        await Settle();
        Tagged<TextBox>(w, "s.msg_keep").Text = "77";
        Tagged<TextBox>(w, "s.cmrc_path").Text = "\"C:\\Tools\\CmRcViewer.exe\"";   // as Explorer copies a path
        Tagged<TextBox>(w, "s.stale").Text = "";                  // emptied: the number in use stays
        Tagged<TextBox>(w, "s.proxy_url").Text = "http://proxy.contoso.local:8080";
        Tagged<TextBox>(w, "s.proxy_user").Text = "svc";
        Tagged<TextBox>(w, "s.proxy_pw").Text = "titok-123";
        var stale = _service.Settings.StaleDays;
        await Click(w, "s.save");
        Assert.Equal(77, _service.Settings.Messages.HistoryKeep);
        Assert.Equal(@"C:\Tools\CmRcViewer.exe", _service.Settings.Remote.CmRcPath);
        Assert.Equal(stale, _service.Settings.StaleDays);
        Assert.Equal("titok-123", _service.Settings.Proxy.Password);
        var pw = Tagged<TextBox>(w, "s.proxy_pw");
        Assert.True(string.IsNullOrEmpty(pw.Text));
        Assert.Equal(Strings.T("s.pw_saved"), pw.PlaceholderText);

        await Click(w, "s.save");                                                             // an empty field keeps the password
        Assert.Equal("titok-123", _service.Settings.Proxy.Password);
    });

    [Fact]
    public Task AnInvalidSettingIsRefusedAndWhatWasTypedStays() => Run(async w =>
    {
        w.SetSection("settings");
        await Settle();
        var keep = _service.Settings.Messages.HistoryKeep;
        Tagged<TextBox>(w, "s.msg_keep").Text = "sok";
        await Click(w, "s.save");
        Assert.Equal(keep, _service.Settings.Messages.HistoryKeep);
        Assert.Equal("sok", Tagged<TextBox>(w, "s.msg_keep").Text);
        await w.Reload();                                                                     // a finished job must not clear the form
        Assert.Equal("sok", Tagged<TextBox>(w, "s.msg_keep").Text);
    });

    [Fact]
    public Task AnUntrustedPacNeedsAnExplicitYes() => Run(async w =>
    {
        w.SetSection("settings");
        await Settle();
        var box = w.GetLogicalDescendants().OfType<CheckBox>().First(c => c.Content is TextBlock t && t.Text == Strings.T("s.proxy_untrusted_pac"));
        box.IsChecked = true;
        await Settle();
        w.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
        await Settle();
        Assert.False(box.IsChecked);
    });

    [Fact]
    public Task EverySettingsGroupRenders() => Run(async w =>
    {
        w.SetSection("settings");
        await Settle();
        foreach (var g in new[] { "general", "connections", "inventory", "security", "deploy", "troubleshoot", "appupd" })
        {
            var item = w.GetVisualDescendants().OfType<Border>().First(b => b.Classes.Contains("snav") && b.Child is TextBlock t && t.Text == Strings.T(g == "appupd" ? "s.appupd" : "sg." + g));
            item.RaiseEvent(new KeyEventArgs { RoutedEvent = InputElement.KeyDownEvent, Key = Key.Enter });
            await Settle();
            if (g == "troubleshoot") await Click(w, "s.logs_show");
            Assert.Contains("sel", item.Classes);
            Shot(w, "settings-" + g);
        }
    });

    private static T Visible<T>(MainWindow w, Func<T, bool>? match = null) where T : Control => w.GetVisualDescendants().OfType<T>().First(c => c.IsEffectivelyVisible && (match is null || match(c)));

    [Fact]
    public Task ADynamicCollectionIsCreatedWithItsRules() => Run(async w =>
    {
        w.Go("all");
        await Settle();
        await Click(w, "tb.new_coll");
        Tagged<TextBox>(w, "coll.name").Text = "SQL gépek";
        var value = w.GetVisualDescendants().OfType<AutoCompleteBox>().Single();
        value.Text = "nincs ilyen";
        await Settle(700);
        value.Text = "Servers";
        await Settle(900);
        Shot(w, "coll-dynamic");
        Assert.Contains(w.GetVisualDescendants().OfType<TextBlock>(), t => t.IsEffectivelyVisible && string.Concat(t.Inlines?.OfType<global::Avalonia.Controls.Documents.Run>().Select(r => r.Text) ?? []).Contains("online", StringComparison.Ordinal));
        await Click(w, "d.create");
        await Settle(600);
        var f = _service.Fleets().Single(x => (string)x["name"]! == "SQL gépek");
        Assert.Equal("dynamic", f["kind"]);
        Assert.Equal("f:" + f["id"], w.State.Node);
        Assert.Equal((int)f["count"]!, Grid(w).ItemsSource.Cast<object>().Count());
        Assert.All(Grid(w).ItemsSource.Cast<Comp>(), c => Assert.Contains("Servers", c.Ou, StringComparison.Ordinal));
    });

    [Fact]
    public Task EditingAStaticCollectionChangesItsMembers() => Run(async w =>
    {
        w.Go("f:1");
        await Settle();
        await Click(w, "page.edit");
        Shot(w, "coll-static");
        var lists = w.GetVisualDescendants().OfType<ListBox>().Where(l => l.IsEffectivelyVisible && l.SelectionMode.HasFlag(SelectionMode.Multiple)).ToList();
        lists[1].SelectedItems!.Add(lists[1].Items[0]!);
        w.GetVisualDescendants().OfType<Button>().First(b => b.IsEffectivelyVisible && b.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == "‹ " + Strings.T("dl.remove"))).RaiseEvent(new global::Avalonia.Interactivity.RoutedEventArgs(global::Avalonia.Controls.Button.ClickEvent));
        await Settle();
        await Click(w, "d.save");
        await Settle(500);
        Assert.Equal(4, (int)_service.Fleets().Single()["count"]!);
        Assert.Equal("Pilot gépek", _service.Fleets().Single()["name"]);
    });

    [Fact]
    public Task AnUntouchedEditorChangesNothing() => Run(async w =>
    {
        var rules = new System.Text.Json.Nodes.JsonObject { ["match"] = "any", ["conditions"] = System.Text.Json.Nodes.JsonNode.Parse("""[{"field":"online","op":"is","value":false},{"field":"memory_gb","op":"gte","value":8},{"field":"model","op":"not_empty"}]""") };
        var id = (long)_service.CreateFleet("Vegyes", "dynamic", "leírás", rules, "CN=x,DC=contoso,DC=local")["id"]!;
        string Json() => System.Text.Json.JsonSerializer.Serialize(_service.GetFleet(id).Where(kv => kv.Key != "updated").ToDictionary());
        var before = Json();
        await w.Reload();
        w.Go("f:" + id);
        await Settle();
        await Click(w, "page.edit");
        Shot(w, "coll-edit");
        await Click(w, "d.save");
        await Settle(500);
        Assert.Equal(before, Json());
    });

    [Fact]
    public Task TheExportDialogBuildsTheReport() => Run(async w =>
    {
        w.Go("f:1");
        await Settle();
        await Click(w, "page.export");
        Shot(w, "export");
        Visible<Button>(w, b => b.Classes.Contains("tab") && (string)b.Tag! == "filter").RaiseEvent(new global::Avalonia.Interactivity.RoutedEventArgs(global::Avalonia.Controls.Button.ClickEvent));
        await Settle();
        await Click(w, "coll.add_cond");
        var name = w.State.List()[0].Name;
        Visible<AutoCompleteBox>(w).Text = name;
        await Settle();
        Shot(w, "export-filter");
        await Click(w, "d.copy");
        var text = await w.Clipboard!.TryGetTextAsync();
        var lines = text!.TrimEnd().Split("\r\n");
        Assert.Equal(2, lines.Length);
        Assert.StartsWith($"\"{name}\";", lines[1], StringComparison.Ordinal);

        await Click(w, "rp.new_coll");                                           // a static collection of exactly these computers
        await Click(w, "d.create");
        await Settle(500);
        Assert.Equal(1, (int)_service.Fleets().Single(f => ((string)f["name"]!).StartsWith("Pilot gépek –", StringComparison.Ordinal))["count"]!);
    });

    [Fact]
    public Task TheGroupComparisonListsTheDifferences() => Run(async w =>
    {
        w.Go("f:1");
        await Settle();
        await Click(w, "page.group");
        Assert.Contains(w.GetVisualDescendants().OfType<TextBlock>(), t => t.Text == Strings.T("gs.no_group"));
        w.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
        _service.UpdateFleet(1, adGroupDn: Demo.Groups[0]);
        await w.Reload();
        await Click(w, "page.group");
        await Settle(500);
        Shot(w, "group");
        var r = _service.GroupCompare("1");
        Assert.True(Shows(w, Strings.T("gs.missing", ("n", ((System.Collections.ICollection)r["missing"]!).Count))));
    });

    [Fact]
    public Task AnEmptyListNeverScansEverything() => Run(async w =>
    {
        var before = _service.Jobs.List().Count;
        await w.StartJob("full", []);
        Assert.Equal(before, _service.Jobs.List().Count);
    });

    [Fact]
    public Task AJobIsFollowedToItsEnd() => Run(async w =>
    {
        w.Go("all");
        await w.StartJob("scan", [w.State.Computers[0].Guid]);
        Assert.Null(w.State.Job);
        Assert.Equal("done", _service.Jobs.List()[0].Status);
    });

    [Fact]
    public Task ComputerWindowShowsEveryCategoryAndClosesWithEscape() => Run(async w =>
    {
        w.Go("all");
        await Settle();
        var c = w.State.Computers.First(x => x.Inv is not null && x.Online == true && !x.IsServer);
        w.OpenComputer(c.Guid);
        await Settle();
        Shot(w, "computer");
        var bar = Button(w, "cw.close").GetVisualAncestors().OfType<ScrollViewer>().First();
        Assert.True(bar.Extent.Width <= bar.Viewport.Width, $"the toolbar does not fit: {bar.Extent.Width} > {bar.Viewport.Width}");
        var cats = w.GetVisualDescendants().OfType<ListBox>().First(l => l.Classes.Contains("cats"));
        Assert.Equal(21, cats.ItemCount);
        for (var i = 0; i < cats.ItemCount; i++)
        {
            cats.SelectedIndex = i;
            await Settle(40);
            if (i is 2 or 3) Shot(w, "computer-" + i);
        }
        cats.SelectedIndex = 0;
        w.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
        await Settle();
        Assert.DoesNotContain(w.GetVisualDescendants().OfType<ListBox>(), l => l.Classes.Contains("cats"));
    });

    [Fact]
    public Task ConfirmIsFalseWhenClosedAndDarkThemeRenders() => Run(async w =>
    {
        App.ApplyTheme("dark");
        w.Go("all");
        var answer = w.Confirm("Biztos?");
        await Settle();
        Shot(w, "dark");
        w.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
        Assert.False(await answer);
        App.ApplyTheme("light");
    });
}
