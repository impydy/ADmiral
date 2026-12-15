using ADmiral.Core;
using ADmiral.Ui;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.LogicalTree;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace ADmiral.Avalonia.Tests;

/// <summary>The real window with the demo domain, without a display.</summary>
public sealed class WindowTests : IDisposable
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

        w.SetSection("printers");
        await Settle();
        Assert.True(Shows(w, Strings.T("av.todo")));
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
        Tagged<TextBox>(w, "s.stale").Text = "";                  // emptied: the number in use stays
        Tagged<TextBox>(w, "s.proxy_url").Text = "http://proxy.contoso.local:8080";
        Tagged<TextBox>(w, "s.proxy_user").Text = "svc";
        Tagged<TextBox>(w, "s.proxy_pw").Text = "titok-123";
        var stale = _service.Settings.StaleDays;
        await Click(w, "s.save");
        Assert.Equal(77, _service.Settings.Messages.HistoryKeep);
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
        var cats = w.GetVisualDescendants().OfType<ListBox>().First(l => l.Classes.Contains("cats"));
        Assert.Equal(16, cats.ItemCount);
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
