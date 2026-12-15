using ADmiral.Core;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;

namespace ADmiral.Ui;

internal sealed record AppStart(AdmiralService Service, UiStore Store, bool UiTest);

public sealed class App : Application
{
    /// <summary>Set by the host before the window opens.</summary>
    internal static AppStart? Start { get; set; }

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop && Start is { } s)
            desktop.MainWindow = new MainWindow(new AppState(s.Service, s.Store), s.UiTest);
        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>"system", "light" or "dark".</summary>
    internal static void ApplyTheme(string? theme)
    {
        if (Current is { } app)
            app.RequestedThemeVariant = theme switch { "dark" => ThemeVariant.Dark, "light" => ThemeVariant.Light, _ => ThemeVariant.Default };
    }
}
