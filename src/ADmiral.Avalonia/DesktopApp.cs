#pragma warning disable CA1873 // log arguments are cheap here
using System.Security.Cryptography;
using ADmiral.Core;
using ADmiral.Ui;
using ADmiral.Web;
using Avalonia;
using Avalonia.Controls;
using Microsoft.Extensions.Logging;

namespace ADmiral.Desktop;

/// <summary>Start-up and shutdown of the Avalonia window. The order of the checks is the one of ADmiral.Desktop: program
/// folder, data folder, and only then the settings and the database.</summary>
internal static class DesktopApp
{
    /// <summary>An error the user must see, also before (or without) a window.</summary>
    public static void Fail(string text)
    {
        if (OperatingSystem.IsWindows()) Shell.MessageBox(DesktopLogic.AppName, text);
        else Console.Error.WriteLine(text);
    }

    public static int Run(DesktopArgs args, bool demo)
    {
        var env = DesktopEnv.Current();
        if (DesktopLogic.ProgramDirProblem(env.ExeDir) is { } exeProblem)
        {
            Fail(exeProblem);
            return 1;
        }
        var home = Path.GetFullPath(args.Home ?? DesktopLogic.DataDir(env));
        try
        {
            Shell.SetupLogging(home);
        }
        catch (Exception exc) when (exc is IOException or UnauthorizedAccessException)
        {
            Fail($"ADmiral could not use its data folder {home}:\n\n{exc.Message}");
            return 1;
        }
        Log.Logger.LogInformation("ADmiral {Version} (Avalonia) starting, data dir {Home}", Diag.Version, home);
        if (DesktopLogic.SecureDataDir(home, dataUsers: DataFolderUsers(env.ExeDir)) is { } problem)
        {
            Log.Logger.LogError("Not starting: {Problem}", problem);
            Fail(problem);
            return 1;
        }
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is not Exception exc) return;
            Log.Logger.LogCritical(exc, "Unhandled exception: {Message}", exc.Message);
            Fail($"ADmiral stopped because of an unexpected error:\n\n{exc.GetType().Name}: {exc.Message}\n\nDetails: "
                 + Path.Combine(home, Diag.LogDir, Diag.LogFile));
        };

        AdmiralService? service = null;
        SyncListenerHost? sync = null;
        try
        {
            service = DesktopLogic.BuildService(home, demo);
            var svc = service;
            // offline files left by computers that cannot reach this machine (never blocks the window)
            new Thread(() =>
            {
                try { svc.ImportOffline(); }
                catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogError(exc, "Offline folder import failed"); }
            }) { IsBackground = true, Name = "admiral-offline" }.Start();
            service.StartBackground();
            // the web host did this for the WebView2 window; here there is no web host, only the peers' sync listener
            sync = new SyncListenerHost(service, logger: Diag.Provider);
            sync.Attach();

            App.Start = new AppStart(service, new UiStore(UiStore.PathFor(home, env)), args.UiTest);
            var code = Program.BuildAvaloniaApp().StartWithClassicDesktopLifetime([], ShutdownMode.OnMainWindowClose);
            return code;
        }
        catch (Exception exc) when (exc is not OutOfMemoryException)
        {
            Log.Logger.LogError(exc, "Fatal: {Message}", exc.Message);
            Fail(DesktopLogic.StartupFailureText(exc, home));
            return 1;
        }
        finally
        {
            sync?.Dispose();
            service?.Dispose();
            Log.Logger.LogInformation("ADmiral closed");
            Diag.Uninstall();
        }
    }

    /// <summary>Who besides SYSTEM, Administrators and this user may change the data folder: the accounts the installer
    /// recorded next to the exe and the account the retry service runs as.</summary>
    internal static List<string> DataFolderUsers(string? exeDir)
    {
        var users = DesktopLogic.DataUsers(exeDir);
        if (!OperatingSystem.IsWindows()) return users;
        try
        {
            var account = new WindowsRetryService().Status().Account;
            if (account.Length > 0 && !account.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
                && !users.Contains(account, StringComparer.OrdinalIgnoreCase))
                users.Add(account.StartsWith(@".\", StringComparison.Ordinal) ? Environment.MachineName + account[1..] : account);
        }
        catch (Exception exc) when (exc is not OutOfMemoryException)
        {
            Log.Logger.LogDebug("Retry service not readable: {Error}", exc.Message);
        }
        return users;
    }

    /// <summary><c>--self-test</c>: headless check of a packaged build.</summary>
    public static int SelfTest(DesktopArgs args)
    {
        if (OperatingSystem.IsWindows()) Shell.AttachParentConsole();
        Shell.SetupLogging(args.Home ?? DesktopLogic.DataDir(DesktopEnv.Current()));
        var tmp = Directory.CreateTempSubdirectory("admiral-selftest-").FullName;
        var ok = true;
        void Check(string name, Func<bool> check)
        {
            bool good;
            try { good = check(); }
            catch (Exception exc) when (exc is not OutOfMemoryException)
            {
                Log.Logger.LogError(exc, "self-test {Name} failed", name);
                good = false;
            }
            ok &= good;
            Console.WriteLine($"{name,-18} {(good ? "ok" : "FAIL")}");
        }
        Check("sqlite", () =>
        {
            using var service = DesktopLogic.BuildService(tmp);
            return service.Computers() is not null;
        });
        Check("texts", () => Strings.Count("hu") > 1000 && Strings.Count("hu") == Strings.Count("en"));
        Check("avalonia", () => Program.BuildAvaloniaApp().SetupWithoutStarting().Instance is not null);     // the native drawing libraries
        Check("icons", () => Svg.Icon("computer").Shapes.Count > 0 && Svg.File("logo.svg").Shapes.Count > 0);
        if (OperatingSystem.IsWindows())
            Check("dpapi", () =>
            {
                var data = RandomNumberGenerator.GetBytes(16);
                var p = new DpapiProtector();
                return p.Unprotect(p.Protect(data)).AsSpan().SequenceEqual(data);
            });
        try { Directory.Delete(tmp, recursive: true); }
        catch (Exception exc) when (exc is IOException or UnauthorizedAccessException) { }       // SQLite files may linger
        Diag.Uninstall();
        return ok ? 0 : 1;
    }
}
