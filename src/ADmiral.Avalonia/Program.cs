using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using ADmiral.Core;
using ADmiral.Ui;
using Avalonia;

namespace ADmiral.Desktop;

// ADmiral.exe: the window and, started with --retry-service, the Windows service host. The arguments are in
// DesktopLogic.ParseArgs; a Debug build also knows --demo (the fake contoso.local domain, for development). --software: draw without the graphics card (a blank window on
// a virtual machine, over Remote Desktop or with a faulty driver).
internal static class Program
{
    private static bool _software;

    [STAThread]
    private static int Main(string[] argv)
    {
        _software = argv.Contains("--software");
        var demo = false;
#if DEBUG
        demo = argv.Contains("--demo");
#endif
        DesktopArgs args;
        try
        {
            args = DesktopLogic.ParseArgs(argv);
        }
        catch (ArgumentException exc)
        {
            DesktopApp.Fail(exc.Message);
            return 2;
        }
        // scheduled reports as PDF: the drawing library is here, the schedules are in the core (window and service alike)
        Reports.PdfRenderer = (title, sub, header, rows) => PrintPdf.Render("ADmiral", title, [], sub.Count > 0 ? sub[0] : "", [new PrintContent(header, rows)]);
        if (OperatingSystem.IsWindows())
        {
            // inside the service itself the default stays "no service manager"
            if (args.RetryService) return RetryServiceHost.Run(args);
            Retry.DefaultControl = new WindowsRetryService();
            if (!args.SelfTest)
            {
                switch (DesktopLogic.ElevationNeeded(args, IsElevated()))
                {
                    case DesktopLogic.Elevation.Restart:
                        return RestartElevated(argv);
                    case DesktopLogic.Elevation.Refuse:
                        DesktopApp.Fail(DesktopLogic.NeedAdminText());
                        return 1;
                }
            }
        }
        return args.SelfTest ? DesktopApp.SelfTest(args) : DesktopApp.Run(args, demo);
    }

    /// <summary>Also found by the Avalonia previewer.</summary>
    public static AppBuilder BuildAvaloniaApp()
    {
        var b = AppBuilder.Configure<App>().UsePlatformDetect();
        if (!_software) return b;
        return b.With(new Win32PlatformOptions { RenderingMode = [Win32RenderingMode.Software], CompositionMode = [Win32CompositionMode.RedirectionSurface] })
                .With(new X11PlatformOptions { RenderingMode = [X11RenderingMode.Software] });
    }

    private static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static int RestartElevated(string[] argv)
    {
        var why = "";
        if (Environment.ProcessPath is { Length: > 0 } exe)
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory };
            foreach (var a in DesktopLogic.ElevatedArgs(argv)) psi.ArgumentList.Add(a);
            try
            {
                using var _ = Process.Start(psi);
                return 0;
            }
            catch (Win32Exception exc)
            {
                if (exc.NativeErrorCode != 1223) why = "\n\n" + exc.Message;      // 1223: "No" on the UAC prompt
            }
        }
        DesktopApp.Fail(DesktopLogic.NeedAdminText() + why);
        return 1;
    }
}
