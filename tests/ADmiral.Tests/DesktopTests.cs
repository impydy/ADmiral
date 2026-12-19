using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using ADmiral.Core;

namespace ADmiral.Tests;

// src/ADmiral.Core/DesktopLogic.cs: the data folder, the arguments, the links, log packages and the service command line.

public sealed class DesktopDataDirTests
{
    private static DesktopEnv Env(string? exeDir, Dictionary<string, string> vars, bool windows, string userHome = "/home/u") =>
        new(exeDir, n => vars.GetValueOrDefault(n), windows, userHome);

    [Fact]
    public void DataDirRules()
    {
        using var tmp = new CoreTemp();
        var vars = new Dictionary<string, string> { ["ADMIRAL_HOME"] = tmp.File("h") };
        Assert.Equal(tmp.File("h"), DesktopLogic.DataDir(Env(null, vars, windows: true)));
        vars.Clear();
        vars["APPDATA"] = tmp.File("roaming");
        Assert.Equal(Path.Combine(tmp.File("roaming"), "ADmiral"), DesktopLogic.DataDir(Env(null, vars, windows: true)));
        vars.Clear();
        Assert.Equal(Path.Combine("/home/u", "AppData", "Roaming", "ADmiral"), DesktopLogic.DataDir(Env(null, vars, windows: true)));
        vars["XDG_CONFIG_HOME"] = tmp.File("xdg");
        Assert.Equal(Path.Combine(tmp.File("xdg"), "admiral"), DesktopLogic.DataDir(Env(null, vars, windows: false)));
        vars.Clear();
        Assert.Equal(Path.Combine("/home/u", ".config", "admiral"), DesktopLogic.DataDir(Env(null, vars, windows: false)));
        // portable: admiral.toml next to the exe wins (even over ADMIRAL_HOME)
        var exeDir = tmp.File("portable");
        Directory.CreateDirectory(exeDir);
        File.WriteAllText(Path.Combine(exeDir, "admiral.toml"), "");
        vars["ADMIRAL_HOME"] = tmp.File("h");
        Assert.Equal(exeDir, DesktopLogic.DataDir(Env(exeDir, vars, windows: true)));
    }

    [Fact]
    public void DataDirChosenInInstaller()
    {
        using var tmp = new CoreTemp();
        var app = Path.Combine(tmp.Path, "Program Files", "ADmiral");
        Directory.CreateDirectory(app);
        var vars = new Dictionary<string, string> { ["APPDATA"] = tmp.File("roaming") };
        var env = Env(app, vars, windows: true);
        var roaming = Path.Combine(tmp.File("roaming"), "ADmiral");
        Assert.Equal(roaming, DesktopLogic.DataDir(env));                                // no pointer -> per-user default
        var target = Path.Combine(tmp.Path, "Közös adatok", "ADmiral");
        // Inno Setup writes UTF-8 with a BOM; accented folder names must survive
        File.WriteAllBytes(Path.Combine(app, DesktopLogic.DataPointer), [.. new byte[] { 0xEF, 0xBB, 0xBF }, .. Encoding.UTF8.GetBytes(target + "\r\n")]);
        Assert.Equal(target, DesktopLogic.DataDir(env));
        vars["ADMIRAL_DATA_TEST"] = tmp.File("env");
        File.WriteAllText(Path.Combine(app, DesktopLogic.DataPointer), "$ADMIRAL_DATA_TEST/x");   // $VAR works on every OS
        Assert.Equal(tmp.File("env") + "/x", DesktopLogic.DataDir(env));
        File.WriteAllText(Path.Combine(app, DesktopLogic.DataPointer), "%ADMIRAL_DATA_TEST%\\y");  // and %VAR% on Windows
        Assert.Equal(tmp.File("env") + "\\y", DesktopLogic.DataDir(env));
        File.WriteAllText(Path.Combine(app, DesktopLogic.DataPointer), "  \n");
        Assert.Equal(roaming, DesktopLogic.DataDir(env));                                // empty pointer ignored
        File.WriteAllText(Path.Combine(app, DesktopLogic.DataPointer), target);
        vars["ADMIRAL_HOME"] = tmp.File("h");
        Assert.Equal(tmp.File("h"), DesktopLogic.DataDir(env));                          // env var beats the pointer
    }

    [Fact]
    public void ExpandVarsLeavesUnknownVariables()
    {
        string? Get(string n) => n == "A" ? "1" : null;
        Assert.Equal("1/1/$B/%A%", DesktopLogic.ExpandVars("$A/${A}/$B/%A%", Get, windows: false));
        Assert.Equal("1/%B%", DesktopLogic.ExpandVars("%A%/%B%", Get, windows: true));
    }

    private sealed class FakeAcl(params IReadOnlyList<string>[] answers) : IFileSecurity
    {
        private int _calls;
        public bool HardenOk { get; init; } = true;
        public bool Throws { get; init; }
        public int Hardened { get; private set; }
        public bool Supported => true;

        public IReadOnlyList<string> BroadWriters(string path)
        {
            if (Throws) throw new UnauthorizedAccessException("no ACL");
            return answers[Math.Min(_calls++, answers.Length - 1)];
        }

        public bool HardenDir(string path, IEnumerable<string>? extraSids = null)
        {
            Hardened++;
            return HardenOk;
        }

        public (string Sid, string Name) Owner(string path) => ("", "");
        public string CurrentUserSid() => "S-1-5-21-1-2-3-1000";
    }

    /// <summary>A folder with a real owner + DACL that <see cref="HardenDir"/> replaces by the intended one.</summary>
    private sealed class FakeDacl(PathSecurity initial) : IFileSecurity
    {
        public const string Me = "S-1-5-21-1-2-3-1000";
        public PathSecurity Current { get; private set; } = initial;
        public bool HardenWorks { get; init; } = true;
        public List<string> HardenedWith { get; } = [];
        public bool Supported => true;
        public IReadOnlyList<string> BroadWriters(string path) => WinSec.BroadWritersFromAces(Current.Aces);
        public PathSecurity? ReadSecurity(string path) => Current;
        public string? ResolveSid(string account) => account == @"CORP\ADmiral-Admins" ? "S-1-5-21-1-2-3-5000" : WinSec.SidText(account);
        public (string Sid, string Name) Owner(string path) => (Current.OwnerSid, "");
        public string CurrentUserSid() => Me;

        public bool HardenDir(string path, IEnumerable<string>? extraSids = null)
        {
            HardenedWith.AddRange(extraSids ?? []);
            if (!HardenWorks) return true;                              // "succeeds" but changes nothing
            Current = new PathSecurity(WinSec.AdminsSid, [.. WinSec.HardenGrants(Me, extraSids).Select(g => Ace(g.Sid, g.Rights == "RX" ? 0x1200a9 : 0x1301bf))]);
            return true;
        }
    }

    private static AceInfo Ace(string sid, int mask = 0x1f01ff, byte flags = 0x3, byte type = 0) => new(type, flags, mask, sid);

    private static PathSecurity Installed(params AceInfo[] extra) => new(WinSec.AdminsSid,
        [Ace(WinSec.SystemSid), Ace(WinSec.AdminsSid), Ace(WinSec.OwnerRightsSid, 0x1200a9), Ace(FakeDacl.Me, 0x1301bf), .. extra]);

    [Fact]
    public void SecureDataDirRefusesForeignWritersAndOwners()
    {
        // what the installer leaves: fine, nothing changed
        var ok = new FakeDacl(Installed());
        Assert.Null(DesktopLogic.SecureDataDir("/d", ok));
        Assert.Empty(ok.HardenedWith);
        // a pre-planted folder: the attacker's own FullControl entry survived "icacls /grant:r" -> restricted again
        const string attacker = "S-1-5-21-1-2-3-1666";
        var planted = new FakeDacl(Installed(Ace(attacker)));
        Assert.Null(DesktopLogic.SecureDataDir("/d", planted));
        Assert.DoesNotContain(planted.Current.Aces!, a => a.Sid == attacker);
        // an inherit-only write entry counts too (it applies to every file ADmiral creates later)
        Assert.Equal([attacker], WinSec.UnexpectedAccess(Installed(Ace(attacker, 0x2, 0xB)), FakeDacl.Me, []));
        // the attacker as owner (can rewrite the DACL any time)
        Assert.Equal([$"owner {attacker}"], WinSec.UnexpectedAccess(Installed() with { OwnerSid = attacker }, FakeDacl.Me, []));
        // read-only entries and deny entries are fine
        Assert.Empty(WinSec.UnexpectedAccess(Installed(Ace(attacker, 0x1200a9), Ace(attacker, 0x1f01ff, 0x3, 1)), FakeDacl.Me, []));
        // the installer's /DATAUSER= group and the service account are expected; hardening keeps them
        const string svc = "S-1-5-21-1-2-3-2000";
        var withUsers = new FakeDacl(Installed(Ace("S-1-5-21-1-2-3-5000", 0x1301bf), Ace(svc, 0x1301bf), Ace(attacker)));
        Assert.Null(DesktopLogic.SecureDataDir("/d", withUsers, [@"CORP\ADmiral-Admins", "*" + svc]));
        Assert.Equal(["S-1-5-21-1-2-3-5000", svc], withUsers.HardenedWith);
        Assert.Contains(withUsers.Current.Aces!, a => a.Sid == svc);
        // hardening that does not stick: refused with the bilingual text naming the SID
        var stuck = new FakeDacl(Installed(Ace(attacker)) with { OwnerSid = attacker }) { HardenWorks = false };
        var problem = DesktopLogic.SecureDataDir("/d", stuck);
        Assert.NotNull(problem);
        Assert.Contains(attacker, problem);
        Assert.Contains("nem tudta korlátozni", problem);
    }

    [Fact]
    public void DataUsersFileIsReadFromTheProgramFolder()
    {
        var dir = Directory.CreateTempSubdirectory("admiral-du-").FullName;
        try
        {
            Assert.Empty(DesktopLogic.DataUsers(dir));
            File.WriteAllText(Path.Combine(dir, DesktopLogic.DataUsersFile), "\uFEFFCORP\\jdoe\r\n# comment\r\n*S-1-5-21-1-2-3-5000\r\ncorp\\JDOE\r\n\r\n");
            Assert.Equal([@"CORP\jdoe", "*S-1-5-21-1-2-3-5000"], DesktopLogic.DataUsers(dir));
            Assert.True(DesktopLogic.AddDataUser(dir, "CORP\\svc-admiral\""));
            Assert.True(DesktopLogic.AddDataUser(dir, @"corp\svc-admiral"));          // no duplicates
            Assert.Equal([@"CORP\jdoe", "*S-1-5-21-1-2-3-5000", @"CORP\svc-admiral"], DesktopLogic.DataUsers(dir));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void PortableSettingsOnlyFromAFolderNoUserCanChange()
    {
        var dir = Directory.CreateTempSubdirectory("admiral-port-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "admiral.toml"), "");
            var vars = new Dictionary<string, string>();
            var safe = Env(dir, vars, false) with { Security = new FakeAcl([]) };
            Assert.Equal(dir, DesktopLogic.DataDir(safe));
            var broad = Env(dir, vars, false) with { Security = new FakeAcl(["Users"]) };
            Assert.NotEqual(dir, DesktopLogic.DataDir(broad));                  // the planted admiral.toml is ignored
            var problem = DesktopLogic.ProgramDirProblem(dir, new FakeAcl(["Authenticated Users"]));
            Assert.Contains("Authenticated Users", problem);
            Assert.Null(DesktopLogic.ProgramDirProblem(dir, new FakeAcl([])));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void SecureDataDirRefusesAFolderEveryUserCanChange()
    {
        var fine = new FakeAcl([]);
        Assert.Null(DesktopLogic.SecureDataDir("/d", fine));
        Assert.Equal(0, fine.Hardened);

        var fixable = new FakeAcl(["Users"], []);                  // first run: restricted, then safe
        Assert.Null(DesktopLogic.SecureDataDir("/d", fixable));
        Assert.Equal(1, fixable.Hardened);

        var stuck = new FakeAcl(["Everyone", "Users"]) { HardenOk = false };
        var problem = DesktopLogic.SecureDataDir("/d", stuck);
        Assert.NotNull(problem);
        Assert.Contains("Everyone, Users", problem);
        Assert.Contains("could not restrict", problem);
        Assert.Contains("nem tudta korlátozni", problem);

        var stillBroad = new FakeAcl(["Users"]);                    // "hardened" but an entry survived
        Assert.NotNull(DesktopLogic.SecureDataDir("/d", stillBroad));

        // an unreadable ACL (network folder, old Windows) does not block the start
        Assert.Null(DesktopLogic.SecureDataDir("/d", new FakeAcl([]) { Throws = true }));
    }

    [Fact]
    public void BuildCreatesConfigAndRespectsExisting()
    {
        using var tmp = new CoreTemp();
        using (var a = DesktopLogic.BuildService(tmp.Path, applyProcessSettings: false))
        {
            Assert.True(File.Exists(tmp.File("admiral.toml")));
            Assert.Equal(tmp.File("admiral.db"), a.Settings.DbPath);
            Assert.Equal("ldap", a.Settings.Mode);                     // a release starts without demo data
            Assert.Equal(tmp.File("admiral.toml"), a.ConfigPath);
        }
        File.WriteAllText(tmp.File("admiral.toml"), "mode = \"demo\"\ndb_path = \"other.db\"\ntheme = \"dark\"\n");
        using var b = DesktopLogic.BuildService(tmp.Path, applyProcessSettings: false);
        Assert.Equal(tmp.File("other.db"), b.Settings.DbPath);
        Assert.Equal("dark", b.Settings.Theme);
    }

    [Fact]
    public void ParseArgs()
    {
        Assert.Equal(new DesktopArgs(), DesktopLogic.ParseArgs([]));
        var a = DesktopLogic.ParseArgs(["--retry-service", "--home", @"D:\ADmiral data"]);
        Assert.True(a.RetryService);
        Assert.Equal(@"D:\ADmiral data", a.Home);
        Assert.True(DesktopLogic.ParseArgs(["--self-test"]).SelfTest);
        Assert.True(DesktopLogic.ParseArgs(["--ui-test", "whatever"]).UiTest);     // unknown arguments ignored
        Assert.True(DesktopLogic.ParseArgs(["--debug"]).Debug);
        Assert.Equal("x", DesktopLogic.ParseArgs(["--home=x"]).Home);
        Assert.Throws<ArgumentException>(() => DesktopLogic.ParseArgs(["--home"]));
        Assert.Throws<ArgumentException>(() => DesktopLogic.ParseArgs(["--home", "--self-test"]));
        Assert.True(DesktopLogic.ParseArgs(["--elevated"]).Elevated);
    }

    [Fact]
    public void WindowAlwaysRunsElevated()
    {
        DesktopArgs P(params string[] a) => DesktopLogic.ParseArgs(a);
        Assert.Equal(DesktopLogic.Elevation.Run, DesktopLogic.ElevationNeeded(P(), isElevated: true));
        Assert.Equal(DesktopLogic.Elevation.Restart, DesktopLogic.ElevationNeeded(P(), isElevated: false));
        Assert.Equal(DesktopLogic.Elevation.Restart, DesktopLogic.ElevationNeeded(P("--debug"), isElevated: false));
        // the elevated restart that is still not elevated (UAC off, standard user): refuse instead of looping
        Assert.Equal(DesktopLogic.Elevation.Refuse, DesktopLogic.ElevationNeeded(P("--elevated"), isElevated: false));
        // the service (its account was granted the data folder) and the CI checks never restart
        Assert.Equal(DesktopLogic.Elevation.Run, DesktopLogic.ElevationNeeded(P("--retry-service"), isElevated: false));
        Assert.Equal(DesktopLogic.Elevation.Run, DesktopLogic.ElevationNeeded(P("--self-test"), isElevated: false));
        Assert.Equal(DesktopLogic.Elevation.Run, DesktopLogic.ElevationNeeded(P("--ui-test"), isElevated: false));

        Assert.Equal(new[] { "--home", @"D:\x y", "--elevated" }, DesktopLogic.ElevatedArgs(["--home", @"D:\x y"]));
        Assert.Equal(new[] { "--elevated" }, DesktopLogic.ElevatedArgs(["--elevated"]));
        var text = DesktopLogic.NeedAdminText();
        Assert.Contains("rendszergazda", text);
        Assert.Contains("administrator", text);
    }

}

public sealed class DesktopFailureTests
{
    [Fact]
    public void StartupFailureNamesTheErrorAndTheLog()
    {
        var text = DesktopLogic.StartupFailureText(new IOException("disk full"), "/d");
        Assert.Contains("disk full", text);
        Assert.Contains("admiral.log", text);
    }
}

public sealed class DesktopLinkTests
{
    [Fact]
    public void OpenUrlOnlyOpensTheProjectsOwnLinks()
    {
        foreach (var ok in new[] { "https://tidecrestlabs.com/", "https://discord.gg/E6ZDEnqSmY", "https://ko-fi.com/tidecrestlabs",
                                   "https://github.com/impydy/ADmiral/issues/new?title=Log%20package", "https://WWW.TideCrestLabs.com/x" })
        {
            Assert.True(DesktopLogic.IsAllowedExternalUrl(ok, out var u), ok);
            Assert.Equal("https", u!.Scheme);
        }
        foreach (var bad in new[] { "http://tidecrestlabs.com/", "https://evil.example/", "file:///C:/Windows/System32/cmd.exe",
                                    "https://tidecrestlabs.com.evil.example/", "javascript:alert(1)", "https://github.com/evil/repo",
                                    "https://github.com/impydy/ADmiral-fake/issues", "http://github.com/impydy/ADmiral/issues",
                                    "https://tidecrestlabs.com:8443/", "https://user@tidecrestlabs.com/", "", "   ",
                                    "\\\\server\\share\\x.exe", "C:\\Windows\\notepad.exe", "ms-settings:", "https://ko-fi.com.\u0000x/" })
            Assert.False(DesktopLogic.IsAllowedExternalUrl(bad, out _), bad);
    }

}

public sealed class DesktopFileTests
{
    [Fact]
    public void AProposedFileNameHasNoFolderPart()
    {
        Assert.Equal("evil.txt", DesktopLogic.SafeFileName(@"..\..\Windows\evil.txt"));
        Assert.Equal("passwd", DesktopLogic.SafeFileName("../../etc/passwd"));
        Assert.Equal("a b.csv", DesktopLogic.SafeFileName("a b<>:\"|?*.csv"));
        Assert.Equal("export.txt", DesktopLogic.SafeFileName(null));
        Assert.Equal("export.txt", DesktopLogic.SafeFileName("..\n"));
    }

    [Fact]
    public void LogsFolderAcceptsOnlyAPackageId()
    {
        Assert.Equal("/logs", DesktopLogic.LogsFolder("/logs", "/data", ""));
        Assert.Equal(Path.Combine("/data", "logs"), DesktopLogic.LogsFolder(null, "/data", ""));
        Assert.Equal(Path.Combine("/logs", LogReport.OutDir, "ADM-AB12-CD34"), DesktopLogic.LogsFolder("/logs", "/data", "ADM-AB12-CD34"));
        foreach (var bad in new[] { "..", "../../Windows", "ADM-AB12-CD34\\..\\..", "C:\\Windows", "adm-ab12-cd34x", "ADM-AB12-CD34\n" })
            Assert.Throws<ArgumentException>(() => DesktopLogic.LogsFolder("/logs", "/data", bad));
    }

    [Fact]
    public void TheLogPackageZipHoldsThePackageOnly()
    {
        using var tmp = new CoreTemp();
        var pkg = Path.Combine(tmp.Path, LogReport.OutDir, "ADM-AB12-CD34");
        Directory.CreateDirectory(pkg);
        File.WriteAllText(Path.Combine(pkg, "README.txt"), "hello");
        File.WriteAllText(Path.Combine(pkg, "admiral.log"), "log");
        using (var zip = new System.IO.Compression.ZipArchive(new MemoryStream(DesktopLogic.LogPackageZip(tmp.Path, tmp.Path, "ADM-AB12-CD34"))))
            Assert.Equal(["README.txt", "admiral.log"], zip.Entries.Select(e => e.FullName).Order(StringComparer.Ordinal));
        Assert.Throws<InvalidOperationException>(() => DesktopLogic.LogPackageZip(tmp.Path, tmp.Path, "ADM-ZZ12-CD34"));      // no such package
        foreach (var bad in new[] { "", "..", "ADM-AB12-CD34\\..", "C:\\Windows" })
            Assert.Throws<ArgumentException>(() => DesktopLogic.LogPackageZip(tmp.Path, tmp.Path, bad));
    }

    [Fact]
    public void RemoteToolsGetTheHostAsOneValidatedArgument()
    {
        Assert.Equal(["/offerra", "pc01.corp.local"], AdmiralService.RemoteAssistStartInfo(" pc01.corp.local ").ArgumentList);
        Assert.Equal(["pc01.corp.local"], AdmiralService.EventViewerStartInfo(" pc01.corp.local ").ArgumentList);
        Assert.Equal("/computer=pc01.corp.local", AdmiralService.ComputerManagementStartInfo(" pc01.corp.local ").ArgumentList[1]);
        foreach (var bad in new[] { "", "a b", "pc; calc", "pc&calc", "/s", "-x", "pc|1", "$(x)", new string('a', 300) })
        {
            Assert.Throws<ArgumentException>(() => AdmiralService.RemoteAssistStartInfo(bad));
            Assert.Throws<ArgumentException>(() => AdmiralService.EventViewerStartInfo(bad));
            Assert.Throws<ArgumentException>(() => AdmiralService.ComputerManagementStartInfo(bad));
        }
    }
}

public sealed class WinServiceLogicTests
{
    [Fact]
    public void ServiceCommandLine()
    {
        var cmd = DesktopLogic.ServiceCommandLine(@"C:\Program Files\ADmiral\ADmiral.exe", @"C:\ProgramData\ADmiral");
        Assert.Equal(@"""C:\Program Files\ADmiral\ADmiral.exe"" --retry-service --home C:\ProgramData\ADmiral", cmd);
        Assert.Contains("--home", cmd);
        // a trailing backslash must not escape the closing quote (D:\ -> "D:\\")
        Assert.EndsWith(@"--home ""D:\My Data\\""", DesktopLogic.ServiceCommandLine(@"C:\A\ADmiral.exe", @"D:\My Data\"));
        Assert.Equal(@"""D:\My Data\\""", DesktopLogic.QuoteWindowsArg(@"D:\My Data\"));
        Assert.Equal(@"C:\x\", DesktopLogic.QuoteWindowsArg(@"C:\x\"));              // nothing to quote: kept as it is
        Assert.Equal("\"a\\\\\\\"b\"", DesktopLogic.QuoteWindowsArg("a\\\"b"));
        Assert.Equal("\"\"", DesktopLogic.QuoteWindowsArg(""));
        foreach (var (exe, home) in new[] { (@"C:\A\ADmiral.exe", "D:\\x\" --evil \""), (@"C:\A\ADmiral.exe", "relative"), ("ADmiral.exe", @"C:\d"),
                                           (@"C:\A\ADmiral.exe", "C:\\d\n--x"), (@"C:\A\ADmiral.exe", "") })
            Assert.Throws<RetryServiceError>(() => DesktopLogic.ServiceCommandLine(exe, home));
    }

    [Fact]
    public void ServiceStatusAndAccount()
    {
        var st = DesktopLogic.ServiceStatusFrom(4, DesktopLogic.StartAuto, @"CORP\svc");
        Assert.Equal(new RetryServiceStatus(true, true, true, "running", true, @"CORP\svc"), st);
        Assert.Equal("stopped", DesktopLogic.ServiceStatusFrom(1, DesktopLogic.StartDemand, null).State);
        Assert.False(DesktopLogic.ServiceStatusFrom(1, DesktopLogic.StartDemand, null).Enabled);
        Assert.True(DesktopLogic.ServiceStatusFrom(2, 3, "").Running);                  // starting counts as running
        Assert.Equal("?", DesktopLogic.ServiceStatusFrom(99, 3, "").State);
        Assert.Equal(@"CORP\svc", DesktopLogic.ValidServiceAccount(@" CORP\svc "));
        Assert.Equal("svc@corp.local", DesktopLogic.ValidServiceAccount("svc@corp.local"));
        Assert.Equal(@".\local", DesktopLogic.ValidServiceAccount(@".\local"));
        foreach (var bad in new[] { "", "  ", @"a\b\c", @"\svc", "svc\"x", "a\nb", "a;b", "a|b" })
            Assert.Throws<RetryServiceError>(() => DesktopLogic.ValidServiceAccount(bad));
    }

    private sealed class FakeControl : IRetryServiceControl
    {
        public List<string> Calls { get; } = [];
        public RetryServiceStatus Status() => new(true);

        public RetryServiceStatus Install(string home, string account, string password)
        {
            Calls.Add($"install {home} {account} {password}");
            return new RetryServiceStatus(true, true, true, "running", true, account);
        }

        public RetryServiceStatus SetEnabled(bool enabled)
        {
            Calls.Add($"enabled {enabled}");
            return new RetryServiceStatus(true, true, enabled, enabled ? "running" : "stopped", enabled);
        }

        public RetryServiceStatus Delete()
        {
            Calls.Add("delete");
            return new RetryServiceStatus(true);
        }
    }

    [Fact]
    public void ServiceApiDrivesTheControlWithTheDataFolder()
    {
        using var f = new ServiceFixture(editable: true);
        var ctl = new FakeControl();
        f.App.RetryService = ctl;
        f.App.Settings.Ldap.User = @"CORP\svc";
        f.App.Settings.Ldap.Password = "pw";
        Assert.True(f.App.RetryServiceAction("install").Running);                       // default: the saved LDAP account
        Assert.Equal($"install {f.Temp.Path} CORP\\svc pw", ctl.Calls[0]);
        f.App.RetryServiceAction("disable");
        f.App.RetryServiceAction("enable");
        f.App.RetryServiceAction("delete");
        Assert.Equal(["enabled False", "enabled True", "delete"], ctl.Calls[1..]);
        Assert.Contains(f.App.Store.Activity(), a => (string?)a["action"] == "service");
    }
}
