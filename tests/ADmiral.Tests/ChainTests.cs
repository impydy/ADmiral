using System.Text;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Tests;

/// <summary>Package chains: step validation, the scripts run on the target, the remote runner and a demo deployment.</summary>
public sealed class ChainTests : IDisposable
{
    private static readonly SmbCreds Creds = new("svc", "pw", "CORP");
    private readonly ServiceFixture _f = new();
    private AdmiralService App => _f.App;

    public void Dispose() => _f.Dispose();

    private static PackageEntry Entry() => new()
    {
        Id = "Acme.Kit",
        Files =
        [
            new PackageFile { Path = "Acme.Kit/1.0/setup.msi", Sha256 = new string('a', 64) },
            new PackageFile { Path = "Acme.Kit/1.0/app.cfg", Sha256 = new string('b', 64) },
        ],
    };

    [Fact]
    public void StepsAreCheckedAndCleaned()
    {
        var steps = Chain.ValidateSteps(Entry(),
        [
            new PackageStep { Type = "Install", File = "Acme.Kit/1.0/setup.msi", Args = "/qn", Script = "ignored" },
            new PackageStep { Type = "copy", File = "Acme.Kit/1.0/app.cfg", Path = @"C:\ProgramData\Acme\", Reader = "CORP\\svc", Backup = true },
            new PackageStep { Type = "delete", Path = @"C:\ProgramData\Acme\old.cfg", ContinueOnError = true },
            new PackageStep { Type = "reboot", Seconds = 1 },
            new PackageStep { Type = "shutdown" },
            new PackageStep { Type = "wol", Seconds = 99999 },
            new PackageStep { Type = "powershell", Script = "Get-Date\r\nexit 0" },
            new PackageStep { Type = "cmd", Script = "ipconfig /all" },
            new PackageStep { Type = "scan", Path = "x" },
        ]);
        Assert.Equal(["install", "copy", "delete", "reboot", "shutdown", "wol", "powershell", "cmd", "scan"], steps.Select(s => s.Type));
        Assert.Null(steps[0].Script);                                     // fields of other types are dropped
        Assert.Equal(@"C:\ProgramData\Acme", steps[1].Path);
        Assert.Null(steps[1].Acl);                                       // the folder's permissions: no reader
        Assert.Null(steps[1].Reader);
        Assert.True(steps[1].Backup);
        Assert.True(steps[2].ContinueOnError);
        Assert.Equal(Chain.MinPowerDelay, steps[3].Seconds);              // never so short the result cannot be written
        Assert.True(steps[3].Wait);
        Assert.Equal(Chain.DefaultPowerDelay, steps[4].Seconds);
        Assert.Equal(3600, steps[5].Seconds);
        Assert.Equal("Get-Date\nexit 0", steps[6].Script);
        Assert.Null(steps[8].Path);
    }

    [Theory]
    [InlineData("nope", null, null, null)]
    [InlineData("install", "Acme.Kit/1.0/app.cfg", null, null)]           // not an installer
    [InlineData("install", "Other/evil.exe", null, null)]                 // not a file of the package
    [InlineData("copy", "Acme.Kit/1.0/app.cfg", @"\\server\share", null)]
    [InlineData("copy", "Acme.Kit/1.0/app.cfg", @"C:\a\..\Windows", null)]
    [InlineData("copy", "Acme.Kit/1.0/app.cfg", @"C:\a\*.cfg", null)]
    [InlineData("copy", "Acme.Kit/1.0/app.cfg", "relative\\path", null)]
    [InlineData("delete", null, @"C:\", null)]
    [InlineData("delete", null, @"C:\Windows", null)]                     // at least two levels deep
    [InlineData("delete", null, @"C:\a\b:stream", null)]
    [InlineData("powershell", null, null, "   ")]
    [InlineData("cmd", null, null, "a\0b")]
    public void BadStepsAreRefused(string type, string? file, string? path, string? script)
    {
        var ex = Assert.ThrowsAny<ArgumentException>(() => Chain.ValidateSteps(Entry(), [new PackageStep { Type = type, File = file, Path = path, Script = script }]));
        Assert.Contains("1", ex.Message);                                 // names the step
    }

    [Theory]
    [InlineData(@"C:\a\NUL")]
    [InlineData(@"C:\a\con.txt")]
    [InlineData(@"C:\a\COM1")]
    [InlineData(@"C:\a\b.")]                                            // Windows would trim the dot: another file
    [InlineData(@"C:\a\b \c")]
    [InlineData(@"C:\a\ b")]
    [InlineData(@"C:\\a\b")]
    public void DevicesAndSilentlyTrimmedNamesAreRefused(string path) =>
        Assert.ThrowsAny<ArgumentException>(() => Chain.ValidLocalPath(path, 1));

    [Fact]
    public void PathCheckIsLinearTime()
    {
        // the first pattern backtracked exponentially on a long segment followed by a bad character (ReDoS)
        var sw = System.Diagnostics.Stopwatch.StartNew();
        foreach (var bad in new[] { @"C:\" + new string('a', 230) + "?", @"C:\" + string.Concat(Enumerable.Repeat(@"a\", 110)) + "*" })
            Assert.ThrowsAny<ArgumentException>(() => Chain.ValidLocalPath(bad));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"took {sw.Elapsed}");
        Assert.Equal(@"C:\ProgramData\Acme\app.cfg", Chain.ValidLocalPath(@" C:\ProgramData\Acme\app.cfg "));
    }

    [Fact]
    public void NvdLinksOpenOnlyOverHttps()
    {
        Assert.True(DesktopLogic.IsAllowedExternalUrl("https://nvd.nist.gov/vuln/detail/CVE-2026-1234", out _));
        Assert.False(DesktopLogic.IsAllowedExternalUrl("http://nvd.nist.gov/vuln/detail/CVE-2026-1234", out _));
        Assert.False(DesktopLogic.IsAllowedExternalUrl("https://nvd.nist.gov.evil.example/", out _));
    }

    private static PackageEntry SecretEntry()
    {
        var e = Entry();
        e.Files.Add(new PackageFile { Path = "Acme.Kit/1.0/license.key", Sha256 = new string('d', 64), Kind = "secret", StoredSha256 = new string('e', 64) });
        return e;
    }

    private static PackageStep CopyStep(string? path = @"{ProgramFiles}\Acme", string file = "Acme.Kit/1.0/app.cfg", string? acl = null,
                                        string? reader = null, bool? overwrite = null, bool? backup = null, bool? system = null) =>
        Chain.ValidateSteps(SecretEntry(), [new PackageStep
        {
            Type = "copy", File = file, Path = path, Acl = acl, Reader = reader, Overwrite = overwrite, Backup = backup, SystemPath = system,
        }])[0];

    [Fact]
    public void CopyOptionsAreCheckedAndCleaned()
    {
        var s = CopyStep(acl: " Admins ", reader: "CORP\\svc-app$", overwrite: true, backup: true);
        Assert.Equal("admins", s.Acl);
        Assert.Equal("CORP\\svc-app$", s.Reader);
        Assert.Null(s.Overwrite);                                       // the default (replace) is not stored
        Assert.True(s.Backup);
        Assert.Equal(@"{ProgramFiles}\Acme", s.Path);
        Assert.Equal("S-1-5-21-1-2-3-1105", CopyStep(acl: "admins", reader: "s-1-5-21-1-2-3-1105").Reader);
        // keeping an existing file: nothing is replaced, so there is nothing to back up
        var keep = CopyStep(overwrite: false, backup: true);
        Assert.False(keep.Overwrite);
        Assert.Null(keep.Backup);
        Assert.Contains("administrators only + read: CORP\\svc", Chain.Describe(CopyStep(acl: "admins", reader: "CORP\\svc")));
        Assert.Equal(new Chain.CopyOptions(true, "CORP\\svc", true, true, false), Chain.CopyOptions.Of(CopyStep(acl: "admins", reader: "CORP\\svc", backup: true)));
        Assert.Equal(new Chain.CopyOptions(), Chain.CopyOptions.Of(CopyStep(reader: "CORP\\svc")));
    }

    [Theory]
    [InlineData("Everyone")]
    [InlineData("BUILTIN\\Users")]
    [InlineData("CORP\\Domain Users")]
    [InlineData("NT AUTHORITY\\Authenticated Users")]
    [InlineData("S-1-1-0")]
    [InlineData("s-1-5-11")]
    [InlineData("S-1-5-32-545")]
    [InlineData("S-1-5-21-1-2-3-513")]
    [InlineData("S-1-5-21-1-2-3-515")]
    [InlineData("CORP\\a;b")]
    [InlineData("a\\b\\c")]
    [InlineData("'; whoami")]
    [InlineData("S-1-01-0")]                                          // Everyone, written with a leading zero
    [InlineData("S-1-5-021-1-2-3-513")]
    [InlineData("S-1-5-15")]                                          // This Organization
    [InlineData("S-1-5-113")]                                         // every local account
    [InlineData("S-1-18-1")]                                          // in nearly every Kerberos logon
    [InlineData("S-1-5-64-10")]                                       // every NTLM logon
    [InlineData("NT AUTHORITY\\This Organization")]
    public void BroadOrOddReadersAreRefused(string reader) =>
        Assert.ThrowsAny<ArgumentException>(() => CopyStep(acl: "admins", reader: reader));

    [Fact]
    public void ReaderSidsAreWrittenTheWindowsWay()
    {
        Assert.Equal("S-1-5-21-1-2-3-1105", CopyStep(acl: "admins", reader: "S-1-5-21-01-2-3-01105").Reader);
        Assert.Equal("S-admin", CopyStep(acl: "admins", reader: "S-admin").Reader);    // a name that only looks like a SID
        Assert.Equal("CORP\\Service", CopyStep(acl: "admins", reader: "CORP\\Service").Reader);
    }

    [Fact]
    public void BackupReadsTheOldFileOnlyThroughItsOwnName()
    {
        var copy = Chain.CopyScript("src", @"C:\Data", "a.cfg", new string('c', 64), new Chain.CopyOptions(Backup: true), "r", "o", "t");
        Assert.Contains("Copy-Backup $dest $bak", copy);
        Assert.DoesNotContain("Copy-Into $dest $bak", copy);
        // held open without delete sharing, and refused when the file has another name (a planted hard link)
        Assert.Contains("[IO.FileShare]::Read)", copy);
        Assert.Contains("$it.LinkType", copy);
        Assert.Equal("", PowerShellTests.ParseErrors(copy));
    }

    [Fact]
    public void KeepingAnExistingFileTrustsOnlyAnAdministratorsOne()
    {
        // overwrite=false where others can create files: a file a user put there first is not taken as the step's
        var copy = Chain.CopyScript("src", @"C:\Data", "a.cfg", new string('c', 64), new Chain.CopyOptions(Overwrite: false), "r", "o", "t");
        var keep = copy[copy.IndexOf("-not $overwrite", StringComparison.Ordinal)..];
        Assert.Contains("if (Test-OthersCreate $dir)", keep);
        Assert.Contains("GetOwner([Security.Principal.SecurityIdentifier])", keep);
        Assert.Contains("Test-AdminSid $eo", keep);
        Assert.Contains("LinkType", keep);
        Assert.True(keep.IndexOf("Test-OthersCreate", StringComparison.Ordinal) < keep.IndexOf("Already there, kept", StringComparison.Ordinal));
        Assert.Equal("", PowerShellTests.ParseErrors(copy));
        Assert.Equal("", PowerShellTests.Ps7Syntax(copy));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(null, false)]
    public void ASecretIsSentOverAnEncryptedSmbConnectionOnly(bool? encrypted, bool sent)
    {
        var be = new FakeTarget
        {
            SmbEncrypted = encrypted,
            OnRun = (t, _) =>
            {
                var b = t.Files.Keys.First(k => k.EndsWith(".ps1", StringComparison.Ordinal))[..^4];
                t.Files[b + ".run"] = "started"u8.ToArray();
                t.Files[b + ".out"] = Encoding.UTF8.GetBytes(new JsonObject { ["exit"] = 0, ["error"] = "", ["seconds"] = 1, ["output"] = "ok" }.ToJsonString());
            },
        };
        RemoteRunResult Run() => Chain.RunRemote("pc1", Creds, new CollectSettings { CleanupDelay = 0 },
            [new Chain.Payload("-f1.bin", Bytes: "top secret"u8.ToArray())],
            (p, run, o, tmp) => Chain.CopyScript(p["-f1.bin"], @"C:\Data", "a.key", new string('c', 64), new Chain.CopyOptions(AdminsOnly: true), run, o, tmp),
            (_, _) => { }, 60, be.Backend, requireEncryption: true);
        if (sent) Assert.Equal(0, Run().ExitCode);
        else
        {
            Assert.Contains("SMB", Assert.Throws<DeployError>(Run).Message);
            Assert.DoesNotContain(be.Put, p => p.EndsWith("-f1.bin", StringComparison.Ordinal));     // nothing was sent
            Assert.Empty(be.Ran);
        }
        Assert.Empty(be.Files);
    }

    [Fact]
    public void DeleteNeverRemovesAFolderSwappedIn()
    {
        var del = Chain.DeleteScript(@"C:\Data\a.cfg", "r", "o", "t");
        Assert.DoesNotContain("Remove-Item -LiteralPath $p", del);
        Assert.Contains("[IO.File]::Delete($p)", del);
        Assert.Equal("", PowerShellTests.ParseErrors(del));
    }

    [Fact]
    public void SecretFilesAreOnlyCopiedForAdministrators()
    {
        Assert.ThrowsAny<ArgumentException>(() => CopyStep(file: "Acme.Kit/1.0/license.key"));
        Assert.ThrowsAny<ArgumentException>(() => CopyStep(file: "Acme.Kit/1.0/license.key", acl: "inherit"));
        Assert.Equal("admins", CopyStep(file: "Acme.Kit/1.0/license.key", acl: "admins").Acl);
        Assert.ThrowsAny<ArgumentException>(() => CopyStep(acl: "everyone"));
        // a secret file is never run as an installer
        var e = SecretEntry();
        e.Files.Add(new PackageFile { Path = "Acme.Kit/1.0/tool.exe", Sha256 = new string('f', 64), Kind = "secret" });
        Assert.ThrowsAny<ArgumentException>(() => Chain.ValidateSteps(e, [new PackageStep { Type = "install", File = "Acme.Kit/1.0/tool.exe" }]));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32")]
    [InlineData(@"d:\windows")]
    [InlineData(@"C:\Users\Public\Desktop")]
    public void SystemFoldersNeedTheStepsPermission(string path)
    {
        Assert.ThrowsAny<ArgumentException>(() => CopyStep(path));
        Assert.Equal(path, CopyStep(path, system: true).Path);
        Assert.True(CopyStep(path, system: true).SystemPath);
    }

    [Theory]
    [InlineData(@"{programdata}\Acme\", @"{ProgramData}\Acme")]
    [InlineData(@"{ProgramFilesX86}\Acme\Conf", @"{ProgramFilesX86}\Acme\Conf")]
    public void FolderTokensAreAccepted(string path, string want) => Assert.Equal(want, Chain.ValidLocalPath(path));

    [Theory]
    [InlineData(@"{ProgramFiles}")]                                      // not the folder itself: one below it
    [InlineData(@"{ProgramFiles}\")]
    [InlineData(@"{ProgramFiles}Acme")]
    [InlineData(@"{SystemRoot}\Acme")]
    [InlineData(@"{ProgramFiles}\..\Windows")]
    [InlineData(@"{ProgramFiles}\a\*")]
    [InlineData(@"{ProgramFiles")]
    [InlineData(@"C:\{ProgramFiles}\a:b")]
    public void BadFolderTokensAreRefused(string path) => Assert.ThrowsAny<ArgumentException>(() => Chain.ValidLocalPath(path));

    [Fact]
    public void CopyScriptNeverWritesThroughAnExistingName()
    {
        var sha = new string('c', 64);
        var plain = Chain.CopyScript(@"C:\run\f.bin", @"{ProgramData}\Acme", "app.cfg", sha, new Chain.CopyOptions(), "r", "o", "t");
        Assert.Contains("Open-Dir $dir $true", plain);
        Assert.Contains("[IO.FileMode]::CreateNew", plain);
        Assert.Contains("[IO.File]::Move($part, $dest)", plain);
        Assert.Contains("$adminsOnly = $false", plain);
        var body = plain[..plain.IndexOf("} catch { $err", StringComparison.Ordinal)];       // the step, without the result frame
        Assert.DoesNotContain("Copy-Item", body);
        Assert.DoesNotContain("Move-Item", body);
        Assert.DoesNotContain("-Force -Destination", body);
        var locked = Chain.CopyScript(@"C:\run\f.bin", @"C:\Acme", "k.key", sha, new Chain.CopyOptions(true, "S-1-5-21-1-2-3-1105", false, false, true), "r", "o", "t");
        Assert.Contains("$adminsOnly = $true", locked);
        Assert.Contains("$overwrite = $false", locked);
        Assert.Contains("$systemOk = $true", locked);
        Assert.Contains("SetAccessRuleProtection($true, $false)", locked);
        foreach (var sid in Chain.BroadSids) Assert.Contains($"'{sid}'", locked);    // the computer checks the resolved reader too
    }

    [PwshFact]
    public void CopyAndDeleteScriptsParseInWindowsPowerShell()
    {
        var sha = new string('c', 64);
        var scripts = new[]
        {
            Chain.CopyScript(@"C:\run\f.bin", @"{ProgramFiles}\Acme", "app.cfg", sha, new Chain.CopyOptions(), "r", "o", "t"),
            Chain.CopyScript(@"C:\run\f.bin", @"C:\Acme", "it's.key", sha, new Chain.CopyOptions(true, "CORP\\svc", true, true, false), "r", "o", "t"),
            Chain.CopyScript(@"C:\run\f.bin", @"C:\Acme", "a.ini", sha, new Chain.CopyOptions(Overwrite: false), "r", "o", "t"),
            Chain.DeleteScript(@"{ProgramData}\Acme\old.cfg", "r", "o", "t"),
        };
        foreach (var s in scripts)
        {
            Assert.Equal("", PowerShellTests.ParseErrors(s));
            Assert.Equal("", PowerShellTests.Ps7Syntax(s));                  // Windows PowerShell 5.1 runs it
        }
    }

    [PwshFact]
    public void FolderTokensResolveOnTheComputer()
    {
        var (code, stdout, stderr, _) = Pwsh.Run(Chain.FolderGuard() + "\n" + """
            $env:ProgramW6432 = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'; $env:ProgramData = 'C:\ProgramData'
            Resolve-Dir '{ProgramFiles}\Acme'
            Resolve-Dir '{ProgramFilesX86}\Acme\'
            Resolve-Dir '{PROGRAMDATA}\Acme'
            Resolve-Dir 'D:\Data'
            foreach ($bad in @('{Temp}\x', 'C:\a\..\Windows', 'C:\a\.\b', '\\server\share', 'relative')) {
              try { Resolve-Dir $bad; 'ACCEPTED ' + $bad } catch { 'refused' }
            }
            Test-AdminSid 'S-1-5-18'; Test-AdminSid 'S-1-5-21-1-2-3-512'; Test-AdminSid 'S-1-5-32-545'; Test-AdminSid 'S-1-5-21-1-2-3-1105'
            """);
        Assert.True(code == 0, stdout + stderr);
        Assert.Equal(
            [@"C:\Program Files\Acme", @"C:\Program Files (x86)\Acme", @"C:\ProgramData\Acme", @"D:\Data",
             "refused", "refused", "refused", "refused", "refused", "True", "True", "False", "False"],
            stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    [Fact]
    public void SecretFilesAreCopiedInDemoOnlyForAdministrators()
    {
        using var f = new ServiceFixture(secrets: new SecretStore(null, new PackagesTests.XorProtector()));
        var app = f.App;
        app.FullScan();
        app.Settings.Packages.Folder = f.Temp.File("pk");
        using (var up = app.UploadPackage("Acme.Kit", "license.key", "1.0", "Acme Kit", secret: true))
        {
            up.Write("top secret"u8);
            up.Commit();
        }
        var key = app.Library().Get("Acme.Kit")!.Files[0];
        Assert.Equal("secret", key.Kind);
        Assert.ThrowsAny<ArgumentException>(() => app.PackageSetSteps("Acme.Kit", [new PackageStep { Type = "copy", File = key.Path, Path = @"{ProgramData}\Acme" }]));
        app.PackageSetSteps("Acme.Kit", [new PackageStep { Type = "copy", File = key.Path, Path = @"{ProgramData}\Acme", Acl = "admins", Reader = "CORP\\svc" }]);
        var names = app.Computers().Where(c => c["online"] is true).Take(2).Select(c => (string)c["name"]!).ToList();
        var r = app.StartChainDeployment("Acme.Kit", names);
        Assert.Equal("done", f.WaitJob(((JobInfo)r["job"]!).Id).Status);
        var log = app.DeploymentLog((long)r["id"]!);
        Assert.Contains("secret: stored encrypted", log);
        Assert.Contains("administrators only + read: CORP\\svc", log);
        Assert.Contains($"Checked: {key.Path} matches its registered SHA-256", log);   // the encrypted file, checked before sending
        Assert.DoesNotContain("top secret", log);
    }

    [Fact]
    public void TooManyStepsAreRefused() =>
        Assert.ThrowsAny<ArgumentException>(() => Chain.ValidateSteps(Entry(), Enumerable.Range(0, Chain.MaxSteps + 1).Select(_ => new PackageStep { Type = "scan" })));

    [Fact]
    public void MagicPacketAndAddresses()
    {
        var p = Chain.MagicPacket("00-1A-2b-3C-4d-5E")!;
        Assert.Equal(102, p.Length);
        Assert.All(p[..6], b => Assert.Equal(0xFF, b));
        Assert.Equal(new byte[] { 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E }, p[96..]);
        Assert.Equal(p, Chain.MagicPacket("00:1a:2b:3c:4d:5e"));
        Assert.Equal(p, Chain.MagicPacket("001A2B3C4D5E"));
        foreach (var bad in new[] { null, "", "00-1A-2B-3C-4D", "00-1A:2B-3C-4D-5E", "zz-1A-2B-3C-4D-5E", "00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF" })
            Assert.Null(Chain.MagicPacket(bad));
        Assert.Equal(["255.255.255.255", "10.1.2.255"], Chain.WolAddresses("10.1.2.33"));
        Assert.Equal(["255.255.255.255"], Chain.WolAddresses("garbage"));
    }

    [Fact]
    public void PathsInTheScriptsStayInsideTheLiterals()
    {
        var evil = @"C:\Data\it's ‘x’";
        var del = Chain.DeleteScript(evil, "r", "o", "t");
        Assert.Contains("Resolve-Dir 'C:\\Data\\it''s ‘‘x’’'", del);
        var copy = Chain.CopyScript("src", evil, "a'b.cfg", new string('c', 64), new Chain.CopyOptions(Reader: "CORP\\o'brien"), "r", "o", "t");
        Assert.Contains("Resolve-Dir 'C:\\Data\\it''s ‘‘x’’'", copy);
        Assert.Contains("$name = 'a''b.cfg'", copy);
        Assert.Contains("$reader = 'CORP\\o''brien'", copy);
        Assert.Contains("Get-FileHash", copy);
        Assert.Contains("& cmd.exe /d /c 'C:\\run\\u.cmd'", Chain.ScriptRunner("cmd", @"C:\run\u.cmd", "r", "o", "t"));
        Assert.Contains("-File 'C:\\run\\u.ps1'", Chain.ScriptRunner("powershell", @"C:\run\u.ps1", "r", "o", "t"));
        Assert.Contains("shutdown.exe /r /f /t 15 ", Chain.PowerScript(true, 1, "r", "o", "t"));
        Assert.Contains("shutdown.exe /s /f /t 60 ", Chain.PowerScript(false, 60, "r", "o", "t"));
        var cmd = Encoding.UTF8.GetString(Chain.CmdFileBytes("echo a\necho b"));
        Assert.Equal("@echo off\r\nchcp 65001 >nul\r\necho a\r\necho b\r\n", cmd);
    }

    [Fact]
    public void RemoteRunnerSendsTheScriptFileAndCleansUp()
    {
        var be = new FakeTarget
        {
            OnRun = (t, _) =>
            {
                var b = t.Files.Keys.First(k => k.EndsWith(".ps1", StringComparison.Ordinal))[..^4];
                t.Files[b + ".run"] = "started"u8.ToArray();
                t.Files[b + ".out"] = Encoding.UTF8.GetBytes(new JsonObject { ["exit"] = 3, ["error"] = "", ["seconds"] = 2, ["output"] = "hello" }.ToJsonString());
            },
        };
        var steps = new List<string>();
        var res = Chain.RunRemote("pc1", Creds, new CollectSettings { CleanupDelay = 0 },
            [new Chain.Payload("-user.cmd", Bytes: Chain.CmdFileBytes("exit /b 3"))],
            (p, run, o, tmp) => Chain.ScriptRunner("cmd", p["-user.cmd"], run, o, tmp), (s, _) => steps.Add(s), 60, be.Backend);
        Assert.Equal(3, res.ExitCode);
        Assert.Equal("hello", res.Output);
        Assert.Contains(be.Put, p => p.EndsWith("-user.cmd", StringComparison.Ordinal));
        Assert.Empty(be.Files);                                           // script, payload and result all removed
        Assert.Equal(["connecting", "copying", "starting", "running", "cleanup"], steps.Distinct());
    }

    [Fact]
    public void ChainDeploymentRunsEveryStepInOrderInDemo()
    {
        App.FullScan();
        App.Settings.Packages.Folder = _f.Temp.File("pk");
        using (var up = App.UploadPackage("Acme.Kit", "AcmeSetup.exe", "1.0", "Acme Kit"))
        {
            up.Write(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("installer", 200))));
            up.Commit();
        }
        var exe = App.Library().Get("Acme.Kit")!.Files[0].Path;
        Assert.ThrowsAny<ArgumentException>(() => App.StartChainDeployment("Acme.Kit", [(string)App.Computers()[0]["name"]!]));   // no steps yet
        App.PackageSetSteps("Acme.Kit",
        [
            new PackageStep { Type = "copy", File = exe, Path = @"C:\ProgramData\Acme" },
            new PackageStep { Type = "powershell", Script = "Write-Output ok" },
            new PackageStep { Type = "install", File = exe, Args = "/S" },
            new PackageStep { Type = "reboot", Wait = true },
            new PackageStep { Type = "scan" },
        ]);
        Assert.Equal(5, App.Library().Get("Acme.Kit")!.Steps.Count);
        var names = App.Computers().Where(c => c["online"] is true).Take(3).Select(c => (string)c["name"]!).ToList();
        var r = App.StartChainDeployment("Acme.Kit", names);
        Assert.Equal("done", _f.WaitJob(((JobInfo)r["job"]!).Id).Status);
        var dep = App.Store.Deployment((long)r["id"]!)!;
        Assert.Equal("chain", dep["kind"]);
        Assert.Equal("copy → powershell → install → reboot → scan", dep["args"]);
        var targets = (List<Row>)dep["targets"]!;
        Assert.All(targets, t => Assert.Equal("done", t["step"]));
        Assert.Contains(targets, t => t["outcome"] as string is "ok" or "reboot");
        var log = App.DeploymentLog((long)r["id"]!);
        foreach (var i in Enumerable.Range(1, 5)) Assert.Contains($"Step {i}/5", log);
        Assert.True(log.IndexOf("Step 1/5", StringComparison.Ordinal) < log.IndexOf("Step 5/5", StringComparison.Ordinal));
        // a failed computer is repeated with the chain, not with a single installer
        var failed = targets.Where(t => t["outcome"] as string == "failed").ToList();
        if (failed.Count > 0) Assert.Equal("chain", App.Store.Deployment((long)App.RetryDeployment((long)r["id"]!)["id"]!)!["kind"]);
    }

    [Fact]
    public void FailedStepStopsTheChainUnlessContinueOnError()
    {
        App.FullScan();
        App.Settings.Packages.Folder = _f.Temp.File("pk2");
        App.PackageCreate("Acme.Wake", "Wake");
        var sent = new List<string>();
        App.WolSender = (h, _, _) => sent.Add(h);
        // an offline computer without a MAC address: wake on LAN fails at once
        var off = App.Computers().First(c => c["online"] is false);
        App.PackageSetSteps("Acme.Wake", [new PackageStep { Type = "wol", Seconds = 0 }, new PackageStep { Type = "scan" }]);
        var r = App.StartChainDeployment("Acme.Wake", [(string)off["name"]!]);
        _f.WaitJob(((JobInfo)r["job"]!).Id);
        var log = App.DeploymentLog((long)r["id"]!);
        var t = Assert.Single((List<Row>)App.Store.Deployment((long)r["id"]!)!["targets"]!);
        Assert.Equal("failed", t["outcome"]);
        Assert.Contains("Chain stopped", log);
        Assert.DoesNotContain("Step 2/2", log);
        // a repeat runs exactly the original chain: refused once the chain was changed, allowed while it is the same
        var first = (long)r["id"]!;
        App.PackageSetSteps("Acme.Wake", [new PackageStep { Type = "wol", Seconds = 0, ContinueOnError = true }, new PackageStep { Type = "scan" }]);
        Assert.ThrowsAny<ArgumentException>(() => App.RetryDeployment(first));
        App.PackageSetSteps("Acme.Wake", [new PackageStep { Type = "wol", Seconds = 0 }, new PackageStep { Type = "scan" }]);
        _f.WaitJob(((JobInfo)App.RetryDeployment(first)["job"]!).Id);
        App.PackageSetSteps("Acme.Wake", [new PackageStep { Type = "wol", Seconds = 0, ContinueOnError = true }, new PackageStep { Type = "scan" }]);
        r = App.StartChainDeployment("Acme.Wake", [(string)off["name"]!]);
        _f.WaitJob(((JobInfo)r["job"]!).Id);
        Assert.Contains("Step 2/2", App.DeploymentLog((long)r["id"]!));
    }

    [Fact]
    public void ShutdownOnlyIfWokenSkipsAComputerThatWasAlreadyOn()
    {
        Assert.True(Chain.ValidateSteps(Entry(), [new PackageStep { Type = "shutdown", OnlyIfWoken = true }])[0].OnlyIfWoken);
        Assert.Null(Chain.ValidateSteps(Entry(), [new PackageStep { Type = "reboot", OnlyIfWoken = true }])[0].OnlyIfWoken);   // shutdown only
        App.FullScan();
        App.LocalNames = [];
        App.Settings.Packages.Folder = _f.Temp.File("pk4");
        App.PackageCreate("Acme.Night", "Night");
        App.PackageSetSteps("Acme.Night", [new PackageStep { Type = "wol", Seconds = 30 }, new PackageStep { Type = "shutdown", OnlyIfWoken = true }]);
        var c = App.Computers().First(x => x["online"] is true && (x["inventory"] as JsonObject)?["mac_address"] is not null);
        var name = (string)c["name"]!;
        string Run()
        {
            var r = App.StartChainDeployment("Acme.Night", [name]);
            _f.WaitJob(((JobInfo)r["job"]!).Id);
            Assert.Equal("ok", Assert.Single((List<Row>)App.Store.Deployment((long)r["id"]!)!["targets"]!)["outcome"]);
            return App.DeploymentLog((long)r["id"]!);
        }
        // already on: no packet, no shutdown
        App.ProbeOverride = (_, _, _) => new ProbeResult("10.0.0.1", [445]);
        App.WolSender = (_, _, _) => throw new InvalidOperationException("the computer is on");
        var log = Run();
        Assert.Contains("already on", log);
        Assert.Contains("Shutdown skipped", log);
        // off until the packet arrives: the chain woke it, so it is shut down again
        var sent = false;
        App.ProbeOverride = (_, _, _) => sent ? new ProbeResult("10.0.0.1", [445]) : ProbeResult.None;
        App.WolSender = (_, _, _) => sent = true;
        log = Run();
        Assert.True(sent);
        Assert.DoesNotContain("Shutdown skipped", log);
        Assert.Contains("Step 2/2: shutdown in 30s (only if woken by wake on LAN)", log);
    }

    [Fact]
    public void PackageWithoutFilesCanBeCreatedOnce()
    {
        App.Settings.Packages.Folder = _f.Temp.File("pk3");
        var e = App.PackageCreate("Acme.Empty", " Empty ", "2.0");
        Assert.Equal("Empty", e.Name);
        Assert.Empty(e.Files);
        Assert.ThrowsAny<Exception>(() => App.PackageCreate("acme.empty", "again"));
        Assert.ThrowsAny<Exception>(() => App.PackageCreate("../x", "bad"));
        var row = Assert.Single((List<PackageRow>)App.PackagesStatus()["packages"]!);
        Assert.Empty(row.Steps);
    }
}
