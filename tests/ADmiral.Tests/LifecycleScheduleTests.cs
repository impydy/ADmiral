using System.Text;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Tests;

/// <summary>Hardware health / lifecycle, uninstalling programs and deployments that start in a maintenance window.</summary>
public sealed class LifecycleScheduleTests : IDisposable
{
    private readonly ServiceFixture _f = new();
    private readonly CoreTemp _tmp = new();
    private AdmiralService App => _f.App;

    public void Dispose()
    {
        _f.Dispose();
        _tmp.Dispose();
    }

    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

    // ------------------------------------------------------------------ hardware health
    private static Dictionary<string, List<JsonObject>> Items(params (string Kind, JsonObject Row)[] rows) =>
        rows.GroupBy(r => r.Kind).ToDictionary(g => g.Key, g => g.Select(r => r.Row).ToList());

    [Fact]
    public void AHealthyNewComputerHasNoFindings()
    {
        var inv = new JsonObject { ["bios_date"] = "2025-06-01T00:00:00+00:00" };
        var h = Lifecycle.Assess(inv, Items(("physical_disks", new JsonObject { ["name"] = "NVMe", ["health"] = "Healthy", ["wear"] = 3 })),
                                 null, "2028-06-01", new LifecycleSettings(), Now);
        Assert.Equal("ok", h.Level);
        Assert.Empty(h.Findings);
        Assert.Equal("bios", h.AgeSource);
        Assert.Equal(1.5, h.AgeYears);                                 // 566 days
        Assert.Equal("ok", h.Disks);
        Assert.Equal("ok", h.Warranty);
    }

    [Fact]
    public void WornAndOldHardwareIsReported()
    {
        var cfg = new LifecycleSettings { ReplaceYears = 5, BatteryMinPercent = 60, WarrantyWarnDays = 60, CertWarnDays = 30 };
        var h = Lifecycle.Assess(new JsonObject { ["bios_date"] = "2024-01-01T00:00:00+00:00" }, Items(
                ("physical_disks", new JsonObject { ["name"] = "SSD1", ["health"] = "Healthy", ["wear"] = 96 }),
                ("physical_disks", new JsonObject { ["name"] = "HDD2", ["health"] = "Warning", ["read_errors"] = 4 }),
                ("batteries", new JsonObject { ["design_mwh"] = 50000, ["full_mwh"] = 21000 }),
                ("certificates", new JsonObject { ["store"] = "My", ["subject"] = "CN=pc1", ["private_key"] = true, ["not_after"] = "2026-12-01T00:00:00+00:00" }),
                ("certificates", new JsonObject { ["store"] = "My", ["subject"] = "CN=pc1b", ["private_key"] = true, ["not_after"] = "2027-01-05T00:00:00+00:00" }),
                ("certificates", new JsonObject { ["store"] = "My", ["subject"] = "CN=nokey", ["private_key"] = false, ["not_after"] = "2020-01-01T00:00:00+00:00" }),
                ("certificates", new JsonObject { ["store"] = "Remote Desktop", ["subject"] = "CN=pc1", ["self_signed"] = true, ["private_key"] = true, ["not_after"] = "2026-01-01T00:00:00+00:00" })),
            purchaseDate: "2019-03-01", warrantyEnd: "2027-01-10", cfg, Now);
        Assert.Equal("bad", h.Level);
        Assert.Equal("purchase", h.AgeSource);                       // the date entered by hand wins over the BIOS date
        Assert.True(h.Replace);
        Assert.Equal("bad", h.Disks);
        Assert.Equal(96, h.Wear);
        Assert.Equal(42, h.Battery);
        Assert.Equal("soon", h.Warranty);
        Assert.Equal(1, h.CertsExpired);                              // the key-less one and Windows' own RDP certificate do not count
        Assert.Equal(1, h.CertsSoon);
        Assert.Equal(["old", "disk_wear", "disk_warning", "disk_errors", "battery", "warranty_soon", "cert_expired", "cert_soon"], h.Findings.Select(f => f.Code));
        Assert.Equal("96", h.Findings.Single(f => f.Code == "disk_wear").Values["wear"]);
    }

    [Fact]
    public void AVirtualMachineGetsNoAgeFromItsBiosDate()
    {
        var vm = new JsonObject { ["manufacturer"] = "Microsoft Corporation", ["model"] = "Virtual Machine", ["bios_date"] = "2012-11-26T00:00:00+00:00" };
        var h = Lifecycle.Assess(vm, Items(), null, null, new LifecycleSettings(), Now);
        Assert.Equal("virtual", h.AgeSource);
        Assert.Null(h.AgeYears);
        Assert.False(h.Replace);
        Assert.Empty(h.Findings);
        Assert.True(Lifecycle.Assess(vm, Items(), "2015-01-01", null, new LifecycleSettings(), Now).Replace);   // a purchase date still counts
        Assert.False(Lifecycle.IsVirtual(new JsonObject { ["manufacturer"] = "Dell Inc.", ["model"] = "OptiPlex 7010" }));
        Assert.True(Lifecycle.IsVirtual(new JsonObject { ["manufacturer"] = "VMware, Inc.", ["model"] = "VMware20,1" }));
    }

    [Theory]
    [InlineData("2024-03-05", "2024-03-05")]
    [InlineData("2024.03.05", "2024-03-05")]
    [InlineData("2024. 03. 05.", "2024-03-05")]
    [InlineData("  ", null)]
    public void DatesAreCleaned(string input, string? expected) => Assert.Equal(expected, Lifecycle.CleanDate(input));

    [Theory]
    [InlineData("05/03/2024")]
    [InlineData("1970-01-01")]
    [InlineData("2024-13-01")]
    [InlineData("'; drop table computers; --")]
    public void BadDatesAreRefused(string input) => Assert.Throws<ArgumentException>(() => Lifecycle.CleanDate(input));

    [Fact]
    public void LifecycleDatesAreStoredAndShownOnTheHardwareReport()
    {
        App.FullScan();
        var comps = App.Computers().Where(c => c["inventory"] is not null).Take(2).Select(c => (string)c["name"]!).ToList();
        Assert.Equal(2, App.SetLifecycle(comps, "2020-02-02", "2023.01.31"));
        Assert.Equal(1, App.SetLifecycle([comps[1]], null, ""));           // keep the purchase date, clear the warranty
        var c0 = App.Computer(_f.Guid(comps[0]));
        Assert.Equal("2020-02-02", c0["purchase_date"]);
        Assert.Equal("2023-01-31", c0["warranty_end"]);
        var hw = (HardwareHealth)c0["hardware"]!;
        Assert.Equal("purchase", hw.AgeSource);
        Assert.Equal("expired", hw.Warranty);
        var c1 = App.Computer(_f.Guid(comps[1]));
        Assert.Equal("2020-02-02", c1["purchase_date"]);
        Assert.Null(c1["warranty_end"]);
        var report = App.HardwareReport();
        Assert.Equal(App.Computers().Count, report.Count);
        var row = report.Single(r => (string)r["name"]! == comps[0]);
        Assert.Equal("2020-02-02", row["purchase_date"]);
        Assert.IsType<HardwareHealth>(row["hardware"]);
        // the demo inventory brings disks, startup items, tasks and certificates
        var items = App.Store.Items(_f.Guid(comps[0]));
        Assert.NotEmpty(items["physical_disks"]);
        Assert.NotEmpty(items["startup"]);
        Assert.NotEmpty(items["tasks"]);
        Assert.NotEmpty(items["certificates"]);
        Assert.Throws<ArgumentException>(() => App.SetLifecycle(comps, "not a date", null));
    }

    [Fact]
    public void HealthSectionOnlyReadsAndIsInEveryScript()
    {
        Assert.Contains("health", Collector.SectionNames);
        var script = Collector.Script("health");
        foreach (var part in new[] { "Get-PhysicalDisk", "BatteryStaticData", "Win32_StartupCommand", "Get-ScheduledTask", "Cert:\\LocalMachine\\" })
            Assert.Contains(part, script);
        Assert.Contains("$r.certificates", Collector.CombinedScript());
        Assert.Contains("$r.bios_date = D $bios.ReleaseDate", Collector.CombinedScript());
        foreach (var k in new[] { "physical_disks", "batteries", "startup", "tasks", "certificates" }) Assert.Contains(k, Db.ListKinds);
        // a single object (PowerShell's one-item list) becomes a list
        var n = Collector.Normalize(new JsonObject { ["tasks"] = new JsonObject { ["name"] = "t" } });
        Assert.Single((JsonArray)n["tasks"]!);
    }

    [Fact]
    public void HealthScriptParsesInPowerShell() => PowerShellTests.AssertParses(Collector.Script("health"), _tmp);

    // ------------------------------------------------------------------ uninstall
    [Fact]
    public void UninstallScriptTakesTheNamesAsDataAndParses()
    {
        var evil = "Evil'; Remove-Item C:\\ -Recurse; '";
        var script = Chain.UninstallScript(@"C:\Windows\ADmiral\x\admiral-x-names.txt", "/S", "run", "out", "tmp");
        Assert.DoesNotContain("Remove-Item", script);
        Assert.Contains("msiexec.exe", script);
        Assert.Contains("QuietUninstallString", script);
        Assert.Contains("$extra = '/S'", script);
        var bytes = Chain.NamesFileBytes(["7-Zip 24.09 (x64)", evil, "line\nbreak", "  "]);
        Assert.Equal("7-Zip 24.09 (x64)\n" + evil + "\nline break\n", Encoding.UTF8.GetString(bytes));
        Assert.Throws<DeployError>(() => Chain.UninstallScript("n.txt", "/S\u0007", "run", "out", "tmp"));
        PowerShellTests.AssertParses(script, _tmp);
    }

    [Fact]
    public void UninstallRunsAsADeploymentAndCanBeRepeated()
    {
        App.FullScan();
        var program = App.SoftwareList().OrderByDescending(s => s.Devices).First();
        var info = App.UninstallInfo(program.Key);
        Assert.NotEmpty((List<string>)info["names"]!);
        var devices = ((List<string>)info["devices"]!).Take(4).ToList();
        var r = App.StartUninstall(program.Key, devices, "/S");
        Assert.Equal("done", _f.WaitJob(((JobInfo)r["job"]!).Id).Status);
        var dep = App.Store.Deployment((long)r["id"]!)!;
        Assert.Equal("uninstall", dep["kind"]);
        Assert.Equal(program.Key, dep["package_id"]);
        Assert.Equal("/S", dep["args"]);
        Assert.All((List<Row>)dep["targets"]!, t => Assert.Contains(t["outcome"] as string, new[] { "ok", "current", "unreachable", "failed" }));
        var log = App.DeploymentLog((long)r["id"]!);
        Assert.Contains($"uninstall of {program.Name}", log);
        Assert.Contains("Display names looked for", log);
        Assert.Throws<ArgumentException>(() => App.StartUninstall("no such program at all", devices));
        Assert.Throws<ArgumentException>(() => App.StartUninstall(program.Key, []));
    }

    // ------------------------------------------------------------------ schedule timing
    private static DeploySchedule Weekly(int days, string time = "22:00", int window = 120) => new()
    {
        Name = "w", Action = "install", PackageId = "p", File = "p/1/setup.msi", Computers = ["pc"], Repeat = "weekly", Days = days,
        StartDate = new DateOnly(2026, 12, 1), StartTime = TimeOnly.Parse(time, System.Globalization.CultureInfo.InvariantCulture), WindowMinutes = window,
    };

    [Fact]
    public void WeeklyWindowsOpenOnTheChosenDays()
    {
        var s = Weekly(Schedules.DayBit(DayOfWeek.Tuesday) | Schedules.DayBit(DayOfWeek.Saturday));
        // Saturday 2026-12-19 12:00 -> that evening; at 23:00 the window is still open, at 00:30 it closed
        Assert.Equal(new DateTime(2026, 12, 19, 22, 0, 0), Schedules.NextOpening(s, new DateTime(2026, 12, 19, 12, 0, 0), includeOpen: true));
        Assert.Equal(new DateTime(2026, 12, 19, 22, 0, 0), Schedules.NextOpening(s, new DateTime(2026, 12, 19, 23, 0, 0), includeOpen: true));
        Assert.Equal(new DateTime(2026, 12, 22, 22, 0, 0), Schedules.NextOpening(s, new DateTime(2026, 12, 19, 23, 0, 0), includeOpen: false));
        Assert.Equal(new DateTime(2026, 12, 22, 22, 0, 0), Schedules.NextOpening(s, new DateTime(2026, 12, 20, 0, 30, 0), includeOpen: true));
    }

    [Fact]
    public void MonthlyUsesTheLastDayOfShortMonthsAndOnceEnds()
    {
        var m = Weekly(0) with { Repeat = "monthly", Days = 31, StartTime = new TimeOnly(1, 0) };
        Assert.Equal(new DateTime(2027, 2, 28, 1, 0, 0), Schedules.NextOpening(m, new DateTime(2027, 2, 1), includeOpen: true));
        Assert.Equal(new DateTime(2027, 3, 31, 1, 0, 0), Schedules.NextOpening(m, new DateTime(2027, 2, 28, 5, 0, 0), includeOpen: true));
        var once = Weekly(0) with { Repeat = "once", StartDate = new DateOnly(2026, 12, 24), StartTime = new TimeOnly(20, 0) };
        Assert.Equal(new DateTime(2026, 12, 24, 20, 0, 0), Schedules.NextOpening(once, new DateTime(2026, 12, 19), includeOpen: true));
        Assert.Null(Schedules.NextOpening(once, new DateTime(2026, 12, 24, 20, 0, 0), includeOpen: false));
        Assert.Null(Schedules.NextOpening(once, new DateTime(2026, 12, 25), includeOpen: true));
    }

    [Fact]
    public void DueStateFollowsTheWindow()
    {
        var s = Weekly(Schedules.AllWeekdays) with { NextRun = Now };
        Assert.Equal(Schedules.Due.No, Schedules.State(s, Now.AddMinutes(-1)));
        Assert.Equal(Schedules.Due.Run, Schedules.State(s, Now.AddMinutes(119)));
        Assert.Equal(Schedules.Due.Missed, Schedules.State(s, Now.AddMinutes(120)));
        Assert.Equal(Schedules.Due.No, Schedules.State(s with { Enabled = false }, Now.AddMinutes(5)));
        Assert.Equal(Schedules.Due.No, Schedules.State(s with { NextRun = null }, Now.AddMinutes(5)));
    }

    [Fact]
    public void ASkippedLocalTimeRunsAnHourLater()
    {
        var zone = TimeZoneInfo.CreateCustomTimeZone("t", TimeSpan.FromHours(1), "t", "t", "t",
        [
            TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(DateTime.MinValue.Date, DateTime.MaxValue.Date, TimeSpan.FromHours(1),
                TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 2, 0, 0), 3, 5, DayOfWeek.Sunday),
                TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 3, 0, 0), 10, 5, DayOfWeek.Sunday)),
        ]);
        // 2027-03-28 02:30 does not exist there (clocks jump from 02:00 to 03:00)
        Assert.Equal(new DateTimeOffset(2027, 3, 28, 1, 30, 0, TimeSpan.Zero), Schedules.ToUtc(new DateTime(2027, 3, 28, 2, 30, 0), zone));
        Assert.Equal(new DateTimeOffset(2027, 1, 10, 21, 0, 0, TimeSpan.Zero), Schedules.ToUtc(new DateTime(2027, 1, 10, 22, 0, 0), zone));
    }

    [Theory]
    [InlineData("", "install", "weekly", 1, 120)]
    [InlineData("x", "format", "weekly", 1, 120)]
    [InlineData("x", "install", "hourly", 1, 120)]
    [InlineData("x", "install", "weekly", 0, 120)]
    [InlineData("x", "install", "monthly", 32, 120)]
    [InlineData("x", "install", "weekly", 1, 5)]
    [InlineData("x", "install", "weekly", 1, 2000)]
    public void BadSchedulesAreRefused(string name, string action, string repeat, int days, int window) =>
        Assert.Throws<ArgumentException>(() => Schedules.Validate(Weekly(days, window: window) with { Name = name, Action = action, Repeat = repeat }));

    [Fact]
    public void ScheduleNeedsTargets() =>
        Assert.Throws<ArgumentException>(() => Schedules.Validate(Weekly(1) with { Computers = [" "], Fleets = [] }));

    // ------------------------------------------------------------------ schedules in the service
    private string Installer()
    {
        App.Settings.Packages.Folder = _f.Temp.File("pk");
        using (var up = App.UploadPackage("Acme.Tool", "AcmeTool.msi", "2.0", "Acme Tool"))
        {
            up.Write(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("msi", 300))));
            up.Commit();
        }
        return App.Library().Get("Acme.Tool")!.Files[0].Path;
    }

    [Fact]
    public void AScheduleRunsOnceInItsWindowAndMovesOn()
    {
        App.FullScan();
        var file = Installer();
        var names = App.Computers().Where(c => c["online"] is true).Take(3).Select(c => (string)c["name"]!).ToList();
        var local = Schedules.ToLocal(Now);
        var clock = Now;
        App.ScheduleClock = () => clock;
        var saved = App.SaveSchedule(new DeploySchedule
        {
            Name = "Nightly tool", Action = "install", PackageId = "Acme.Tool", File = file, Args = "/qn", Computers = names, Repeat = "daily",
            StartDate = DateOnly.FromDateTime(local), StartTime = TimeOnly.FromDateTime(local.AddMinutes(10)), WindowMinutes = 60,
        });
        Assert.Equal(Now.AddMinutes(10), saved.NextRun);
        Assert.All(saved.Computers, g => Assert.Equal(36, g.Length));             // stored as GUIDs, not names
        Assert.Empty(App.RunDueSchedules(Now));                                   // not yet

        clock = Now.AddMinutes(15);
        var started = App.RunDueSchedules(clock);
        var dep = Assert.Single(started);
        Assert.Empty(App.RunDueSchedules(clock));                                 // the window is taken: never twice
        var job = App.Jobs.List().First(j => j.Kind == "deploy");
        Assert.Equal("done", _f.WaitJob(job.Id).Status);
        Assert.Contains("Started by schedule 'Nightly tool'", App.DeploymentLog(dep));
        var after = App.Store.Schedule(saved.Id)!;
        Assert.Equal(dep, after.LastDeployment);
        Assert.Null(after.LastError);
        Assert.Equal(Now.AddMinutes(10).AddDays(1), after.NextRun);

        // ADmiral was off for the whole next window: it is skipped, never started late
        clock = Now.AddDays(1).AddMinutes(200);
        Assert.Empty(App.RunDueSchedules(clock));
        var missed = App.Store.Schedule(saved.Id)!;
        Assert.Contains("Nightly tool", missed.LastError);                       // the (localized) "skipped" note
        Assert.Equal(dep, missed.LastDeployment);
        Assert.Equal(Now.AddMinutes(10).AddDays(2), missed.NextRun);

        // switched off: nothing runs; the list shows it
        App.SetScheduleEnabled(saved.Id, false);
        Assert.Null(App.Store.Schedule(saved.Id)!.NextRun);
        Assert.Empty(App.RunDueSchedules(Now.AddDays(2).AddMinutes(15)));
        var row = Assert.Single(App.ScheduleList());
        Assert.Equal("Nightly tool", row["name"]);
        Assert.Equal(false, row["enabled"]);
        App.DeleteSchedule(saved.Id);
        Assert.Empty(App.ScheduleList());
    }

    [Fact]
    public void SkipCurrentLeavesOutComputersThatAlreadyHaveTheVersion()
    {
        App.FullScan();
        var program = App.SoftwareList().OrderByDescending(s => s.Devices).First();
        var withIt = App.UninstallInfo(program.Key)["devices"] as List<string>;
        var without = App.Computers().Select(c => (string)c["guid"]!).Where(g => !withIt!.Contains(g)).Take(2).ToList();
        var targets = withIt!.Take(2).Concat(without).ToList();
        App.ScheduleClock = () => Now;
        var local = Schedules.ToLocal(Now);
        var s = App.SaveSchedule(new DeploySchedule
        {
            Name = "Remove it", Action = "uninstall", PackageId = program.Key, Computers = targets, Repeat = "once", SkipCurrent = true,
            StartDate = DateOnly.FromDateTime(local), StartTime = TimeOnly.FromDateTime(local.AddMinutes(-5)), WindowMinutes = 30,
        });
        Assert.Equal(Now.AddMinutes(-5), s.NextRun);                               // a window open right now counts
        var r = App.RunScheduleNow(s.Id);
        _f.WaitJob(((JobInfo)r["job"]!).Id);
        var dep = App.Store.Deployment((long)r["id"]!)!;
        Assert.Equal(withIt.Take(2).Order(), ((List<Row>)dep["targets"]!).Select(t => (string)t["guid"]!).Order());
        Assert.Contains("without the program left out", App.DeploymentLog((long)r["id"]!));
        Assert.Equal(Now.AddMinutes(-5), App.Store.Schedule(s.Id)!.NextRun);         // run by hand: its window stays
    }

    [Fact]
    public void ASchedulePastItsDateOrForAMissingPackageIsRefused()
    {
        App.ScheduleClock = () => Now;
        var names = new List<string> { (string)App.Computers()[0]["name"]! };
        Assert.Throws<ArgumentException>(() => App.SaveSchedule(new DeploySchedule
        {
            Name = "x", Action = "chain", PackageId = "No.Such.Package", Computers = names, Repeat = "daily", StartDate = new DateOnly(2026, 12, 1), StartTime = new TimeOnly(1, 0),
        }));
        var file = Installer();
        Assert.Throws<ArgumentException>(() => App.SaveSchedule(new DeploySchedule
        {
            Name = "x", Action = "install", PackageId = "Acme.Tool", File = file, Computers = names, Repeat = "once", StartDate = new DateOnly(2026, 1, 1), StartTime = new TimeOnly(1, 0),
        }));
        Assert.Throws<KeyNotFoundException>(() => App.SaveSchedule(new DeploySchedule
        {
            Name = "x", Action = "install", PackageId = "Acme.Tool", File = file, Computers = ["NOSUCHPC"], Repeat = "daily", StartDate = new DateOnly(2026, 1, 1), StartTime = new TimeOnly(1, 0),
        }));
    }
}
