using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Core;

// Hardware health / lifecycle, uninstalling programs, and deployments that start by themselves in a maintenance window.
public sealed partial class AdmiralService
{
    // ------------------------------------------------------------------ hardware health and lifecycle
    private static readonly string[] HealthKinds = ["physical_disks", "batteries", "certificates"];

    /// <summary>Every computer with its hardware health (<see cref="Lifecycle.Assess"/>): guid, name, ou, online, manufacturer,
    /// model, serial, chassis, bios_date, purchase_date, warranty_end, collected_at, hardware.</summary>
    public List<Row> HardwareReport()
    {
        var items = Store.ItemsOfKinds(HealthKinds);
        var now = DateTimeOffset.UtcNow;
        var outList = new List<Row>();
        foreach (var c in Store.Computers(Settings.StaleDays))
        {
            var guid = (string)c["guid"]!;
            var inv = c["inventory"] as JsonObject;
            var mine = items.GetValueOrDefault(guid) ?? [];
            string I(string k) => Str(inv?[k]);
            outList.Add(new Row
            {
                ["guid"] = guid, ["name"] = c["name"], ["ou"] = c["ou"], ["online"] = c["online"], ["manufacturer"] = I("manufacturer"), ["model"] = I("model"),
                ["serial"] = I("serial"), ["chassis"] = I("chassis"), ["bios_date"] = I("bios_date"), ["purchase_date"] = c.GetValueOrDefault("purchase_date"),
                ["warranty_end"] = c.GetValueOrDefault("warranty_end"), ["collected_at"] = c["collected_at"],
                ["hardware"] = Lifecycle.Assess(inv, mine, c.GetValueOrDefault("purchase_date") as string, c.GetValueOrDefault("warranty_end") as string, Settings.Lifecycle, now),
            });
        }
        return outList;
    }

    /// <summary>Set the purchase date and / or warranty end of computers (names or GUIDs). Null leaves a field as it is,
    /// "" clears it, anything else must be a date (yyyy-MM-dd).</summary>
    public int SetLifecycle(IReadOnlyList<string> names, string? purchase, string? warranty)
    {
        if (names is null || names.Count == 0) throw new ArgumentException(T("err.dep_no_targets"));
        var p = purchase is null ? null : Lifecycle.CleanDate(purchase);
        var w = warranty is null ? null : Lifecycle.CleanDate(warranty);
        var guids = Store.ResolveNames(names).Distinct().ToList();
        Store.SetLifecycle(guids, purchase is not null, p, warranty is not null, w);
        Store.Log("computers", T("log.lifecycle", ("n", guids.Count), ("purchase", purchase is null ? "–" : p ?? "∅"), ("warranty", warranty is null ? "–" : w ?? "∅")));
        return guids.Count;
    }

    // ------------------------------------------------------------------ uninstall
    /// <summary>Most display names one uninstall looks for (one program has a few spellings across versions).</summary>
    public const int MaxUninstallNames = 200;

    /// <summary>The exact display names the inventories report for a program of the Software list (its key), and the computers
    /// that have it.</summary>
    private (string Label, List<string> Names, HashSet<string> Devices) ProgramNames(string key)
    {
        var k = (key ?? "").Trim().ToLowerInvariant();
        var names = new SortedSet<string>(StringComparer.Ordinal);
        var devices = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (guid, name, version, _) in Store.AppRows())
        {
            if (string.IsNullOrEmpty(name) || Software.SoftwareKey(Software.BaseName(name, version)) != k) continue;
            names.Add(name.Trim());
            devices.Add(guid);
        }
        if (names.Count == 0) throw new ArgumentException(T("err.uninstall_unknown", ("ref", key)));
        var label = SoftwareIndex().GetValueOrDefault(k)?.Name ?? names.First();
        return (label, [.. names.Take(MaxUninstallNames)], devices);
    }

    /// <summary>{key, name, names: [exact display names], devices: [guid]}: what an uninstall of the program would look for.</summary>
    public Row UninstallInfo(string key)
    {
        var (label, names, devices) = ProgramNames(key);
        return new Row { ["key"] = key.Trim().ToLowerInvariant(), ["name"] = label, ["names"] = names, ["devices"] = devices.ToList() };
    }

    /// <summary>Remove a program of the Software list (its key) from computers: on each one the uninstall register is read
    /// and every entry with one of the program's display names is removed silently (<see cref="Chain.UninstallScript"/>).
    /// <paramref name="args"/>: silent switches for an uninstaller that registers no quiet command. Returns {id, job}.</summary>
    public Row StartUninstall(string key, IReadOnlyList<string> names, string? args = null, int? timeoutSeconds = null, long? retryOf = null)
    {
        if (names is null || names.Count == 0) throw new ArgumentException(T("err.dep_no_targets"));
        string clean;
        try { clean = Deploy.ValidArgs(args); }
        catch (DeployError exc) { throw new ArgumentException(exc.Message, exc); }
        var (label, exact, _) = ProgramNames(key);
        var step = new PackageStep { Type = "uninstall", Text = string.Join("\n", exact), Path = label, Args = clean.Length > 0 ? clean : null };
        var pkg = new PackageEntry { Id = key.Trim().ToLowerInvariant(), Name = label };
        var row = StartChainRun(null, null, pkg, [step], names, timeoutSeconds, retryOf, single: null,
                                new DeploymentRecord("uninstall", "", clean, $"uninstall of {label}"));
        Store.AddDeploymentEvent((long)row["id"]!, $"Display names looked for ({exact.Count}): {string.Join(" | ", exact)}");
        return row;
    }

    // ------------------------------------------------------------------ schedules
    /// <summary>Replaces the clock of the schedule runner (tests).</summary>
    internal Func<DateTimeOffset>? ScheduleClock { get; set; }

    private DateTimeOffset ScheduleNow => ScheduleClock?.Invoke() ?? DateTimeOffset.UtcNow;

    /// <summary>Every schedule with what it runs (label), how many targets it names and its last deployment's status.</summary>
    public List<Row> ScheduleList()
    {
        List<PackageEntry> pkgs = [];
        try { pkgs = Library().Load().Packages; }
        catch (Exception exc) when (exc is ArgumentException or PackageError or IOException or UnauthorizedAccessException) { }
        var programs = SoftwareIndex();
        var outList = new List<Row>();
        foreach (var s in Store.Schedules())
        {
            var pkg = pkgs.FirstOrDefault(p => string.Equals(p.Id, s.PackageId, StringComparison.OrdinalIgnoreCase));
            var label = s.Action == "uninstall" ? programs.GetValueOrDefault(s.PackageId)?.Name ?? s.PackageId
                : pkg is null ? s.PackageId : $"{(pkg.Name.Length > 0 ? pkg.Name : pkg.Id)} {pkg.Version}".Trim();
            var last = s.LastDeployment is { } d ? Store.Deployment(d) : null;
            outList.Add(new Row
            {
                ["id"] = s.Id, ["name"] = s.Name, ["action"] = s.Action, ["package_id"] = s.PackageId, ["file"] = s.File, ["args"] = s.Args,
                ["label"] = label, ["computers"] = s.Computers, ["fleets"] = s.Fleets, ["repeat"] = s.Repeat, ["days"] = s.Days,
                ["start_date"] = s.StartDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), ["start_time"] = s.StartTime.ToString("HH:mm", CultureInfo.InvariantCulture),
                ["window_minutes"] = s.WindowMinutes, ["skip_current"] = s.SkipCurrent, ["enabled"] = s.Enabled,
                ["next_run"] = s.NextRun is { } n ? Db.FormatUtc(n) : null, ["last_run"] = s.LastRun is { } l ? Db.FormatUtc(l) : null,
                ["last_deployment"] = s.LastDeployment, ["last_status"] = last?["status"], ["last_error"] = s.LastError,
                ["describe"] = Schedules.Describe(s),
            });
        }
        return outList;
    }

    /// <summary>Check what a schedule runs against the library / Software list as they are now (throws ArgumentException).</summary>
    private void CheckScheduleTarget(DeploySchedule s)
    {
        switch (s.Action)
        {
            case "uninstall":
                _ = ProgramNames(s.PackageId);
                break;
            case "chain":
            {
                var data = Pkg(Library().Load);
                var pkg = data.Packages.FirstOrDefault(p => string.Equals(p.Id, s.PackageId, StringComparison.OrdinalIgnoreCase))
                          ?? throw new ArgumentException($"{s.PackageId} is not in the library.");
                if (Chain.ValidateSteps(pkg, pkg.Steps, data.Packages).Count == 0) throw new ArgumentException(T("err.chain_empty"));
                break;
            }
            default:
            {
                var pkg = Pkg(() => Library().Get(s.PackageId)) ?? throw new ArgumentException($"{s.PackageId} is not in the library.");
                var rec = pkg.Files.FirstOrDefault(f => f.Path == s.File);
                if (rec is null || (Deploy.InstallerKind(s.File) is null && !WinUpdate.IsUpdateFile(s.File))) throw new ArgumentException(T("err.dep_file"));
                break;
            }
        }
    }

    /// <summary>Create or change a schedule (<see cref="DeploySchedule.Id"/> 0: new). Its next window is worked out from now;
    /// one that is open right now counts. Returns the saved schedule.</summary>
    public DeploySchedule SaveSchedule(DeploySchedule schedule)
    {
        var s = Schedules.Validate(schedule);
        CheckScheduleTarget(s);
        s = s with { Computers = s.Computers.Count > 0 ? Store.ResolveNames(s.Computers).Distinct().ToList() : [] };
        foreach (var f in s.Fleets) _ = GetFleet(f);
        var next = Schedules.NextRunUtc(s, ScheduleNow, includeOpen: true);
        if (next is null && s.Enabled) throw new ArgumentException(T("err.sched_past"));
        var id = Store.SaveSchedule(s with { NextRun = s.Enabled ? next : null });
        Store.Log("deploy", T(schedule.Id == 0 ? "log.sched_new" : "log.sched_change", ("name", s.Name), ("when", Schedules.Describe(s))));
        return Store.Schedule(id)!;
    }

    public void DeleteSchedule(long id)
    {
        var s = Store.Schedule(id) ?? throw new NotFound(T("err.sched_not_found", ("ref", id)));
        Store.DeleteSchedule(id);
        Store.Log("deploy", T("log.sched_delete", ("name", s.Name)));
    }

    /// <summary>Switch a schedule on (its next window is worked out again from now) or off.</summary>
    public DeploySchedule SetScheduleEnabled(long id, bool enabled)
    {
        var s = Store.Schedule(id) ?? throw new NotFound(T("err.sched_not_found", ("ref", id)));
        var next = enabled ? Schedules.NextRunUtc(s, ScheduleNow, includeOpen: true) : null;
        if (enabled && next is null) throw new ArgumentException(T("err.sched_past"));
        Store.SaveSchedule(s with { Enabled = enabled, NextRun = next });
        Store.Log("deploy", T(enabled ? "log.sched_on" : "log.sched_off", ("name", s.Name)));
        return Store.Schedule(id)!;
    }

    /// <summary>Start a schedule's deployment now, outside its window (its next window stays as it is). Returns {id, job}.</summary>
    public Row RunScheduleNow(long id)
    {
        var s = Store.Schedule(id) ?? throw new NotFound(T("err.sched_not_found", ("ref", id)));
        return StartFromSchedule(s, manual: true) ?? throw new ArgumentException(T("err.sched_no_targets"));
    }

    /// <summary>The computers a schedule reaches now: its computers plus its collections' members, without those the
    /// "skip current" rule leaves out.</summary>
    private (List<string> Targets, string Note) ScheduleTargets(DeploySchedule s)
    {
        var known = Computers().Select(c => (string)c["guid"]!).ToHashSet(StringComparer.Ordinal);
        var guids = new List<string>(s.Computers.Where(known.Contains));
        var gone = new List<string>();
        foreach (var fid in s.Fleets)
        {
            if (Store.Fleet(fid) is not { } fleet) { gone.Add($"#{fid}"); continue; }
            guids.AddRange(Members(fleet).Select(c => (string)c["guid"]!));
        }
        var targets = guids.Distinct().ToList();
        var note = gone.Count > 0 ? $"collection(s) no longer there: {string.Join(", ", gone)}; " : "";
        if (!s.SkipCurrent || targets.Count == 0) return (targets, note);
        var apps = Store.AppRows().GroupBy(r => r.Guid).ToDictionary(g => g.Key, g => g.ToList());
        if (s.Action == "uninstall")
        {
            var k = s.PackageId.Trim().ToLowerInvariant();
            var with = targets.Where(g => apps.GetValueOrDefault(g)?.Any(a => Software.SoftwareKey(Software.BaseName(a.Name, a.Version)) == k) == true).ToList();
            return (with, note + $"{targets.Count - with.Count} computer(s) without the program left out");
        }
        var pkg = Pkg(() => Library().Get(s.PackageId));
        var version = pkg is null ? "" : s.Action == "install" ? pkg.Files.FirstOrDefault(f => f.Path == s.File)?.Version ?? pkg.Version : pkg.Version;
        if (pkg is null || string.IsNullOrWhiteSpace(version) || string.IsNullOrWhiteSpace(pkg.Name))
            return (targets, note + "the package has no version: no computer left out");
        var key = Software.SoftwareKey(Software.BaseName(pkg.Name, pkg.Version));
        bool Current(string g) => apps.GetValueOrDefault(g)?.Any(a => Software.SoftwareKey(Software.BaseName(a.Name, a.Version)) == key
                                                                       && Software.CompareVersions(a.Version, version) >= 0) == true;
        var need = targets.Where(g => !Current(g)).ToList();
        return (need, note + $"{targets.Count - need.Count} computer(s) with {pkg.Name} {version} or newer left out");
    }

    /// <summary>Start the deployment of a schedule. Null when no computer is left to deploy to.</summary>
    private Row? StartFromSchedule(DeploySchedule s, bool manual)
    {
        var (targets, note) = ScheduleTargets(s);
        if (targets.Count == 0)
        {
            Store.ScheduleResult(s.Id, null, "no computer to deploy to" + (note.Length > 0 ? $" ({note.TrimEnd(';', ' ')})" : ""));
            return null;
        }
        var row = s.Action switch
        {
            "uninstall" => StartUninstall(s.PackageId, targets, s.Args),
            "chain" => StartChainDeployment(s.PackageId, targets),
            _ => StartDeployment(s.PackageId, s.File, s.Args, targets),
        };
        var dep = (long)row["id"]!;
        Store.AddDeploymentEvent(dep, (manual ? "Started by hand from schedule" : "Started by schedule") + $" '{s.Name}' (#{s.Id}, {Schedules.Describe(s)})"
                                      + (note.Length > 0 ? $"; {note.TrimEnd(';', ' ')}" : ""));
        Store.ScheduleResult(s.Id, dep, null);
        Store.Log("deploy", T("log.sched_run", ("name", s.Name), ("id", dep), ("n", targets.Count)));
        return row;
    }

    /// <summary>Start every schedule whose window is open now, and move on those whose window closed unrun. A window is
    /// taken in the database first, so two ADmirals on the same data folder (the window and the background service) never
    /// both run it. Returns the deployments started.</summary>
    public List<long> RunDueSchedules(DateTimeOffset? now = null)
    {
        var at = now ?? ScheduleNow;
        var started = new List<long>();
        foreach (var s in Store.Schedules())
        {
            var state = Schedules.State(s, at);
            if (state == Schedules.Due.No) continue;
            var expected = s.NextRun!.Value;
            if (state == Schedules.Due.Missed)
            {
                if (!Store.ClaimSchedule(s.Id, expected, Schedules.NextRunUtc(s, at, includeOpen: true), at)) continue;
                var msg = T("log.sched_missed", ("name", s.Name), ("at", Db.FormatUtc(expected)));
                Store.ScheduleResult(s.Id, null, msg);
                Store.Log("deploy", msg);
                continue;
            }
            // one deployment of a kind at a time in this program: the window stays open, the next round tries again
            var kind = s.Action == "install" && WinUpdate.IsUpdateFile(s.File) ? "wuinstall" : "deploy";
            if (Jobs.List().Any(j => j.Status == "running" && j.Kind == kind)) continue;
            var next = Schedules.NextOpening(s, Schedules.ToLocal(expected), includeOpen: false) is { } o ? Schedules.ToUtc(o) : (DateTimeOffset?)null;
            if (!Store.ClaimSchedule(s.Id, expected, next, at)) continue;
            try
            {
                if (StartFromSchedule(s, manual: false) is { } row) started.Add((long)row["id"]!);
            }
            catch (Exception exc) when (exc is ArgumentException or NotFound or KeyNotFoundException or PackageError or JobBusy or InvalidOperationException or IOException)
            {
                Log.Logger.LogWarning("Schedule '{Name}' could not start: {Error}", s.Name, exc.Message);
                Store.ScheduleResult(s.Id, null, Cap(exc.Message, 500));
                Store.Log("deploy", T("log.sched_failed", ("name", s.Name), ("err", Cap(exc.Message, 300))));
            }
        }
        return started;
    }

    /// <summary>Check the schedules every <paramref name="tickSeconds"/> while the program runs.</summary>
    public void ScheduleLoop(CancellationToken stop, double tickSeconds = 60.0, double firstDelaySeconds = 20.0)
    {
        if (Wait(TimeSpan.FromSeconds(firstDelaySeconds), stop)) return;
        while (true)
        {
            try { RunDueSchedules(); }
            catch (Exception exc) when (exc is not ObjectDisposedException) { Log.Logger.LogError(exc, "Deployment schedules check failed"); }
            try { RunDueReports(); }
            catch (Exception exc) when (exc is not ObjectDisposedException) { Log.Logger.LogError(exc, "Report schedules check failed"); }
            if (Wait(TimeSpan.FromSeconds(tickSeconds), stop)) return;
        }
    }

    /// <summary>Is a deployment of this program still running (the background service waits for it before it lets go)?</summary>
    public bool DeploymentRunning() => Jobs.List().Any(j => j.Status == "running" && j.Kind is "deploy" or "wuinstall");
}
