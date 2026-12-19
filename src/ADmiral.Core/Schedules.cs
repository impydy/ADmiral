using System.Globalization;

namespace ADmiral.Core;

/// <summary>A deployment that starts by itself inside a maintenance window: once, or every day / chosen weekdays / one day
/// of the month. The window opens at <see cref="StartTime"/> (local time of the computer running ADmiral) and stays open for
/// <see cref="WindowMinutes"/>; a run that could not start in it (ADmiral was not running, another deployment was busy)
/// is skipped, never started late.</summary>
public sealed record DeploySchedule
{
    public long Id { get; init; }
    public string Name { get; init; } = "";
    /// <summary>install (one installer of a package) | chain (a package's chain) | uninstall (a program of the Software list)</summary>
    public string Action { get; init; } = "install";
    /// <summary>The package id; for uninstall the program's Software key.</summary>
    public string PackageId { get; init; } = "";
    /// <summary>install: the installer's path in the library.</summary>
    public string File { get; init; } = "";
    /// <summary>install: the installer's switches; uninstall: switches for an uninstaller that has no quiet command.</summary>
    public string Args { get; init; } = "";
    /// <summary>Computers (GUIDs), plus the members of <see cref="Fleets"/> as they are when the window opens.</summary>
    public List<string> Computers { get; init; } = [];
    public List<long> Fleets { get; init; } = [];
    /// <summary>once | daily | weekly | monthly</summary>
    public string Repeat { get; init; } = "once";
    /// <summary>weekly: bit 0 = Monday ... bit 6 = Sunday; monthly: the day of the month (1-31, the last day in shorter months).</summary>
    public int Days { get; init; }
    public DateOnly StartDate { get; init; }
    public TimeOnly StartTime { get; init; }
    public int WindowMinutes { get; init; } = 120;
    /// <summary>install / chain: leave out computers that already have the package's version (by the inventory);
    /// uninstall: leave out computers whose inventory does not list the program.</summary>
    public bool SkipCurrent { get; init; }
    public bool Enabled { get; init; } = true;
    /// <summary>UTC: when the next window opens (null: no run is left).</summary>
    public DateTimeOffset? NextRun { get; init; }
    public DateTimeOffset? LastRun { get; init; }
    public long? LastDeployment { get; init; }
    public string? LastError { get; init; }
}

public static class Schedules
{
    public static readonly IReadOnlyList<string> Actions = ["install", "chain", "uninstall"];
    public static readonly IReadOnlyList<string> Repeats = ["once", "daily", "weekly", "monthly"];
    public const int MinWindowMinutes = 15;
    public const int MaxWindowMinutes = 24 * 60;
    public const int MaxNameChars = 100;
    public const int MaxTargets = 10_000;
    public const int AllWeekdays = 0x7F;

    /// <summary>Bit of a weekday in <see cref="DeploySchedule.Days"/> (Monday = bit 0).</summary>
    public static int DayBit(DayOfWeek d) => 1 << (((int)d + 6) % 7);

    /// <summary>Does the window open on <paramref name="day"/>?</summary>
    public static bool RunsOn(DeploySchedule s, DateOnly day)
    {
        if (day < s.StartDate) return false;
        return s.Repeat switch
        {
            "once" => day == s.StartDate,
            "daily" => true,
            "weekly" => (s.Days & DayBit(day.DayOfWeek)) != 0,
            "monthly" => day.Day == Math.Min(Math.Clamp(s.Days, 1, 31), DateTime.DaysInMonth(day.Year, day.Month)),
            _ => false,
        };
    }

    /// <summary>The next window opening (local time): the first one after <paramref name="fromLocal"/>, or with
    /// <paramref name="includeOpen"/> the first one still open at that time. Null when none is left.</summary>
    public static DateTime? NextOpening(DeploySchedule s, DateTime fromLocal, bool includeOpen)
    {
        var window = TimeSpan.FromMinutes(s.WindowMinutes);
        var day = DateOnly.FromDateTime(fromLocal - (includeOpen ? window : TimeSpan.Zero));
        if (day < s.StartDate) day = s.StartDate;
        for (var i = 0; i < 400; i++, day = day.AddDays(1))
        {
            if (!RunsOn(s, day)) continue;
            var open = day.ToDateTime(s.StartTime);
            if (includeOpen ? open + window > fromLocal : open > fromLocal) return open;
            if (s.Repeat == "once") return null;
        }
        return null;
    }

    /// <summary>A local time as UTC; a time skipped by a daylight-saving change counts as one hour later.</summary>
    public static DateTimeOffset ToUtc(DateTime local, TimeZoneInfo? zone = null)
    {
        zone ??= TimeZoneInfo.Local;
        local = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        if (zone.IsInvalidTime(local)) local = local.AddHours(1);
        return new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(local, zone), TimeSpan.Zero);
    }

    public static DateTime ToLocal(DateTimeOffset utc, TimeZoneInfo? zone = null) =>
        DateTime.SpecifyKind(TimeZoneInfo.ConvertTimeFromUtc(utc.UtcDateTime, zone ?? TimeZoneInfo.Local), DateTimeKind.Unspecified);

    /// <summary>The next window opening in UTC, seen from <paramref name="nowUtc"/> (see <see cref="NextOpening"/>).</summary>
    public static DateTimeOffset? NextRunUtc(DeploySchedule s, DateTimeOffset nowUtc, bool includeOpen, TimeZoneInfo? zone = null) =>
        NextOpening(s, ToLocal(nowUtc, zone), includeOpen) is { } open ? ToUtc(open, zone) : null;

    /// <summary>What to do with a schedule now: wait, run (its window is open) or skip (the window closed unrun).</summary>
    public enum Due { No, Run, Missed }

    public static Due State(DeploySchedule s, DateTimeOffset nowUtc)
    {
        if (!s.Enabled || s.NextRun is not { } next || nowUtc < next) return Due.No;
        return nowUtc < next.AddMinutes(s.WindowMinutes) ? Due.Run : Due.Missed;
    }

    /// <summary>Check a schedule's fields (throws <see cref="ArgumentException"/>); returns it cleaned up.</summary>
    public static DeploySchedule Validate(DeploySchedule s)
    {
        var name = (s.Name ?? "").Trim();
        if (name.Length is 0 or > MaxNameChars || name.Any(char.IsControl)) throw new ArgumentException($"The name must be 1-{MaxNameChars} characters.");
        if (!Actions.Contains(s.Action)) throw new ArgumentException($"Unknown action '{s.Action}'.");
        if (!Repeats.Contains(s.Repeat)) throw new ArgumentException($"Unknown repeat '{s.Repeat}'.");
        if (string.IsNullOrWhiteSpace(s.PackageId)) throw new ArgumentException("No package or program chosen.");
        if (s.Action == "install" && string.IsNullOrWhiteSpace(s.File)) throw new ArgumentException("No installer chosen.");
        if (s.WindowMinutes is < MinWindowMinutes or > MaxWindowMinutes)
            throw new ArgumentException($"The maintenance window must be {MinWindowMinutes}-{MaxWindowMinutes} minutes long.");
        if (s.Repeat == "weekly" && (s.Days & AllWeekdays) == 0) throw new ArgumentException("Choose at least one weekday.");
        if (s.Repeat == "monthly" && s.Days is < 1 or > 31) throw new ArgumentException("The day of the month must be 1-31.");
        var computers = s.Computers.Where(c => !string.IsNullOrWhiteSpace(c)).Select(c => c.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var fleets = s.Fleets.Distinct().ToList();
        if (computers.Count == 0 && fleets.Count == 0) throw new ArgumentException("Choose computers or collections.");
        if (computers.Count + fleets.Count > MaxTargets) throw new ArgumentException($"At most {MaxTargets} targets.");
        string args;
        try { args = Deploy.ValidArgs(s.Args); }
        catch (DeployError exc) { throw new ArgumentException(exc.Message, exc); }
        return s with
        {
            Name = name, PackageId = s.PackageId.Trim(), File = s.Action == "install" ? s.File.Trim() : "", Args = s.Action == "chain" ? "" : args,
            Computers = computers, Fleets = fleets, Days = s.Repeat is "weekly" ? s.Days & AllWeekdays : s.Repeat == "monthly" ? s.Days : 0,
        };
    }

    /// <summary>One line about when it runs (logs and the CLI).</summary>
    public static string Describe(DeploySchedule s)
    {
        var at = s.StartTime.ToString("HH:mm", CultureInfo.InvariantCulture);
        var win = $"{at} + {s.WindowMinutes} min";
        return s.Repeat switch
        {
            "once" => $"once on {s.StartDate:yyyy-MM-dd} {win}",
            "daily" => $"daily {win}",
            "weekly" => $"weekly ({string.Join(", ", Enumerable.Range(0, 7).Where(i => (s.Days & (1 << i)) != 0).Select(i => ((DayOfWeek)((i + 1) % 7)).ToString()[..3]))}) {win}",
            _ => $"monthly on day {s.Days} {win}",
        };
    }
}
