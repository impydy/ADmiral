namespace ADmiral.Core;

/// <summary>The reachability checks of one computer on one UTC day: bit n of <paramref name="Checked"/> = it was checked in hour n,
/// bit n of <paramref name="Online"/> = it answered at least once in that hour.</summary>
public sealed record ActivityDay(string Guid, DateOnly Day, int Checked, int Online);

/// <summary>One hour of the day: the share of the computers that were on (0..1) and how many past hours it comes from;
/// no share = never measured.</summary>
public readonly record struct ActivityCell(double? Share, int Samples);

/// <summary>The heat map of a group of computers: the ones with any measurement, and its cells.</summary>
public sealed record ActivityMap(int Computers, ActivityCell[][] Rows);

/// <summary>How often one computer was on in a cell.</summary>
public sealed record ActivityComputer(string Guid, int On, int Checked);

/// <summary>When the computers are on, from the stored checks, in local time.</summary>
public sealed class ActivityData(IEnumerable<ActivityDay> days, TimeZoneInfo? zone = null)
{
    public const int RetentionDays = 90;

    /// <summary>The weekday of <see cref="Computers"/> that stands for Monday to Friday together.</summary>
    public const int Workdays = -1;

    private readonly Dictionary<string, List<ActivityDay>> _byGuid = days.GroupBy(d => d.Guid).ToDictionary(g => g.Key, g => g.ToList());
    private readonly TimeZoneInfo _zone = zone ?? TimeZoneInfo.Local;

    public bool IsEmpty => _byGuid.Count == 0;

    /// <summary>Seven rows, Monday first, with 24 local hours each.</summary>
    public ActivityMap Week(IEnumerable<string> guids) => Map(guids, 7, w => w);

    /// <summary>One row: the 24 local hours of Monday to Friday.</summary>
    public ActivityMap Workday(IEnumerable<string> guids) => Map(guids, 1, w => w < 5 ? 0 : null);

    /// <summary>The computers that were on at least once in a cell, the most regular first. <paramref name="weekday"/>:
    /// 0 = Monday, or <see cref="Workdays"/>.</summary>
    public List<ActivityComputer> Computers(IEnumerable<string> guids, int weekday, int hour)
    {
        var members = Members(guids);
        var slots = Slots(members).Where(s => s.Hour == hour && (weekday == Workdays ? s.Weekday < 5 : s.Weekday == weekday))
            .ToLookup(s => s.Day, s => s.Bit);
        return [.. members.Select(m =>
            {
                int on = 0, seen = 0;
                foreach (var d in m)
                    foreach (var bit in slots[d.Day])
                    {
                        seen += d.Checked >> bit & 1;
                        on += d.Online >> bit & 1;
                    }
                return new ActivityComputer(m[0].Guid, on, seen);
            })
            .Where(c => c.On > 0).OrderByDescending(c => (double)c.On / c.Checked).ThenByDescending(c => c.On)];
    }

    private List<List<ActivityDay>> Members(IEnumerable<string> guids) =>
        [.. guids.Distinct().Select(g => _byGuid.GetValueOrDefault(g)).OfType<List<ActivityDay>>()];

    private ActivityMap Map(IEnumerable<string> guids, int rows, Func<int, int?> rowOf)
    {
        var members = Members(guids);
        var sum = new (int On, int Checked, int Samples)[rows, 24];
        foreach (var s in Slots(members))
        {
            if (rowOf(s.Weekday) is not { } r) continue;
            ref var c = ref sum[r, s.Hour];
            c = (c.On + s.On, c.Checked + s.Checked, c.Samples + 1);
        }
        return new ActivityMap(members.Count, [.. Enumerable.Range(0, rows).Select(r => Enumerable.Range(0, 24)
            .Select(h => sum[r, h] is { Samples: > 0 } c ? new ActivityCell((double)c.On / c.Checked, c.Samples) : default).ToArray())]);
    }

    private readonly record struct Slot(DateOnly Day, int Bit, int Weekday, int Hour, int On, int Checked);

    /// <summary>The past hours that say something about the whole group: at least half of its computers were checked (a check
    /// of one hand-picked computer would otherwise count as 100 %).</summary>
    private IEnumerable<Slot> Slots(List<List<ActivityDay>> members)
    {
        foreach (var day in members.SelectMany(m => m).GroupBy(d => d.Day))
        {
            var rows = day.ToList();
            for (var bit = 0; bit < 24; bit++)
            {
                int n = 0, on = 0;
                foreach (var d in rows)
                {
                    n += d.Checked >> bit & 1;
                    on += d.Online >> bit & 1;
                }
                if (n == 0 || n * 2 < members.Count) continue;
                var local = TimeZoneInfo.ConvertTime(new DateTimeOffset(day.Key.ToDateTime(new TimeOnly(bit, 0)), TimeSpan.Zero), _zone);
                yield return new Slot(day.Key, bit, ((int)local.DayOfWeek + 6) % 7, local.Hour, on, n);
            }
        }
    }
}
