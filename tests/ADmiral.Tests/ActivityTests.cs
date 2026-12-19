using ADmiral.Core;

namespace ADmiral.Tests;

/// <summary>When the computers are on (the heat map of the overview page).</summary>
public class ActivityTests
{
    private static readonly DateOnly Monday = new(2026, 1, 5);
    private static readonly TimeZoneInfo Plus2 = TimeZoneInfo.CreateCustomTimeZone("t", TimeSpan.FromHours(2), "t", "t");

    private static int Bits(params int[] hours) => hours.Sum(h => 1 << h);

    [Fact]
    public void AverageOfTheMeasuredHours()
    {
        var data = new ActivityData(
        [
            new("a", Monday, Bits(8, 9), Bits(8)), new("b", Monday, Bits(8, 9), Bits(8, 9)),
            new("a", Monday.AddDays(7), Bits(8), 0), new("b", Monday.AddDays(7), Bits(8), Bits(8)),
            new("other", Monday, Bits(8), Bits(8)),
        ], TimeZoneInfo.Utc);
        var map = data.Week(["a", "b", "never-checked"]);
        Assert.Equal(2, map.Computers);
        Assert.Equal(new ActivityCell(0.75, 2), map.Rows[0][8]);
        Assert.Equal(new ActivityCell(0.5, 1), map.Rows[0][9]);
        Assert.Null(map.Rows[0][10].Share);                                  // not measured is not "nobody"
        Assert.Null(map.Rows[1][8].Share);
        Assert.Equal([new("b", 2, 2), new ActivityComputer("a", 1, 2)], data.Computers(["a", "b"], 0, 8));
        Assert.Equal(["b"], data.Computers(["a", "b"], 0, 9).Select(c => c.Guid));
    }

    [Fact]
    public void HoursAreLocalAndWorkdaysLeaveOutTheWeekend()
    {
        // Sunday 23:00 UTC is Monday 01:00 two hours east; Friday 23:00 UTC is Saturday there
        var data = new ActivityData([new("a", Monday.AddDays(-1), Bits(23), Bits(23)), new("a", Monday.AddDays(4), Bits(23), Bits(23))], Plus2);
        var week = data.Week(["a"]);
        Assert.Equal(1.0, week.Rows[0][1].Share);
        Assert.Equal(1.0, week.Rows[5][1].Share);
        Assert.Equal(new ActivityCell(1, 1), Assert.Single(data.Workday(["a"]).Rows)[1]);
        Assert.Equal([new ActivityComputer("a", 1, 1)], data.Computers(["a"], ActivityData.Workdays, 1));
    }

    [Fact]
    public void ACheckOfOneComputerSaysNothingAboutTheGroup()
    {
        string[] all = ["a", "b", "c", "d"];
        var data = new ActivityData([.. all.Select(g => new ActivityDay(g, Monday, g == "a" ? Bits(3, 8) : Bits(8), g == "a" ? Bits(3, 8) : 0))], TimeZoneInfo.Utc);
        Assert.Null(data.Week(all).Rows[0][3].Share);
        Assert.Equal(0.25, data.Week(all).Rows[0][8].Share);
        Assert.Equal(1.0, data.Week(["a"]).Rows[0][3].Share);
        Assert.Empty(data.Computers(all, 0, 3));
    }

    [Fact]
    public void ScansAreKeptPerHourAndOldDaysAreDropped()
    {
        using var f = new ServiceFixture();
        var store = f.App.Store;
        var (a, b) = (f.Guid("LT-001"), f.Guid("LT-002"));
        var now = DateTimeOffset.UtcNow;
        var at = new DateTimeOffset(now.Year, now.Month, now.Day, 5, 10, 0, TimeSpan.Zero);
        store.RecordScan(a, null, [], at);
        store.RecordScan(a, null, [445], at.AddMinutes(20));                 // answered once in the hour: on
        store.RecordScan(a, null, [], at.AddHours(1));
        store.RecordScan("removed-meanwhile", null, [445], at);
        var today = DateOnly.FromDateTime(at.UtcDateTime);
        Assert.Equal([new ActivityDay(a, today, Bits(5, 6), Bits(5))], store.Activity(today));

        store.AddActivity([new(b, today.AddDays(-ActivityData.RetentionDays - 1), 1, 1), new(b, today.AddDays(-ActivityData.RetentionDays), 1, 1)]);
        Assert.Equal(1, store.PruneActivity());
        Assert.Equal(2, store.Activity(DateOnly.MinValue).Count);
        Assert.Single(store.Activity(today.AddDays(-30)));
        store.Execute("DELETE FROM computers WHERE guid = ?", a);             // the history goes with the computer
        Assert.Equal([b], store.Activity(DateOnly.MinValue).Select(d => d.Guid));
    }

    [Fact]
    public void AScanFillsTheHistory()
    {
        using var f = new ServiceFixture();
        Assert.True(f.App.ActivityHours().IsEmpty);
        f.App.Scan();
        var map = f.App.ActivityHours(30).Week(f.App.Computers().Select(c => (string)c["guid"]!));
        Assert.Equal(f.App.Computers().Count(c => c["enabled"] is true && c["allow_scan"] is true), map.Computers);
        Assert.All(map.Rows, r => Assert.All(r, c => Assert.NotNull(c.Share)));
        Assert.True(map.Rows[1][11].Share > map.Rows[6][11].Share);          // demo: Tuesday noon is busier than Sunday
    }
}
