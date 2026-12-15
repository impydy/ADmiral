using System.Text.Json.Nodes;
using ADmiral.Ui;

namespace ADmiral.Avalonia.Tests;

public class LogicTests
{
    [Fact]
    public void TextsAreCompleteInBothLanguages()
    {
        Assert.True(Strings.Count("hu") > 1000);
        Assert.Empty(Strings.Keys("hu").Except(Strings.Keys("en")));
        Assert.Empty(Strings.Keys("en").Except(Strings.Keys("hu")));
    }

    [Fact]
    public void TableSortPutsNumbersInOrderAndEmptyCellsLast()
    {
        string[] rows = ["10", "", "9", "1,5"];
        Assert.Equal(["1,5", "9", "10", ""], Table<string>.SortByText(rows, r => r, 1));
        Assert.Equal(["10", "9", "1,5", ""], Table<string>.SortByText(rows, r => r, -1));
        Assert.Equal(["10.0.9", "10.0.10"], Table<string>.SortByText(["10.0.10", "10.0.9"], r => r, 1));
    }

    [Fact]
    public void SessionEndsAtTheNextLogoffUnlessANewSessionStarts()
    {
        static JsonObject E(string time, string user, int? type, string? ev = null)
        {
            var o = new JsonObject { ["time"] = $"2026-12-01T{time}Z", ["user"] = user };
            if (type is not null) o["type"] = type;
            if (ev is not null) o["event"] = ev;
            return o;
        }
        var a = E("08:00:00", "anna", 2);
        var twin = E("08:00:05", "ANNA", 2);                       // Windows writes one logon per token
        var b = E("08:00:00", "bela", 10);
        var again = E("09:00:00", "bela", 10);
        var len = ComputerWindow.SessionLengths([E("10:00:00", "anna", null, "logoff"), a, twin, b, again, E("09:30:00", "bela", null, "logoff")]);
        Assert.Equal(7200, len[a]);
        Assert.Equal(7195, len[twin]);
        Assert.False(len.ContainsKey(b));
        Assert.Equal(1800, len[again]);
    }

    [Fact]
    public void WindowStateSurvivesARestartAndABrokenFile()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory("admiral-ui-").FullName, "ui.json");
        new UiStore(path).Set("sort", new SortBy("ip", -1));
        Assert.Equal(new SortBy("ip", -1), new UiStore(path).Get("sort", new SortBy("name", 1)));
        File.WriteAllText(path, "{ nonsense");
        Assert.Equal("all", new UiStore(path).Get("node", "all"));
    }
}
