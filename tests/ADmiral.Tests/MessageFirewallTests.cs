using ADmiral.Core;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Tests;

/// <summary>The Send message tool (Devices).</summary>
public sealed class MessageFirewallTests : IDisposable
{
    private readonly ServiceFixture _f = new();
    private AdmiralService App => _f.App;

    public void Dispose() => _f.Dispose();

    [Fact]
    public void MessageGoesToEveryChosenComputer()
    {
        App.FullScan();
        var comps = App.Computers();
        var shown = new List<(string Host, string Text, int Secs)>();
        App.MessageSender = (h, text, secs) =>
        {
            lock (shown) shown.Add((h, text, secs));
            return h.StartsWith("app-001", StringComparison.OrdinalIgnoreCase)
                ? new RemoteRunResult(0, "", "No user is logged on: the message was not shown", 0)
                : new RemoteRunResult(0, "", "Shown in 1 session(s)", 0);
        };
        var names = comps.Take(3).Select(c => (string)c["name"]!).ToList();
        var job = App.SendMessage(names, [], "Restart \"tonight\"\nsave work", 1);
        var done = _f.WaitJob(job.Id);
        Assert.Equal("done", done.Status);
        var res = (Row)done.Result!;
        Assert.Equal(3, res["total"]);
        Assert.Equal(3, shown.Count);
        Assert.All(shown, s => Assert.Equal("Restart 'tonight' save work", s.Text));
        Assert.All(shown, s => Assert.Equal(10, s.Secs));                // at least 10 s on screen
        Assert.Contains(App.Store.Activity(), a => (string?)a["action"] == "message");
        Assert.ThrowsAny<ArgumentException>(() => App.SendMessage([], [], "hi"));
        Assert.ThrowsAny<ArgumentException>(() => App.SendMessage(names, [], "   "));
    }
}
