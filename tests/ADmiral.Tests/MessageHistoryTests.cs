using System.Text.Json.Nodes;
using ADmiral.Core;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Tests;

/// <summary>The history of the Send message page: the store, the retention setting, the service and the API.</summary>
public sealed class MessageHistoryTests : IDisposable
{
    private readonly ServiceFixture _f = new();
    private AdmiralService App => _f.App;

    public void Dispose() => _f.Dispose();

    private static (string, string)[] Pcs(params string[] names) => [.. names.Select(n => ("guid-" + n, n))];

    [Fact]
    public void StoreKeepsTheNewestMessages()
    {
        using var store = new Store(":memory:");
        var ids = Enumerable.Range(1, 5).Select(i => store.AddMessage($"m{i}", 60, Pcs("PC1", "PC2"), keep: 3)!.Value).ToList();
        var rows = store.Messages();
        Assert.Equal(["m5", "m4", "m3"], rows.Select(r => (string)r["text"]!));         // newest first, 3 kept
        Assert.All(rows, r => Assert.Equal("running", r["status"]));
        Assert.Equal(2L, rows[0]["total"]);
        Assert.Null(store.Message(ids[0]));                                              // pruned
        Assert.Equal(1, store.PruneMessages(2));
        Assert.Equal(2, store.Messages().Count);
        // 0 = no history: nothing recorded, the old ones go too
        Assert.Null(store.AddMessage("x", 60, Pcs("PC1"), keep: 0));
        Assert.Empty(store.Messages());
    }

    [Fact]
    public void StoreRecordsTheOutcomeOnEachComputer()
    {
        using var store = new Store(":memory:");
        var id = store.AddMessage("Restart <b>now</b> \"please\"", 120, Pcs("PC1", "PC2"), keep: 10)!.Value;
        var m = store.Message(id)!;
        Assert.Equal(120L, m["seconds"]);
        var targets = (JsonArray)m["targets"]!;
        Assert.Equal(["guid-PC1", "guid-PC2"], targets.Select(t => (string)t!["guid"]!));
        Assert.Empty((JsonArray)m["results"]!);
        store.FinishMessage(id, new Row
        {
            ["total"] = 2, ["ok"] = 1, ["nobody"] = 0, ["failed"] = 0, ["unreachable"] = 1,
            ["results"] = new List<Row>
            {
                new() { ["name"] = "PC1", ["outcome"] = "ok", ["detail"] = "Shown in 1 session(s)" },
                new() { ["name"] = "PC2", ["outcome"] = "unreachable", ["detail"] = "offline" },
            },
        });
        m = store.Message(id)!;
        Assert.Equal("done", m["status"]);
        Assert.Equal("Restart <b>now</b> \"please\"", m["text"]);                         // stored as it was (the UI escapes it)
        Assert.Equal((1L, 1L), ((long)m["ok"]!, (long)m["unreachable"]!));
        Assert.Equal(["ok", "unreachable"], ((JsonArray)m["results"]!).Select(r => (string)r!["outcome"]!));
        var other = store.AddMessage("b", 60, Pcs("PC3"), keep: 10)!.Value;
        store.FailMessage(other, new string('e', 2000));
        var failed = store.Message(other)!;
        Assert.Equal("error", failed["status"]);
        Assert.Equal(500, ((string)failed["error"]!).Length);
        Assert.Null(store.Message(999));
    }

    [Fact]
    public void AMessageLeftRunningLongIsInterrupted()
    {
        using var store = new Store(":memory:");
        var id = store.AddMessage("a", 60, Pcs("PC1"), keep: 10)!.Value;
        var later = DateTimeOffset.UtcNow + Store.MessageStaleAfter + TimeSpan.FromMinutes(1);
        Assert.Equal("running", store.Messages()[0]["status"]);
        Assert.Equal("interrupted", store.Messages(now: later)[0]["status"]);
        Assert.Equal("interrupted", store.Message(id, later)!["status"]);
    }

    [Fact]
    public void SendingRecordsTheHistory()
    {
        App.FullScan();
        var names = App.Computers().Take(3).Select(c => (string)c["name"]!).ToList();
        App.MessageSender = (h, _, _) => h.StartsWith(names[0], StringComparison.OrdinalIgnoreCase)
            ? new RemoteRunResult(0, "", "No user is logged on: the message was not shown", 0)
            : new RemoteRunResult(0, "", "Shown in 1 session(s)", 0);
        var done = _f.WaitJob(App.SendMessage(names, [], "Hello", 30).Id);
        Assert.Equal("done", done.Status);
        var list = App.MessageHistory();
        var row = Assert.Single(list);
        Assert.Equal(("Hello", "done", 3L, 2L, 1L), ((string)row["text"]!, (string)row["status"]!, (long)row["total"]!, (long)row["ok"]!, (long)row["nobody"]!));
        Assert.False(row.ContainsKey("results"));                                       // the list is the summary only
        var m = App.MessageHistoryEntry((long)row["id"]!);
        Assert.Equal(names.Order(StringComparer.OrdinalIgnoreCase), ((JsonArray)m["targets"]!).Select(t => (string)t!["name"]!).Order(StringComparer.OrdinalIgnoreCase));
        Assert.Equal(_f.Guid(names[1]), ((JsonArray)m["targets"]!).Single(t => (string)t!["name"]! == names[1])!["guid"]!.GetValue<string>());
        Assert.Equal("nobody", ((JsonArray)m["results"]!).Single(r => (string)r!["name"]! == names[0])!["outcome"]!.GetValue<string>());
        Assert.Throws<NotFound>(() => App.MessageHistoryEntry(12345));
    }

    [Fact]
    public void SendingKeepsOnlyTheConfiguredNumber()
    {
        App.FullScan();
        var names = App.Computers().Take(1).Select(c => (string)c["name"]!).ToList();
        App.MessageSender = (_, _, _) => new RemoteRunResult(0, "", "Shown in 1 session(s)", 0);
        App.Settings.Messages.HistoryKeep = 2;
        foreach (var text in new[] { "one", "two", "three" })
            Assert.Equal("done", _f.WaitJob(App.SendMessage(names, [], text).Id).Status);
        Assert.Equal(["three", "two"], App.MessageHistory().Select(r => (string)r["text"]!));
        App.Settings.Messages.HistoryKeep = 0;
        Assert.Equal("done", _f.WaitJob(App.SendMessage(names, [], "four").Id).Status);
        Assert.Empty(App.MessageHistory());
    }

    [Fact]
    public void AFailedSendIsRecordedAsAnError()
    {
        App.FullScan();
        var names = App.Computers().Take(1).Select(c => (string)c["name"]!).ToList();
        App.MessageSender = (_, _, _) => throw new NotSupportedException("boom");
        Assert.Equal("error", _f.WaitJob(App.SendMessage(names, [], "x").Id).Status);
        var row = Assert.Single(App.MessageHistory());
        Assert.Equal("error", row["status"]);
        Assert.Contains("boom", (string)row["error"]!);
    }

    [Fact]
    public void TheHistoryKeepsNoSecretsFromErrorTexts()
    {
        // the history stays in the database: its error texts are redacted like the logs
        App.FullScan();
        var names = App.Computers().Take(2).Select(c => (string)c["name"]!).ToList();
        App.MessageSender = (_, _, _) => new RemoteRunResult(1, "logon failed: password=Hunter2", "", 0);
        Assert.Equal("done", _f.WaitJob(App.SendMessage(names, [], "x").Id).Status);
        var m = App.MessageHistoryEntry((long)Assert.Single(App.MessageHistory())["id"]!);
        var details = ((JsonArray)m["results"]!).Select(r => (string)r!["detail"]!).ToList();
        Assert.Equal(2, details.Count);
        Assert.All(details, d => Assert.DoesNotContain("Hunter2", d));
        Assert.All(details, d => Assert.Contains("password=***", d));

        App.MessageSender = (_, _, _) => throw new NotSupportedException("token: Hunter2");
        Assert.Equal("error", _f.WaitJob(App.SendMessage(names, [], "y").Id).Status);
        Assert.DoesNotContain("Hunter2", (string)App.MessageHistory()[0]["error"]!);
    }

    [Fact]
    public void AnEmptiedSettingDoesNotDeleteTheHistory()
    {
        // Number("") is 0 in the browser, and 0 means "no history": the form keeps the number instead
        var app = File.ReadAllText(Path.Combine(WebXssTests.WwwRoot()!, "app.js"));
        Assert.DoesNotContain("history_keep: Number(v(\"msg-keep\"))", app);
        Assert.Contains("v(\"msg-keep\").trim() === \"\" ? (cfg.messages?.history_keep ?? 50)", app);
    }

    [Fact]
    public void LoweringTheSettingPrunesTheHistory()
    {
        using var f = new ServiceFixture(editable: true);
        for (var i = 0; i < 5; i++) f.App.Store.AddMessage($"m{i}", 60, Pcs("PC1"), keep: 50);
        var view = f.App.UpdateSettings(JsonNode.Parse("""{"messages": {"history_keep": 2}}"""));
        Assert.Equal(2, f.App.Settings.Messages.HistoryKeep);
        Assert.Equal(["m4", "m3"], f.App.MessageHistory().Select(r => (string)r["text"]!));
        Assert.Contains("history_keep = 2", File.ReadAllText(f.App.ConfigPath!));
        Assert.Equal(2, (int)((Row)view["messages"]!)["history_keep"]!);
        Assert.ThrowsAny<ArgumentException>(() => f.App.UpdateSettings(JsonNode.Parse("""{"messages": {"history_keep": 1001}}""")));
        Assert.ThrowsAny<ArgumentException>(() => f.App.UpdateSettings(JsonNode.Parse("""{"messages": {"history_keep": -1}}""")));
        Assert.Equal(2, f.App.MessageHistory().Count);
    }

    [Fact]
    public void TheSettingHasASensibleDefaultAndRange()
    {
        Assert.Equal(50, new Settings().Messages.HistoryKeep);
        using var tmp = new CoreTemp();
        var cfg = tmp.File("a.toml");
        File.WriteAllText(cfg, Config.ExampleConfig);
        var s = Config.LoadSettings(cfg, new Dictionary<string, string>());
        Assert.Equal(50, s.Messages.HistoryKeep);
        File.WriteAllText(cfg, "mode = \"demo\"\n[messages]\nhistory_keep = 7\n");
        Assert.Equal(7, Config.LoadSettings(cfg, new Dictionary<string, string>()).Messages.HistoryKeep);
        foreach (var bad in new[] { "-1", "1001", "\"many\"" })
        {
            File.WriteAllText(cfg, $"mode = \"demo\"\n[messages]\nhistory_keep = {bad}\n");
            Assert.Throws<ConfigError>(() => Config.LoadSettings(cfg, new Dictionary<string, string>()));
        }
        Assert.Contains("history_keep", Config.Editable["messages"]);
    }

    [Fact]
    public void TheApiListsAndOpensTheHistory()
    {
        using var w = new WebFixture();
        w.App.FullScan();
        var names = w.App.Computers().Where(c => c["online"] is true).Take(2).Select(c => (string)c["name"]!).ToArray();
        using var started = w.Post("/api/messages", new { ids = names, text = "<img src=x onerror=alert(1)>", seconds = 60 });
        Assert.Equal(202, started.Code());
        Assert.Equal("done", (string?)w.WaitJob(WebFixture.Json(started))["status"]);
        var list = w.GetJson("/api/messages/history").AsArray();
        var row = Assert.Single(list)!;
        Assert.Equal("<img src=x onerror=alert(1)>", (string?)row["text"]);
        var m = w.GetJson($"/api/messages/history/{(long)row["id"]!}");
        Assert.Equal(2, m["targets"]!.AsArray().Count);
        Assert.Equal(2, m["results"]!.AsArray().Count);
        Assert.Equal(404, w.Get("/api/messages/history/999").Code());
        Assert.Equal(404, w.Get("/api/messages/history/abc").Code());
        Assert.Contains(w.Raw.GetAsync("/api/messages/history").GetAwaiter().GetResult().Code(), new[] { 401, 403 });   // no token
    }
}
