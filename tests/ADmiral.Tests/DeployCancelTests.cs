using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Tests;

/// <summary>Cancelling the computers of a running deployment that have not started yet (installer, chain, Windows
/// update): a queued computer can be cancelled, a started one always runs to its end, and the two never mix.</summary>
public sealed class DeployCancelTests : IDisposable
{
    private readonly ServiceFixture _f = new();
    private AdmiralService App => _f.App;

    public void Dispose() => _f.Dispose();

    private static List<Row> Targets(Store s, long dep) => (List<Row>)s.Deployment(dep)!["targets"]!;

    private List<string> Names(int n) =>
        [.. App.Computers().Take(n).Select(c => (string)c["name"]!)];

    /// <summary>One computer at a time, slowly: the others stay queued while the first one installs.</summary>
    private void Slow()
    {
        App.DeployParallelism = 1;
        App.DemoDelayScale = 1;
    }

    /// <summary>Wait until a computer of <paramref name="dep"/> has been taken by the worker; returns it.</summary>
    private Row WaitStarted(long dep)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(30))
        {
            if (Targets(App.Store, dep).FirstOrDefault(t => !Store.WaitingSteps.Contains((string)t["step"]!)) is { } started) return started;
            Thread.Sleep(10);
        }
        throw new TimeoutException("no computer started");
    }

    private string Installer()
    {
        App.Settings.Packages.Folder = _f.Temp.File("pk");
        using (var up = App.UploadPackage("Acme.Tool", "AcmeSetup.exe", "1.2.3", "Acme Tool"))
        {
            up.Write(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("installer", 500))));
            up.Commit();
        }
        return App.Library().Get("Acme.Tool")!.Files[0].Path;
    }

    /// <summary>The cancelled computers were never touched: no start, no step, outcome "cancelled", who cancelled logged.</summary>
    private void AssertCancelledUntouched(long dep, IReadOnlyCollection<string> cancelled)
    {
        var events = App.Store.DeploymentEvents(dep);
        foreach (var t in Targets(App.Store, dep).Where(t => cancelled.Contains((string)t["name"]!)))
        {
            Assert.Equal("done", t["step"]);
            Assert.Equal("cancelled", t["outcome"]);
            Assert.Null(t["started"]);
            Assert.StartsWith("Cancelled before start by ", (string)t["error"]!);
            var mine = events.Where(e => (string?)e["name"] == (string)t["name"]!).Select(e => (string)e["message"]!).ToList();
            Assert.DoesNotContain(mine, m => m.StartsWith("Start on", StringComparison.Ordinal) || m.StartsWith("Step", StringComparison.Ordinal));
            Assert.Contains(mine, m => m.StartsWith("Cancelled before start by ", StringComparison.Ordinal));
        }
    }

    // ------------------------------------------------------------------ the store: claim and cancel never both win
    [Fact]
    public void ClaimAndCancelAreExclusive()
    {
        var s = App.Store;
        var dep = s.CreateDeployment("p", "P", "1", "f.exe", "exe", "", [("g1", "A"), ("g2", "B"), ("g3", "C")]);
        Assert.True(s.ClaimTarget(dep, "g1"));
        Assert.False(s.ClaimTarget(dep, "g1"));                           // taken once only
        // a started computer is not cancelled, neither by name nor with "all"
        Assert.Empty(s.CancelWaitingTargets(dep, ["g1"], "x"));
        var all = s.CancelWaitingTargets(dep, null, "x");
        Assert.Equal(["B", "C"], all.Select(r => (string)r["name"]!));
        Assert.False(s.ClaimTarget(dep, "g2"));                           // cancelled: the worker must skip it
        Assert.Equal("connecting", Targets(s, dep).Single(t => (string)t["guid"]! == "g1")["step"]);
        Assert.Empty(s.CancelWaitingTargets(dep, null, "x"));              // nothing left to cancel
    }

    [Fact]
    public void CancelWhileTheFilesAreCheckedIsNotUndone()
    {
        var s = App.Store;
        var dep = s.CreateDeployment("p", "P", "1", "f.exe", "exe", "", [("g1", "A"), ("g2", "B")]);
        s.SetWaitingTargets(dep, "verifying", 40);
        Assert.Single(s.CancelWaitingTargets(dep, ["g2"], "x"));
        s.SetWaitingTargets(dep, "queued", null);                         // the check ends: only the waiting go back to queued
        var t = Targets(s, dep).ToDictionary(r => (string)r["guid"]!);
        Assert.Equal("queued", t["g1"]["step"]);
        Assert.Equal(("done", "cancelled"), ((string)t["g2"]["step"]!, (string)t["g2"]["outcome"]!));
        Assert.False(s.ClaimTarget(dep, "g2"));
    }

    [Fact]
    public void ConcurrentClaimsAndCancelsNeverOverlap()
    {
        var s = App.Store;
        var guids = Enumerable.Range(0, 200).Select(i => $"g{i}").ToList();
        var dep = s.CreateDeployment("p", "P", "1", "f.exe", "exe", "", guids.Select(g => (g, g)));
        var claimed = new System.Collections.Concurrent.ConcurrentBag<string>();
        var cancelled = new System.Collections.Concurrent.ConcurrentBag<string>();
        Parallel.Invoke(
            () => Parallel.ForEach(guids, new ParallelOptions { MaxDegreeOfParallelism = 8 }, g => { if (s.ClaimTarget(dep, g)) claimed.Add(g); }),
            () => { for (var k = 0; k < 50; k++) foreach (var r in s.CancelWaitingTargets(dep, null, "x")) cancelled.Add((string)r["guid"]!); });
        Assert.Empty(claimed.Intersect(cancelled));
        Assert.Equal(guids.Count, claimed.Count + cancelled.Count);
        Assert.Equal(cancelled.Count, Targets(s, dep).Count(t => (string?)t["outcome"] == "cancelled"));
    }

    [Fact]
    public void AnAbortedRunKeepsTheCancelledComputers()
    {
        // a run that stops as a whole (integrity, no credentials, a job that could not start) fails what has not finished
        // in one conditional UPDATE: a computer cancelled just before keeps "cancelled", a finished one its outcome
        var s = App.Store;
        var dep = s.CreateDeployment("p", "P", "1", "f.exe", "exe", "", [("g1", "A"), ("g2", "B"), ("g3", "C")]);
        s.UpdateTarget(dep, "g1", new Dictionary<string, object?> { ["step"] = "done", ["outcome"] = "ok" });
        s.CancelWaitingTargets(dep, ["g2"], "x");
        Assert.Equal(1, s.FailUnfinishedTargets(dep, "aborted"));
        var t = Targets(s, dep).ToDictionary(r => (string)r["guid"]!);
        Assert.Equal("ok", t["g1"]["outcome"]);
        Assert.Equal("cancelled", t["g2"]["outcome"]);
        Assert.Equal(("done", "failed", "aborted"), ((string)t["g3"]["step"]!, (string)t["g3"]["outcome"]!, (string)t["g3"]["error"]!));
    }

    [Fact]
    public void ACancelDuringAnAbortedRunIsNotOverwritten()
    {
        // the run fails as a whole (here: the hook throws) after one computer was cancelled while it ran
        var file = Installer();
        var names = Names(3);
        App.RunDeploymentHook = dep =>
        {
            App.CancelDeploymentTargets(dep, [_f.Guid(names[0])]);
            throw new InvalidOperationException("boom");
        };
        var r = App.StartDeployment("Acme.Tool", file, "/S", names);
        Assert.Equal("error", _f.WaitJob(((JobInfo)r["job"]!).Id).Status);
        var t = Targets(App.Store, (long)r["id"]!).ToDictionary(x => (string)x["name"]!);
        Assert.Equal("cancelled", t[names[0]]["outcome"]);
        Assert.All(names.Skip(1), n => Assert.Equal("failed", t[n]["outcome"]));
    }

    [Fact]
    public void CancelledDoesNotCountAsFailure()
    {
        var s = App.Store;
        var dep = s.CreateDeployment("p", "P", "1", "f.exe", "exe", "", [("g1", "A"), ("g2", "B")]);
        s.CancelWaitingTargets(dep, null, "x");
        Assert.Equal("skipped", s.FinishDeployment(dep));                 // nothing ran
        dep = s.CreateDeployment("p", "P", "1", "f.exe", "exe", "", [("g1", "A"), ("g2", "B")]);
        s.UpdateTarget(dep, "g1", new Dictionary<string, object?> { ["step"] = "done", ["outcome"] = "ok" });
        s.CancelWaitingTargets(dep, null, "x");
        Assert.Equal("done", s.FinishDeployment(dep));
        var row = s.Deployments().First(d => (long)d["id"]! == dep);
        Assert.Equal(1, row["cancelled"]);
        Assert.Equal(0, row["failed"]);
    }

    // ------------------------------------------------------------------ the service: installer, chain, Windows update
    [Fact]
    public void QueuedComputersOfAnInstallerDeploymentCanBeCancelled()
    {
        var exe = Installer();
        Slow();
        var names = Names(3);
        var r = App.StartDeployment("Acme.Tool", exe, "/S", names);
        var dep = (long)r["id"]!;
        var first = WaitStarted(dep);
        // the computer already working cannot be cancelled (and is not disturbed)
        Assert.ThrowsAny<ArgumentException>(() => App.CancelDeploymentTargets(dep, [(string)first["guid"]!]));
        var res = App.CancelDeploymentTargets(dep);
        var cancelled = (List<string>)res["names"]!;
        Assert.NotEmpty(cancelled);
        Assert.DoesNotContain((string)first["name"]!, cancelled);
        Assert.ThrowsAny<ArgumentException>(() => App.CancelDeploymentTargets(dep));       // nothing waiting any more
        Assert.Equal("done", _f.WaitJob(((JobInfo)r["job"]!).Id).Status);

        var t = Targets(App.Store, dep).ToDictionary(x => (string)x["name"]!);
        Assert.Contains((string)t[(string)first["name"]!]["outcome"]!, new[] { "ok", "reboot", "failed" });
        AssertCancelledUntouched(dep, cancelled);
        var log = App.DeploymentLog(dep);
        Assert.Contains($"cancelled {cancelled.Count})", log);
        var act = App.Store.Activity().First(a => ((string)a["detail"]!).Contains($"#{dep}:", StringComparison.Ordinal));
        Assert.Equal("deploy", act["action"]);
        Assert.All(cancelled, n => Assert.Contains(n, (string)act["detail"]!));
        Assert.Contains(Environment.UserName, (string)act["detail"]!);

        // a finished deployment has nothing to cancel; a repeat runs the cancelled computers again
        Assert.ThrowsAny<ArgumentException>(() => App.CancelDeploymentTargets(dep));
        Assert.Throws<NotFound>(() => App.CancelDeploymentTargets(9999));
        App.DemoDelayScale = 0;
        var again = App.RetryDeployment(dep);
        _f.WaitJob(((JobInfo)again["job"]!).Id);
        var redo = Targets(App.Store, (long)again["id"]!).Select(x => (string)x["name"]!).ToList();
        Assert.All(cancelled, n => Assert.Contains(n, redo));
        if ((string)t[(string)first["name"]!]["outcome"]! is "ok" or "reboot") Assert.DoesNotContain((string)first["name"]!, redo);
        Assert.Contains("failed / cancelled computers only", App.DeploymentLog((long)again["id"]!));
    }

    [Fact]
    public void OneQueuedComputerCanBeCancelledAlone()
    {
        var exe = Installer();
        Slow();
        var r = App.StartDeployment("Acme.Tool", exe, "/S", Names(3));
        var dep = (long)r["id"]!;
        var first = WaitStarted(dep);
        var other = Targets(App.Store, dep).First(x => (string)x["step"]! == "queued");
        var res = App.CancelDeploymentTargets(dep, [(string)other["guid"]!, "no-such-guid"]);
        Assert.Equal([(string)other["name"]!], (List<string>)res["names"]!);
        App.DemoDelayScale = 0;                                            // the rest may finish quickly now
        _f.WaitJob(((JobInfo)r["job"]!).Id);
        var t = Targets(App.Store, dep);
        Assert.Single(t, x => (string?)x["outcome"] == "cancelled");
        Assert.All(t.Where(x => (string)x["guid"]! != (string)other["guid"]!), x => Assert.NotEqual("cancelled", x["outcome"]));
        Assert.NotEqual("cancelled", t.Single(x => (string)x["guid"]! == (string)first["guid"]!)["outcome"]);
        AssertCancelledUntouched(dep, [(string)other["name"]!]);
    }

    [Fact]
    public void ARunningChainIsNotStoppedOnlyTheQueuedComputersAre()
    {
        App.FullScan();
        var exe = Installer();
        App.PackageSetSteps("Acme.Tool",
        [
            new PackageStep { Type = "copy", File = exe, Path = @"C:\ProgramData\Acme" },
            new PackageStep { Type = "powershell", Script = "Write-Output ok" },
            new PackageStep { Type = "install", File = exe, Args = "/S" },
        ]);
        Slow();
        var r = App.StartChainDeployment("Acme.Tool", Names(3));
        var dep = (long)r["id"]!;
        var first = WaitStarted(dep);
        var cancelled = (List<string>)App.CancelDeploymentTargets(dep)["names"]!;
        Assert.NotEmpty(cancelled);
        Assert.Equal("done", _f.WaitJob(((JobInfo)r["job"]!).Id).Status);
        // the computer that had started ran its whole chain
        var log = App.Store.DeploymentEvents(dep).Where(e => (string?)e["name"] == (string)first["name"]!).Select(e => (string)e["message"]!).ToList();
        Assert.Contains(log, m => m.Contains("Step 3/3", StringComparison.Ordinal));
        Assert.Contains(log, m => m.StartsWith("Result:", StringComparison.Ordinal));
        AssertCancelledUntouched(dep, cancelled);
        // the repeat runs the same chain on the cancelled computers
        App.DemoDelayScale = 0;
        var again = App.RetryDeployment(dep);
        _f.WaitJob(((JobInfo)again["job"]!).Id);
        Assert.Equal("chain", App.Store.Deployment((long)again["id"]!)!["kind"]);
        Assert.All(cancelled, n => Assert.Contains(n, Targets(App.Store, (long)again["id"]!).Select(x => (string)x["name"]!)));
    }

    [Fact]
    public void QueuedComputersOfAWindowsUpdateCanBeCancelled()
    {
        App.FullScan();
        App.Settings.Packages.Folder = _f.Temp.File("pk");
        var build = App.Computers().Select(c => (string?)(c["inventory"] as JsonObject)?["os_version"]).First(b => b is { Length: > 0 })!;
        using (var up = App.UploadWinUpdate(build, "KB5999999", $"{WinUpdate.BuildNumber(build)}.4600", "windows11.0-kb5999999-x64.msu"))
        {
            up.Write(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("update", 300))));
            up.Commit();
        }
        var id = WinUpdate.PackageId(build, "KB5999999");
        var file = App.Library().Get(id)!.Files[0].Path;
        Slow();
        var r = App.StartDeployment(id, file, "", Names(3));
        var dep = (long)r["id"]!;
        Assert.Equal("msu", App.Store.Deployment(dep)!["kind"]);
        var first = WaitStarted(dep);
        var cancelled = (List<string>)App.CancelDeploymentTargets(dep)["names"]!;
        Assert.NotEmpty(cancelled);
        Assert.DoesNotContain((string)first["name"]!, cancelled);
        _f.WaitJob(((JobInfo)r["job"]!).Id);
        Assert.NotEqual("cancelled", Targets(App.Store, dep).Single(x => (string)x["guid"]! == (string)first["guid"]!)["outcome"]);
        AssertCancelledUntouched(dep, cancelled);
        // the repeat installs the same Windows update on the cancelled computers
        App.DemoDelayScale = 0;
        var again = App.RetryDeployment(dep);
        Assert.Equal("done", _f.WaitJob(((JobInfo)again["job"]!).Id).Status);
        var rep = App.Store.Deployment((long)again["id"]!)!;
        Assert.Equal("msu", rep["kind"]);
        Assert.Equal(file, rep["file"]);
        Assert.Equal(cancelled.Order(), Targets(App.Store, (long)again["id"]!).Select(x => (string)x["name"]!).Order());
        Assert.DoesNotContain(Targets(App.Store, (long)again["id"]!), x => (string?)x["outcome"] is "cancelled" or null);
    }

    [Fact]
    public void AChainThatInstallsAWindowsUpdateOfTheLibraryCanBeRepeated()
    {
        App.FullScan();
        var exe = Installer();
        var build = App.Computers().Select(c => (string?)(c["inventory"] as JsonObject)?["os_version"]).First(b => b is { Length: > 0 })!;
        using (var up = App.UploadWinUpdate(build, "KB5999999", $"{WinUpdate.BuildNumber(build)}.4600", "windows11.0-kb5999999-x64.msu"))
        {
            up.Write(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("update", 300))));
            up.Commit();
        }
        var msu = App.Library().Get(WinUpdate.PackageId(build, "KB5999999"))!.Files[0].Path;
        // the update's file belongs to its own package: the chain of another package uses it from the library
        App.PackageSetSteps("Acme.Tool",
        [
            new PackageStep { Type = "install", File = msu },
            new PackageStep { Type = "install", File = exe, Args = "/S" },
        ]);
        Slow();
        var r = App.StartChainDeployment("Acme.Tool", Names(3));
        var dep = (long)r["id"]!;
        WaitStarted(dep);
        var cancelled = (List<string>)App.CancelDeploymentTargets(dep)["names"]!;
        Assert.NotEmpty(cancelled);
        _f.WaitJob(((JobInfo)r["job"]!).Id);
        App.DemoDelayScale = 0;
        var again = App.RetryDeployment(dep);
        Assert.Equal("done", _f.WaitJob(((JobInfo)again["job"]!).Id).Status);
        Assert.Equal("chain", App.Store.Deployment((long)again["id"]!)!["kind"]);
        Assert.Equal(cancelled.Order(), Targets(App.Store, (long)again["id"]!).Select(x => (string)x["name"]!).Order());
        // changing the chain still refuses a repeat
        App.PackageSetSteps("Acme.Tool", [new PackageStep { Type = "install", File = msu }]);
        var ex = Assert.ThrowsAny<ArgumentException>(() => App.RetryDeployment(dep));
        Assert.Equal(I18n.T("err.chain_changed"), ex.Message);
    }

    // ------------------------------------------------------------------ the API
    [Fact]
    public void CancelRouteChecksTheTokenTheCsrfHeaderAndTheBody()
    {
        using var w = new WebFixture();
        var app = w.App;
        app.Settings.Packages.Folder = w.Fx.Temp.File("pk");
        using (var up = app.UploadPackage("Acme.Tool", "AcmeSetup.exe", "1.2.3", "Acme Tool"))
        {
            up.Write(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("installer", 500))));
            up.Commit();
        }
        app.DeployParallelism = 1;
        app.DemoDelayScale = 1;
        var names = app.Computers().Take(3).Select(c => (string)c["name"]!).ToList();
        var r = app.StartDeployment("Acme.Tool", app.Library().Get("Acme.Tool")!.Files[0].Path, "/S", names);
        var dep = (long)r["id"]!;
        var sw = Stopwatch.StartNew();
        while (Targets(app.Store, dep).All(t => Store.WaitingSteps.Contains((string)t["step"]!)) && sw.Elapsed < TimeSpan.FromSeconds(30)) Thread.Sleep(10);
        var path = $"/api/deployments/{dep}/cancel";
        // no token / no CSRF header: refused, nothing cancelled
        var noCsrf = new HttpRequestMessage(HttpMethod.Post, path) { Content = WebFixture.JsonContent(new { }) };
        noCsrf.Headers.Add("X-ADmiral-Token", WebFixture.Token);
        Assert.Equal(403, w.Raw.Send(noCsrf).Code());
        Assert.InRange(w.Raw.Send(new HttpRequestMessage(HttpMethod.Post, path) { Content = WebFixture.JsonContent(new { }) }).Code(), 401, 403);
        Assert.DoesNotContain(Targets(app.Store, dep), t => (string?)t["outcome"] == "cancelled");
        Assert.Equal(422, w.Post(path, new { guids = new object[] { 1 } }).Code());
        Assert.Equal(400, w.Post(path, new { guids = Array.Empty<string>() }).Code());        // an empty list cancels nothing
        Assert.Equal(404, w.Post("/api/deployments/9999/cancel", new { }).Code());
        using var ok = w.Post(path, new { });
        Assert.Equal(200, ok.Code());
        var body = WebFixture.Json(ok);
        Assert.True((int)body["cancelled"]! >= 1);
        w.Fx.WaitJob(((JobInfo)r["job"]!).Id);
        Assert.Equal(400, w.Post(path, new { }).Code());                                     // finished
    }
}
