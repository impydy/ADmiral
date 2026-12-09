using System.IO.Compression;
using System.Net;
using System.Text;
using ADmiral.Core;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Tests;

public sealed class ChocolateyTests
{
    private const string Ns = "xmlns='http://www.w3.org/2005/Atom' xmlns:m='http://schemas.microsoft.com/ado/2007/08/dataservices/metadata' " +
                              "xmlns:d='http://schemas.microsoft.com/ado/2007/08/dataservices'";

    internal static string Entry(string id, string version, string title = "", bool pre = false, long downloads = 10) =>
        $"<entry><title>{id}</title><author><name>Vendor</name></author><m:properties><d:Version>{version}</d:Version><d:Title>{title}</d:Title>" +
        $"<d:IsPrerelease m:type='Edm.Boolean'>{(pre ? "true" : "false")}</d:IsPrerelease><d:DownloadCount m:type='Edm.Int32'>{downloads}</d:DownloadCount>" +
        "<d:Published m:type='Edm.DateTime'>2026-11-20T10:00:00</d:Published></m:properties></entry>";

    internal static string Feed(params string[] entries) => $"<feed {Ns}>{string.Concat(entries)}</feed>";

    internal static byte[] Nupkg(params (string Name, string Content)[] files)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, content) in files)
            {
                using var w = new StreamWriter(zip.CreateEntry(name).Open());
                w.Write(content);
            }
        return ms.ToArray();
    }

    private const string Sha64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string Sha32 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    internal const string Script = $$"""
        $ErrorActionPreference = 'Stop'
        $packageArgs = @{
          packageName    = $env:ChocolateyPackageName
          url            = 'https://download.example.com/app/1.2.3/app-1.2.3-win32.exe'
          url64bit       = 'https://download.example.com/app/1.2.3/app-1.2.3-win64.exe'
          checksum       = '{{Sha32}}'
          checksumType   = 'sha256'
          checksum64     = '{{Sha64}}'
          checksumType64 = 'sha256'
          silentArgs     = '/S'
        }
        $baseUrl = 'https://not-an-installer.example.com/'
        $url = "https://download.example.com/app/$version/app.exe"
        Install-ChocolateyPackage @packageArgs
        """;

    [Fact]
    public void ParsesTheFeedAndDropsBadEntries()
    {
        var xml = Feed(Entry("firefox", "120.0.1", "Mozilla Firefox", downloads: 99), Entry("bad id!", "1.0"), Entry("x", "1.0; rm"),
                       Entry("firefox-beta", "121.0-beta1", "Firefox Beta", pre: true));
        var list = Chocolatey.ParseFeed(xml);
        Assert.Equal(["firefox", "firefox-beta"], list.Select(p => p.Id));
        Assert.Equal("Mozilla Firefox", list[0].Title);
        Assert.Equal(99, list[0].Downloads);
        Assert.Equal("Vendor", list[0].Authors);
        Assert.False(list[0].Prerelease);
        Assert.True(list[1].Prerelease);
        Assert.Equal("https://community.chocolatey.org/packages/firefox", list[0].Url);
    }

    [Fact]
    public void RefusesDtdsInTheFeed()
    {
        var xml = "<?xml version='1.0'?><!DOCTYPE feed [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>" + Feed(Entry("a", "1.0", "&x;"));
        Assert.Throws<System.Xml.XmlException>(() => Chocolatey.ParseFeed(xml));
    }

    [Theory]
    [InlineData("https://community.chocolatey.org/packages/firefox", "firefox")]
    [InlineData("https://community.chocolatey.org/packages/firefox/120.0.1", "firefox")]
    [InlineData("community.chocolatey.org/packages/7zip.install", "7zip.install")]
    [InlineData("https://chocolatey.org/packages/GoogleChrome?x=1#v", "GoogleChrome")]
    [InlineData("  notepadplusplus  ", "notepadplusplus")]
    [InlineData("https://evil.example/packages/firefox", null)]
    [InlineData("https://community.chocolatey.org.evil.example/packages/firefox", null)]
    [InlineData("https://community.chocolatey.org/profiles/someone", null)]
    [InlineData("https://community.chocolatey.org/packages/..%2F..", null)]
    [InlineData("javascript:alert(1)", null)]
    [InlineData("", null)]
    public void TakesTheIdFromAPageOrAnId(string input, string? id) => Assert.Equal(id, Chocolatey.IdFromInput(input));

    [Fact]
    public void VersionsCompareAsNumbersAndDropThePackageFixDate()
    {
        Assert.Equal("120.0.1", Chocolatey.AppVersion("120.0.1.20231205"));
        Assert.Equal("1.2.3.4", Chocolatey.AppVersion("1.2.3.4"));
        Assert.Equal(1, Chocolatey.CompareVersions("120.0.10", "120.0.9"));
        Assert.Equal(0, Chocolatey.CompareVersions("23.01", "v23.1.0 (x64)"));
        Assert.Equal(-1, Chocolatey.CompareVersions("1.9", "1.10"));
        Assert.Null(Chocolatey.CompareVersions("1.0", ""));
        Assert.Equal(["1.2", "1.10", "2.0"], new[] { "2.0", "1.10", "1.2" }.Order(Chocolatey.VersionComparer.Instance));
    }

    [Fact]
    public void MatchesByNameOnlyWhenItIsClear()
    {
        var c = Chocolatey.ParseFeed(Feed(Entry("7zip", "23.1.0", "7-Zip"), Entry("7zip.install", "23.1.0", "7-Zip (Install)"),
                                          Entry("7zip.portable", "23.1.0", "7-Zip (Portable)"), Entry("peazip", "9.0", "PeaZip")));
        Assert.Equal("7zip", Chocolatey.PickMatch("7-Zip 23.01 (x64)", c)?.Id);
        Assert.Null(Chocolatey.PickMatch("Some Archiver", c));
        Assert.Null(Chocolatey.PickMatch("", c));

        // two packages with the same title, neither is the name itself: the .install one
        var d = Chocolatey.ParseFeed(Feed(Entry("vlc.install", "3.0", "VLC media player"), Entry("vlc.portable", "3.0", "VLC media player")));
        Assert.Equal("vlc.install", Chocolatey.PickMatch("VLC media player", d)?.Id);
        Assert.Equal("Notepad++", Chocolatey.SearchTerm("Notepad++ 8.6.2 (64-bit x64)"));

        // the same title twice: the package whose ID is part of the name (not the ESR); "-x64" is part of an ID
        var ff = Chocolatey.ParseFeed(Feed(Entry("FirefoxESR", "128.0", "Mozilla Firefox"), Entry("Firefox", "161.0", "Mozilla Firefox")));
        Assert.Equal("Firefox", Chocolatey.PickMatch("Mozilla Firefox", ff)?.Id);
        var gc = Chocolatey.ParseFeed(Feed(Entry("google-chrome-x64", "1.0", "Google Chrome (64-bit only)"), Entry("GoogleChrome", "159.0", "Google Chrome")));
        Assert.Equal("GoogleChrome", Chocolatey.PickMatch("Google Chrome", gc)?.Id);
    }

    [Fact]
    public void AMetaPackageTakesTheLinksOfItsInstallPackage()
    {
        var feed = Feed(Entry("7zip", "26.6.0", "7-Zip").Replace("</m:properties>", "<d:Dependencies>chocolatey-core.extension:1.3.3:|7zip.install:[26.6.0]:</d:Dependencies></m:properties>"));
        var dep = Chocolatey.InstallDependency(Chocolatey.ParseFeed(feed)[0]);
        Assert.Equal(("7zip.install", "26.6.0"), dep);
        var asked = new List<string>();
        var fetch = new ChocoFetch(_ => feed, url =>
        {
            asked.Add(url);
            return url.EndsWith("/7zip.install/26.6.0", StringComparison.Ordinal)
                ? Nupkg(("tools/chocolateyInstall.ps1", Script))
                : Nupkg(("7zip.nuspec", "<package/>"));
        });
        var info = Chocolatey.Check(new ChocoInfo { Id = "7zip" }, "23.01", fetch);
        Assert.Equal(2, info.Links.Count);
        Assert.Equal(2, asked.Count);
        // a range that is not one version, or a dependency of another name, is not followed
        Assert.Null(Chocolatey.InstallDependency(new ChocoPackage("a", "a", "1", false, "", 0, null) { Dependencies = "a.install:[1.0, 2.0):|b.install:[1.0]:" }));
    }

    [Fact]
    public void ReadsTheInstallerLinksOfTheScript()
    {
        var links = Chocolatey.ParseScript(Script);
        Assert.Equal(2, links.Count);
        Assert.Equal(("x64", "https://download.example.com/app/1.2.3/app-1.2.3-win64.exe", Sha64), (links[0].Arch, links[0].Url, links[0].Sha256));
        Assert.Equal(("x86", "https://download.example.com/app/1.2.3/app-1.2.3-win32.exe", Sha32), (links[1].Arch, links[1].Url, links[1].Sha256));

        // an MD5 is not a SHA-256; a non-http link is dropped
        var md5 = Chocolatey.ParseScript("$url64 = 'https://x.example/a.msi'\n$checksum64 = '0123456789abcdef0123456789abcdef'\n$url = 'file://c:/x.exe'");
        Assert.Equal("https://x.example/a.msi", Assert.Single(md5).Url);
        Assert.Null(md5[0].Sha256);
    }

    [Fact]
    public void FiltersTheLinksByBitnessAndLanguage()
    {
        var links = new List<ChocoLink>
        {
            new() { Arch = "x64", Url = "https://x.example/releases/120.0/win64/hu/Firefox%20Setup.exe" },
            new() { Arch = "x64", Url = "https://x.example/releases/120.0/win64/en-US/Firefox%20Setup.exe" },
            new() { Arch = "x86", Url = "https://x.example/releases/120.0/win32/hu/Firefox%20Setup.exe" },
        };
        var (hu64, miss) = Chocolatey.Filter(links, "x64", "hu");
        Assert.False(miss);
        Assert.Contains("/win64/hu/", Assert.Single(hu64).Url);
        var (de, miss2) = Chocolatey.Filter(links, "x64", "de");
        Assert.True(miss2);
        Assert.Equal(2, de.Count);
        Assert.Equal(3, Chocolatey.Filter(links, "", "").Links.Count);
        Assert.Null(Chocolatey.ValidLang("hu'; drop"));
        Assert.Equal("x64", Chocolatey.ValidArch("64"));
        Assert.Null(Chocolatey.ValidArch("arm"));
    }

    [Fact]
    public void ReadsTheNupkgAndSpotsAnEmbeddedInstaller()
    {
        var (links, embedded) = Chocolatey.ReadNupkg(Nupkg(("tools/chocolateyInstall.ps1", Script), ("app.nuspec", "<x/>")));
        Assert.Equal(2, links.Count);
        Assert.False(embedded);
        var (none, emb) = Chocolatey.ReadNupkg(Nupkg(("tools/chocolateyInstall.ps1", "Install-ChocolateyInstallPackage -File $f"), ("tools/app-x64.exe", "MZ")));
        Assert.Empty(none);
        Assert.True(emb);
    }

    [Fact]
    public void AHostilePackageIsReadOnlyUpToALimit()
    {
        // 40 scripts with one link each: only the first 20 scripts are read
        var many = Enumerable.Range(0, 40).Select(i => ($"tools/s{i:D2}.ps1", $"$url = 'https://example.com/{i}.exe'")).ToArray();
        var (links, _) = Chocolatey.ReadNupkg(Nupkg(many));
        Assert.Equal(20, links.Count);
        // one script with thousands of different links: the reading stops collecting after a few dozen
        var big = string.Join("\n", Enumerable.Range(0, 5000).Select(i => $"$url64 = 'https://example.com/{i}.exe'"));
        Assert.True(Chocolatey.ParseScript(big).Count <= 51);
    }

    [Fact]
    public void ChecksTheNewestStableVersionThroughTheFeed()
    {
        var seen = new List<string>();
        var fetch = new ChocoFetch(url =>
        {
            seen.Add(url);
            // the "latest" query answers nothing: the version list is read instead (the pre-release is skipped)
            return url.Contains("FindPackagesById", StringComparison.Ordinal)
                ? Feed(Entry("app", "1.2.3.20261120"), Entry("app", "1.2.2"), Entry("app", "2.0.0-rc1", pre: true))
                : Feed();
        }, url =>
        {
            seen.Add(url);
            return Nupkg(("tools/chocolateyInstall.ps1", Script));
        });
        var info = Chocolatey.Check(new ChocoInfo { Id = "app", Arch = "x64" }, "1.2.2", fetch);
        Assert.Equal("1.2.3.20261120", info.Latest);
        Assert.Equal("1.2.3", info.LatestApp);
        Assert.True(info.Newer);
        Assert.Equal("x64", Assert.Single(info.Links).Arch);
        Assert.Equal("https://community.chocolatey.org/api/v2/package/app/1.2.3.20261120", seen[^1]);
        Assert.False(Chocolatey.Check(new ChocoInfo { Id = "app" }, "1.2.3", fetch).Newer);
        Assert.Null(Chocolatey.Check(new ChocoInfo { Id = "app" }, "", fetch).Newer);
        Assert.Throws<ChocoNotFoundException>(() => Chocolatey.Check(new ChocoInfo { Id = "app" }, "1", new ChocoFetch(_ => Feed(), _ => [])));
    }

    [Fact]
    public void ALinkReadFailureKeepsTheVersionResult()
    {
        var fetch = new ChocoFetch(_ => Feed(Entry("app", "3.0")), _ => throw new ResponseTooLargeException("too large"));
        var info = Chocolatey.Check(new ChocoInfo { Id = "app" }, "2.0", fetch);
        Assert.True(info.Newer);
        Assert.Empty(info.Links);
        Assert.True(info.Embedded);
    }

    [Fact]
    public void TheRealFetcherQuotesTheTermAndCapsTheNupkg()
    {
        var http = new FakeHttp(req => req.RequestUri!.AbsolutePath.Contains("/package/", StringComparison.Ordinal)
            ? FakeHttp.Bytes(new byte[Chocolatey.MaxNupkgBytes + 1])
            : FakeHttp.Json(Feed(Entry("app", "1.0"))));
        var fetch = Chocolatey.MakeFetch(new ProxySettings(), http.Client());
        Chocolatey.Search("it's & more", fetch);
        var q = Uri.UnescapeDataString(http.Requests[0].Uri.Query);
        Assert.Contains("searchTerm='it''s & more'", q);
        Assert.Contains("includePrerelease=false", q);
        Assert.Equal("community.chocolatey.org", http.Requests[0].Uri.Host);
        Assert.Throws<ResponseTooLargeException>(() => fetch.GetBytes(Chocolatey.NupkgUrl("app", "1.0")));
    }
}

public sealed class ChocolateyServiceTests
{
    private static ChocoFetch Fake(Dictionary<string, string> latest, List<string>? log = null) => new(url =>
    {
        log?.Add(url);
        var q = Uri.UnescapeDataString(url);
        if (q.Contains("Search()", StringComparison.Ordinal))
            return ChocolateyTests.Feed(latest.Select(kv => ChocolateyTests.Entry(kv.Key, kv.Value, kv.Key == "7zip" ? "7-Zip" : kv.Key)).ToArray());
        var hit = latest.FirstOrDefault(kv => q.Contains($"'{kv.Key.ToLowerInvariant()}'", StringComparison.Ordinal));
        return hit.Key is null ? ChocolateyTests.Feed() : ChocolateyTests.Feed(ChocolateyTests.Entry(hit.Key, hit.Value));
    }, _ => ChocolateyTests.Nupkg(("tools/chocolateyInstall.ps1", ChocolateyTests.Script)));

    private static ServiceFixture Setup(out AdmiralService app, bool chocoOn = true)
    {
        var f = new ServiceFixture();
        app = f.App;
        app.Settings.Packages.ChocoEnabled = chocoOn;
        app.Settings.Packages.Folder = f.Temp.File("pk");
        foreach (var (id, name, ver) in new[] { ("Manual.7-Zip", "7-Zip", "23.01"), ("Manual.Inhouse", "Inhouse Tool", "1.0") })
        {
            using var up = app.UploadPackage(id, "setup.exe", ver, name);
            up.Write("MZ"u8);
            up.Commit();
        }
        app.PackageCreate("Chain.X", "X", kind: "chain");
        return f;
    }

    [Fact]
    public void TheJobMatchesByNameAndFindsTheNewerVersion()
    {
        using var f = Setup(out var app);
        var log = new List<string>();
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.08.0", ["7zip.portable"] = "24.08.0" }, log);
        var res = app.ChocoCheck();
        Assert.Equal(2, res["checked"]);                     // the chain is not a program
        Assert.Equal(1, res["matched"]);
        Assert.Equal(1, res["newer"]);
        Assert.Equal(1, res["unmatched"]);
        var zip = app.Library().Get("Manual.7-Zip")!.Choco!;
        Assert.Equal(("7zip", false, "24.08.0", true), (zip.Id, zip.Manual, zip.Latest, zip.Newer));
        Assert.Equal(2, zip.Links.Count);
        Assert.Null(app.Library().Get("Manual.Inhouse")!.Choco);
        Assert.DoesNotContain(log, u => u.Contains("includePrerelease=true", StringComparison.Ordinal));
        var row = app.Library().Rows().Single(r => r.Id == "Manual.7-Zip");
        Assert.Equal("7zip", row.Choco?.Id);
    }

    [Fact]
    public void TheAdminSetsTheMatchByUrlWithBitnessAndLanguage()
    {
        using var f = Setup(out var app);
        app.ChocoFetchOverride = Fake(new() { ["inhouse-tool"] = "1.0" });
        var e = app.PackageChocoSet("Manual.Inhouse", "https://community.chocolatey.org/packages/inhouse-tool/1.0", "x86", "hu");
        Assert.Equal(("inhouse-tool", true, "x86", "hu", false), (e.Choco!.Id, e.Choco.Manual, e.Choco.Arch, e.Choco.Lang, e.Choco.Newer));
        Assert.Equal("x86", Assert.Single(e.Choco.Links).Arch);
        Assert.True(e.Choco.LangUnmatched);

        // the job keeps a match set by hand
        app.ChocoFetchOverride = Fake(new() { ["inhouse-tool"] = "1.1", ["inhousetool"] = "9.0" });
        app.ChocoCheck();
        var c = app.Library().Get("Manual.Inhouse")!.Choco!;
        Assert.Equal(("inhouse-tool", true, true), (c.Id, c.Manual, c.Newer));

        Assert.ThrowsAny<ArgumentException>(() => app.PackageChocoSet("Manual.Inhouse", "https://evil.example/packages/x", "", ""));
        Assert.ThrowsAny<ArgumentException>(() => app.PackageChocoSet("Manual.Inhouse", "nosuchpkg", "", ""));
        Assert.ThrowsAny<ArgumentException>(() => app.PackageChocoSet("Manual.Inhouse", "inhouse-tool", "arm", ""));
        Assert.ThrowsAny<ArgumentException>(() => app.PackageChocoSet("Chain.X", "inhouse-tool", "", ""));
        Assert.Null(app.PackageChocoSet("Manual.Inhouse", "", "", "").Choco);
    }

    [Fact]
    public void AnUnreachableRepositoryIsAnError()
    {
        using var f = Setup(out var app);
        app.ChocoFetchOverride = new ChocoFetch(_ => throw new HttpRequestException("no route", null, HttpStatusCode.BadGateway), _ => []);
        Assert.ThrowsAny<ArgumentException>(() => app.ChocoCheck());
        Assert.ThrowsAny<ArgumentException>(() => app.ChocoSearch("7zip"));
    }

    [Fact]
    public void TheSoftwareListShowsTheNewerChocolateyVersion()
    {
        using var f = Setup(out var app);
        app.FullScan();
        Assert.All(app.SoftwareList(), r => Assert.Null(r.Choco));          // nothing checked yet
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.09.0" });
        app.ChocoCheck();
        var zip = app.SoftwareList().Single(r => r.Name.StartsWith("7-Zip", StringComparison.Ordinal));
        Assert.Equal(("Manual.7-Zip", "7zip", "24.09.0"), (zip.Choco!.PackageId, zip.Choco.Id, zip.Choco.Latest));
        Assert.Equal(zip.Devices, zip.Choco.Older);                          // every demo computer has 24.08 or older
        Assert.Equal("https://community.chocolatey.org/packages/7zip", zip.Choco.Url);
        Assert.NotNull(app.SoftwareDetail(zip.Key)["choco"]);
        Assert.Null(app.SoftwareList().Single(r => r.Name == "Microsoft Edge").Choco);
        var json = System.Text.Json.JsonSerializer.Serialize(zip);
        Assert.Contains("\"choco\":{\"package_id\":\"Manual.7-Zip\"", json, StringComparison.Ordinal);

        // the same version as the computers': none of them is older
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.08" });
        app.ChocoCheck();
        zip = app.SoftwareList().Single(r => r.Key == zip.Key);
        Assert.Equal(zip.Devices - app.SoftwareDetail(zip.Key)["all_versions"] switch
        {
            List<Row> vs => vs.Where(v => (string)v["version"]! == "24.08").Sum(v => ((List<Row>)v["devices"]!).Count),
            _ => 0,
        }, zip.Choco!.Older);

        // two library programs of the same name matched to different Chocolatey packages: not clear, not shown
        using (var up = app.UploadPackage("Manual.7-Zip-Other", "setup.exe", "1.0", "7-Zip"))
        {
            up.Write("MZ"u8);
            up.Commit();
        }
        app.ChocoFetchOverride = Fake(new() { ["7zip-other"] = "99.0" });
        app.PackageChocoSet("Manual.7-Zip-Other", "7zip-other", "", "");
        Assert.Null(app.SoftwareList().Single(r => r.Key == zip.Key).Choco);
    }

    [Fact]
    public void EveryInstalledProgramIsLookedUpByItsName()
    {
        using var f = Setup(out var app);
        app.ChocoAppPause = TimeSpan.Zero;
        app.FullScan();
        var log = new List<string>();
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.09.0", ["googlechrome"] = "200.0.1.20260101", ["firefox"] = "1.0" }, log);
        var res = app.ChocoCheck();
        Assert.Equal(1, res["apps_matched"]);                                // Chrome; Firefox is not "Mozilla Firefox"
        Assert.Equal(1, res["apps_newer"]);
        Assert.True(res["apps_checked"] > 3);
        var chrome = app.SoftwareList().Single(r => r.Name == "Google Chrome");
        Assert.Equal((null, "googlechrome", "200.0.1"), (chrome.Choco!.PackageId, chrome.Choco.Id, chrome.Choco.Latest));
        Assert.Equal(chrome.Devices, chrome.Choco.Older);
        Assert.Contains("\"package_id\":null", System.Text.Json.JsonSerializer.Serialize(chrome), StringComparison.Ordinal);
        Assert.Equal("googlechrome", ((SoftwareChoco)app.SoftwareDetail(chrome.Key)["choco"]!).Id);
        // a library match comes first: 7-Zip is not looked up by its own name
        Assert.Equal("Manual.7-Zip", app.SoftwareList().Single(r => r.Name.StartsWith("7-Zip", StringComparison.Ordinal)).Choco!.PackageId);
        Assert.Null(app.SoftwareList().Single(r => r.Name == "Microsoft Edge").Choco);
        Assert.False(app.Store.ChocoApps().ContainsKey("7zip"));

        // the next run: the known match asks only for its newest version, a program without a match is not searched again
        log.Clear();
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.09.0", ["googlechrome"] = "201.0", ["microsoftedge"] = "999.0" }, log);
        res = app.ChocoCheck();
        Assert.Equal(0, res["apps_matched"]);
        Assert.Equal("201.0", app.SoftwareList().Single(r => r.Name == "Google Chrome").Choco!.Latest);
        Assert.DoesNotContain(log, u => Uri.UnescapeDataString(u).Contains("searchTerm='Google Chrome'", StringComparison.Ordinal));
        Assert.DoesNotContain(log, u => Uri.UnescapeDataString(u).Contains("searchTerm='Microsoft Edge'", StringComparison.Ordinal));
        Assert.Null(app.SoftwareList().Single(r => r.Name == "Microsoft Edge").Choco);

        // ... until the recheck time has passed
        app.Store.SetChocoApp("microsoftedge", new ChocoAppMatch(null, null, Db.FormatUtc(DateTimeOffset.UtcNow - AdmiralService.ChocoNoMatchRecheck - TimeSpan.FromHours(1))));
        app.ChocoCheck();
        Assert.Equal("microsoftedge", app.SoftwareList().Single(r => r.Name == "Microsoft Edge").Choco!.Id);
    }

    [Fact]
    public void InstalledProgramsAreLookedUpWithoutAPackageLibrary()
    {
        using var f = Setup(out var app);
        app.ChocoAppPause = TimeSpan.Zero;
        app.FullScan();
        app.Settings.Packages.Folder = "";
        app.ChocoFetchOverride = Fake(new() { ["googlechrome"] = "200.0" });
        var res = app.ChocoCheck();
        Assert.Equal(0, res["checked"]);
        Assert.Equal(1, res["apps_matched"]);
        app.Settings.Packages.ChocoCheckHours = 6;
        app.Store.SetUpdateMeta(new Dictionary<string, string> { ["choco_attempted"] = "" });
        var job = app.ChocoCheckIfDue();                                     // due without a library too
        Assert.NotNull(job);
        Assert.Equal("done", f.WaitJob(job!.Id).Status);
    }

    [Fact]
    public void TheAutomaticCheckRunsAtTheSetInterval()
    {
        using var f = Setup(out var app);
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.08.0" });
        app.Settings.Packages.ChocoCheckHours = 0;
        Assert.Null(app.ChocoCheckIfDue());                                  // off
        app.Settings.Packages.ChocoCheckHours = 6;
        var job = app.ChocoCheckIfDue();                                     // never run: due now
        Assert.NotNull(job);
        Assert.Equal("done", f.WaitJob(job!.Id).Status);
        Assert.Equal("7zip", app.Library().Get("Manual.7-Zip")!.Choco!.Id);
        Assert.Null(app.ChocoCheckIfDue());                                  // just ran
        Assert.Null(app.ChocoCheckIfDue(DateTimeOffset.UtcNow.AddHours(5)));
        var again = app.ChocoCheckIfDue(DateTimeOffset.UtcNow.AddHours(7));
        Assert.NotNull(again);
        f.WaitJob(again!.Id);

        // no internet: tried again after an hour, not after the full interval
        app.ChocoFetchOverride = new ChocoFetch(_ => throw new HttpRequestException("no route", null, HttpStatusCode.BadGateway), _ => []);
        Assert.ThrowsAny<ArgumentException>(() => app.ChocoCheck());
        Assert.Null(app.ChocoCheckIfDue(DateTimeOffset.UtcNow.AddMinutes(30)));
        Assert.NotNull(app.ChocoCheckIfDue(DateTimeOffset.UtcNow.AddMinutes(61)));
    }

    [Fact]
    public void TheFeatureIsOffByDefaultAndThenAsksNothing()
    {
        Assert.False(new Settings().Packages.ChocoEnabled);
        Assert.Contains("choco_enabled", Config.Editable["packages"]);
        using var f = Setup(out var app, chocoOn: false);
        var log = new List<string>();
        app.ChocoFetchOverride = Fake(new() { ["7zip"] = "24.08.0", ["googlechrome"] = "200.0" }, log);
        app.ChocoAppPause = TimeSpan.Zero;
        app.FullScan();
        Assert.Throws<ArgumentException>(() => app.ChocoCheck());
        Assert.Throws<ArgumentException>(() => app.ChocoSearch("7-Zip"));
        Assert.Throws<ArgumentException>(() => app.PackageChocoSet("Manual.7-Zip", "7zip", "", ""));
        Assert.Throws<ArgumentException>(() => app.PackageChocoSet("Manual.7-Zip", "", "", ""));
        Assert.Null(app.ChocoCheckIfDue());
        Assert.Empty(log);                                                   // nothing went to Chocolatey
        // a match from when it was on does not show while it is off
        app.Settings.Packages.ChocoEnabled = true;
        app.ChocoCheck();
        Assert.Contains(app.SoftwareList(), r => r.Choco is not null);
        app.Settings.Packages.ChocoEnabled = false;
        Assert.All(app.SoftwareList(), r => Assert.Null(r.Choco));
        var key = app.SoftwareList().First(r => r.Name.StartsWith("7-Zip", StringComparison.Ordinal)).Key;
        Assert.Null(app.SoftwareDetail(key)["choco"]);
        Assert.All((List<PackageRow>)app.PackagesStatus()["packages"]!, r => Assert.Null(r.Choco));
        app.Settings.Packages.ChocoEnabled = true;
        Assert.Contains((List<PackageRow>)app.PackagesStatus()["packages"]!, r => r.Choco is not null);
    }

    [Fact]
    public void TheIntervalIsASettingOfThePackageLibrary()
    {
        Assert.Equal(24, new Settings().Packages.ChocoCheckHours);
        Assert.Contains("choco_check_hours", Config.Editable["packages"]);
        var bad = new Settings();
        Config.ValidateSettings(bad, requireLdap: false);
        bad.Packages.ChocoCheckHours = 721;
        Assert.ThrowsAny<Exception>(() => Config.ValidateSettings(bad, requireLdap: false));
        bad.Packages.ChocoCheckHours = -1;
        Assert.ThrowsAny<Exception>(() => Config.ValidateSettings(bad, requireLdap: false));
    }

    [Fact]
    public void TheDemoAnswersWithoutTheInternet()
    {
        var c = Demo.ChocoFetch();
        var hit = Chocolatey.PickMatch("7-Zip", Chocolatey.Search("7-Zip", c));
        Assert.Equal("7zip", hit?.Id);
        var info = Chocolatey.Check(new ChocoInfo { Id = "7zip" }, "23.01", c);
        Assert.True(info.Newer);
        Assert.Equal(2, info.Links.Count);
    }
}
