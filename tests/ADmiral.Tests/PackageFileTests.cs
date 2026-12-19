using System.Text;
using ADmiral.Core;
using Microsoft.Extensions.Logging;

namespace ADmiral.Tests;

/// <summary>The files of a manual package: upload, size cap, checks, removal.</summary>
public sealed class PackageFileTests : IDisposable
{
    private readonly ServiceFixture _f = new();
    private AdmiralService App => _f.App;

    public PackageFileTests() => App.Settings.Packages.Folder = _f.Temp.File("pk");

    public void Dispose() => _f.Dispose();

    private void Upload(string id, string name, byte[] data, string sha256 = "")
    {
        using var up = App.UploadPackage(id, name, "1.0", "", sha256);
        up.Write(data);
        up.Commit();
    }

    [Fact]
    public void UploadVerifyVendorHashAndRemove()
    {
        Upload("Corp.Tool", "setup.msi", Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("data", 1000))));
        var file = Assert.Single(App.Library().Get("Corp.Tool")!.Files);
        Assert.EndsWith("setup.msi", file.Path);
        Assert.True(Assert.Single(App.PackageVerify()).Ok);
        Assert.ThrowsAny<Exception>(() => App.PackageVendorCheck("Corp.Tool", file.Path, new string('0', 64)));      // not the vendor's hash
        App.PackageVendorCheck("Corp.Tool", file.Path, file.Sha256);
        File.AppendAllText(Path.Combine(_f.Temp.File("pk"), file.Path), "x");                                     // changed on disk
        Assert.False(Assert.Single(App.PackageVerify("Corp.Tool")).Ok);
        Assert.Empty(App.PackageRemoveFile("Corp.Tool", file.Path).Files);
        App.PackageRemove("Corp.Tool");
        Assert.Null(App.Library().Get("Corp.Tool"));
    }

    [Fact]
    public void ARefusedUploadLeavesNothing()
    {
        var exc = Assert.ThrowsAny<Exception>(() => Upload("Corp.Tool", "setup.msi", [1, 2, 3], new string('0', 64)));
        Assert.Contains("SHA-256", exc.Message);
        Assert.ThrowsAny<Exception>(() => Upload("bad id", "a.exe", [1]));
        var old = PackageLibrary.MaxUploadBytes;
        PackageLibrary.MaxUploadBytes = 1000;
        try { Assert.ThrowsAny<Exception>(() => Upload("Corp.Tool", "big.msi", new byte[5000])); }
        finally { PackageLibrary.MaxUploadBytes = old; }
        Assert.Null(App.Library().Get("Corp.Tool"));
    }
}

/// <summary>What the Troubleshooting settings show (process-wide diagnostics: run alone).</summary>
[Collection("Diagnostics")]
public sealed class ServiceDiagTests : IDisposable
{
    private readonly DiagFolder _diag = new();
    private readonly ServiceFixture _f = new();

    public void Dispose()
    {
        _f.Dispose();
        _diag.Dispose();
    }

    [Fact]
    public void TheErrorListIsShownAndCleared()
    {
        Log.Logger.LogWarning("a visible problem");
        var r = _f.App.Diagnostics();
        Assert.Contains("a visible problem", (string)r["text"]!);
        Assert.True((int)r["records"]! >= 1);
        _f.App.ClearDiagnostics();
        Assert.Equal(0, (int)_f.App.Diagnostics()["records"]!);
    }

    [Fact]
    public void OnlyADmiralsOwnLogFilesCanBeRead()
    {
        _f.App.ReadLog("admiral.log");
        foreach (var bad in new[] { "passwd", "../admiral.toml", @"..\admiral.toml", "/etc/passwd" })
            Assert.ThrowsAny<Exception>(() => _f.App.ReadLog(bad));
    }

    [Fact]
    public void TheLogPackageIsWritten()
    {
        Log.Logger.LogWarning("something for the package");
        var p = _f.App.BuildLogPackage();
        Assert.True(File.Exists(Path.Combine(p.Folder, "README.txt")));
        Assert.StartsWith("https://github.com/impydy/ADmiral/issues/new", p.IssueUrl);
    }
}
