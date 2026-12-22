using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using ADmiral.Core;

namespace ADmiral.Tests;

/// <summary>The USB sticks: their identity, the history built from the inventories, the watched ones.</summary>
public class UsbTests
{
    private const string Stick = @"USB\VID_0781&PID_5581\4C530001230101117284";

    private static JsonObject Dev(string id, string? arrival = null, string? removal = null, string? first = null, bool connected = false) =>
        new() { ["id"] = id, ["name"] = "SanDisk Ultra USB Device", ["label"] = "BACKUP", ["connected"] = connected, ["first_install"] = first, ["last_arrival"] = arrival, ["last_removal"] = removal };

    private static JsonObject Inv(params JsonObject[] devices) => new() { ["os_caption"] = "Windows 11", ["usb_devices"] = new JsonArray([.. devices]), ["usb_events"] = new JsonArray() };

    private static JsonObject Watch(string device, string lent = "") => new() { ["device"] = device, ["name"] = "Kék pendrive", ["holder"] = "Anna", ["lent_at"] = lent };

    [Fact]
    public void IdentityOfADevice()
    {
        var id = Usb.Parse(Stick.ToLowerInvariant())!;
        Assert.Equal(new UsbId("0781", "5581", "4C530001230101117284"), id);
        Assert.True(id.Unique);
        Assert.False(id.Weak);
        Assert.False(Usb.Parse(@"USB\VID_048D&PID_1234\6&2A7F4C1&0&2")!.Unique);             // made up by Windows
        Assert.True(Usb.Parse(@"USB\VID_048D&PID_1234\0123456789ABCDEF")!.Weak);
        foreach (var bad in new[] { null, "", "x", @"PCI\VEN_8086", @"USB\VID_0781&PID_5581\", @"USB\VID_0781&PID_5581\a\b", "USB\\VID_0781&PID_5581\\a\nb" }) Assert.Null(Usb.Parse(bad));
        Assert.Equal(id.Serial, Usb.ParseTyped(@"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001230101117284&0")!.Serial);
        Assert.Equal(new UsbId("", "", "ABC123"), Usb.ParseTyped(" abc123 "));
        Assert.Null(Usb.ParseTyped("  "));
        Assert.Null(Usb.ParseTyped("a\nb"));
    }

    [Fact]
    public void HistoryIsKeptAndAWatchedStickIsReported()
    {
        using var f = new ServiceFixture();
        var (app, store) = (f.App, f.App.Store);
        string a = f.Guid("LT-001"), b = f.Guid("LT-002");
        store.RecordInventory(a, Inv(Dev(Stick, "2026-12-01T08:00:00Z", "2026-12-01T09:00:00Z", "2026-11-01T08:00:00Z")));
        var no = app.UsbWatchAdd(Watch(Stick, "2026-12-05"));                        // found before it was watched
        Assert.Equal(1, app.UsbWatches().Single()["computers"]);
        Assert.Null(app.UsbWatches().Single()["alert"]);

        store.RecordInventory(b, Inv(Dev(Stick, "2026-12-10T08:00:00Z", connected: true)));
        Assert.Equal("LT-002", app.UsbWatches().Single()["alert"]);
        Assert.Contains(store.Activity(), x => (string?)x["action"] == "usb" && ((string)x["detail"]!).Contains("LT-002"));
        var h = app.UsbHistory(no);
        var comps = (List<Dictionary<string, object?>>)h["computers"]!;
        Assert.Equal(["LT-002", "LT-001"], comps.Select(c => (string)c["computer"]!));
        Assert.Equal([true, false], comps.Select(c => (bool)c["after"]!));           // after / before it was lent
        app.UsbWatchSeen(no);
        store.RecordInventory(b, Inv(Dev(Stick, "2026-12-10T08:00:20Z", connected: true)));      // the same occasion
        Assert.Null(app.UsbWatches().Single()["alert"]);
        Assert.Single(((List<Dictionary<string, object?>>)app.UsbHistory(no)["events"]!), e => (string)e["computer"]! == "LT-002");
        store.RecordInventory(b, Inv(Dev(Stick, "2026-12-11T08:00:00Z")));                       // plugged in again
        Assert.Equal("LT-002", app.UsbWatches().Single()["alert"]);

        store.RecordInventory(a, Inv());                                              // Windows forgot it: ADmiral does not
        store.RecordInventory(a, new JsonObject { ["os_caption"] = "Windows 11" });   // the section failed
        Assert.Equal(2, app.UsbWatches().Single()["computers"]);
        store.UpsertFromAd([.. new DemoDirectory().FetchComputers().Where(c => (string)c["guid"]! != a)]);
        Assert.Equal(2, app.UsbWatches().Single()["computers"]);                      // the computer left AD: the trace stays
    }

    [Fact]
    public void WatchingChecksTheDevice()
    {
        using var f = new ServiceFixture();
        var app = f.App;
        Assert.Throws<ArgumentException>(() => app.UsbWatchAdd(Watch("")));
        Assert.Throws<ArgumentException>(() => app.UsbWatchAdd(Watch(@"USB\VID_048D&PID_1234\6&2A7F4C1&0&2")));
        Assert.Throws<ArgumentException>(() => app.UsbWatchAdd(Watch(Stick, "tegnap")));
        app.Store.RecordInventory(f.Guid("LT-001"), Inv(Dev(Stick, "2026-12-01T08:00:00Z")));
        var no = app.UsbWatchAdd(Watch("4c530001230101117284"));                      // only the serial number, any case
        Assert.Equal(1, app.UsbWatches().Single()["computers"]);
        Assert.Throws<ArgumentException>(() => app.UsbWatchAdd(Watch(Stick)));        // the same one
        Assert.Contains(app.UsbDevices(), d => (string)d["serial"]! == "4C530001230101117284" && (long)d["watched"]! == 1);
        app.UsbWatchUpdate(no, new JsonObject { ["name"] = "Másik", ["holder"] = "Béla" });
        Assert.Equal("Béla", app.UsbWatches().Single()["holder"]);
        app.UsbWatchDelete(no);
        Assert.Empty(app.UsbWatches());
        Assert.Throws<NotFound>(() => app.UsbHistory(no));
        Assert.Equal("4C530001230101117284", app.UsbLocal().Single()["serial"]);
    }

    [Fact]
    public void HostileDataIsIgnored()
    {
        using var f = new ServiceFixture();
        var g = f.Guid("LT-001");
        f.App.Store.RecordInventory(g, new JsonObject
        {
            ["usb_devices"] = new JsonArray("x", 5, null, new JsonObject { ["id"] = 5 }, new JsonObject { ["id"] = "PCI\\X\\Y" },
                new JsonObject { ["id"] = Stick, ["name"] = new JsonArray(), ["label"] = "a\u001bb" + new string('x', 5000), ["last_arrival"] = "2999-01-01T00:00:00Z", ["first_install"] = "1601-01-01T00:00:00Z", ["size_gb"] = "x" }),
            ["usb_events"] = new JsonObject { ["id"] = Stick, ["time"] = "never" },
        });
        var d = f.App.Store.UsbOfComputer(g).Single();
        Assert.Null(d["last_arrival"]);
        Assert.Null(d["first_install"]);
        Assert.Equal(200, ((string)d["label"]!).Length);
        Assert.DoesNotContain('\u001b', (string)d["label"]!);
        f.App.Store.RecordInventory(g, new JsonObject { ["usb_devices"] = "x", ["usb_events"] = 5 });
        f.App.Store.RecordInventory(g, new JsonObject { ["usb_devices"] = new JsonArray([.. Enumerable.Range(0, 3000).Select(i => (JsonNode)Dev($@"USB\VID_0001&PID_0002\SERIAL{i:D8}"))]) });
        Assert.True(f.App.Store.UsbOfComputer(g).Count <= Usb.MaxDevices + 1);
    }

    private const string Registry = """"
function Key($n, $v) { $o = [pscustomobject]@{ PSChildName = $n; PSPath = $n; v = $v }; $o | Add-Member ScriptMethod GetValue { param($k) $this.v[$k] } -PassThru }
function Get-ChildItem { param($LiteralPath)
  switch -Wildcard ($LiteralPath) {
    '*\Enum\USB' { Key 'VID_0781&PID_5581' @{}; Key 'VID_048D&PID_1234' @{}; Key 'VID_046D&PID_C31C' @{}; Key 'VID_1111&PID_2222' @{}; Key 'VID_1111&PID_2222&MI_01' @{} }
    'VID_0781&PID_5581' { Key '4C530001230101117284' @{ Service = 'USBSTOR' } }
    'VID_048D&PID_1234' { Key '6&2A7F4C1&0&2' @{ Service = 'USBSTOR'; ParentIdPrefix = '7&11AA22&0' } }
    'VID_046D&PID_C31C' { Key '5&1&0&1' @{ Service = 'HidUsb' } }
    'VID_1111&PID_2222' { Key 'COMPOSITE99' @{ Service = 'usbccgp'; ParentIdPrefix = '6&abc&0' } }
    'VID_1111&PID_2222&MI_01' { Key '6&abc&0&0001' @{ Service = 'UASPStor' } }
    '*\Enum\USBSTOR' { Key 'Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00' @{}; Key 'CdRom&Ven_X' @{}; Key 'Disk&Ven_Generic&Prod_Flash' @{} }
    'Disk&Ven_SanDisk*' { Key '4C530001230101117284&0' @{ FriendlyName = 'SanDisk Ultra USB Device' } }
    'Disk&Ven_Generic*' { Key '7&11AA22&0&0' @{ FriendlyName = 'Generic Flash Disk USB Device' } }
    '*Windows Portable Devices\Devices' { Key 'SWD#WPDBUSENUM#_??_USBSTOR#DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00#4C530001230101117284&0#{53F56307}' @{ FriendlyName = 'BACKUP' } } } }
function Get-CimInstance { param($ClassName, $Filter) if ($Filter -ne "PNPDeviceID LIKE 'USB\\VID%'") { throw $Filter }; [pscustomobject]@{ PNPDeviceID = 'USB\VID_0781&PID_5581\4C530001230101117284' } }
function Get-PnpDeviceProperty { param($InstanceId, $KeyName)
  if ($InstanceId -notlike '*0781*') { throw 'no such device' }
  [pscustomobject]@{ KeyName = 'DEVPKEY_Device_FirstInstallDate'; Data = [datetime]::new(2026, 11, 1, 8, 0, 0, [DateTimeKind]::Utc) }
  [pscustomobject]@{ KeyName = 'DEVPKEY_Device_LastArrivalDate'; Data = [datetime]::new(2026, 12, 1, 8, 0, 0, [DateTimeKind]::Utc) }
  [pscustomobject]@{ KeyName = 'DEVPKEY_Device_LastRemovalDate'; Data = $null } }
function Get-WinEvent { param($LogName, $FilterXPath, $MaxEvents)
  function Ev($cap, $parent, $h) { $x = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='Capacity'>$cap</Data><Data Name='Manufacturer'>SanDisk </Data><Data Name='Model'>Ultra</Data><Data Name='ParentId'>$parent</Data></EventData></Event>"
    $o = [pscustomobject]@{ TimeCreated = [datetime]::new(2026, 12, 1, $h, 0, 0, [DateTimeKind]::Utc); x = $x }; $o | Add-Member ScriptMethod ToXml { $this.x } -PassThru }
  Ev 0 'USB\VID_0781&amp;PID_5581\4C530001230101117284' 9
  Ev 61530439680 'USB\VID_0781&amp;PID_5581\4C530001230101117284' 8
  Ev 1000 'PCI\VEN_8086' 7 }
"""";

    [PwshFact]
    public void ScriptReadsTheRegistryAndTheEventLog()
    {
        var (code, _, err, raw) = Pwsh.Run(Registry + "\n" + Collector.Script("usb"));
        Assert.True(code == 0, err);
        var r = Collector.DecodeOutput(raw);
        var d = ((JsonArray)r["usb_devices"]!).Select(x => (JsonObject)x!).ToList();
        Assert.Equal([Stick, @"USB\VID_048D&PID_1234\6&2A7F4C1&0&2", @"USB\VID_1111&PID_2222\COMPOSITE99"], d.Select(x => (string)x["id"]!));   // no keyboard; the composite device's own serial
        Assert.Equal(["SanDisk Ultra USB Device", "Generic Flash Disk USB Device", ""], d.Select(x => (string)x["name"]!));
        Assert.Equal("BACKUP", (string)d[0]["label"]!);
        Assert.Equal([true, false, false], d.Select(x => (bool)x["connected"]!));
        Assert.StartsWith("2026-12-01T08:00:00", (string)d[0]["last_arrival"]!);
        Assert.Null(d[0]["last_removal"]);
        var e = ((JsonArray)r["usb_events"]!).Select(x => (JsonObject)x!).ToList();
        Assert.Equal(["out", "in"], e.Select(x => (string)x["event"]!));
        Assert.Equal((Stick, "SanDisk Ultra", 57.3), ((string)e[1]["id"]!, (string)e[1]["name"]!, (double)e[1]["size_gb"]!));
    }

    /// <summary>The connected stick is read through the real loader (the script is its driver).</summary>
    [PwshFact]
    public void ConnectedStickIsReadThroughTheLoader()
    {
        using var f = new ServiceFixture();
        f.App.LocalPowerShell = new WithMocks();
        Assert.Equal("4C530001230101117284", f.App.UsbLocal().Single()["serial"]);
    }

    private sealed class WithMocks : IPowerShellRunner
    {
        public PowerShellResult Run(string stdin, TimeSpan timeout, long maxOutputBytes)
        {
            var o = (JsonObject)JsonNode.Parse(Convert.FromBase64String(stdin))!;
            o["driver"] = Registry + "\n" + (string)o["driver"]!;
            return new PowerShellProcessRunner(Pwsh.Exe!, Collector.LoaderArguments()).Run(Convert.ToBase64String(Encoding.UTF8.GetBytes(o.ToJsonString())), timeout, maxOutputBytes);
        }
    }

    // ------------------------------------------------------------------ SMB: no ticket, no connection
    [Fact]
    public void SmbNeedsAKerberosTicketUnlessTheFallbackIsOn()
    {
        var creds = new SmbCreds("svc", "pw", "CORP", "CORP.LOCAL");
        var asked = new List<(string Spn, string? User, string? Domain)>();
        void Ok(string spn, NetworkCredential? c) => asked.Add((spn, c?.UserName, c?.Domain));
        static void No(string spn, NetworkCredential? c) => throw new System.Security.Authentication.AuthenticationException("TargetUnknown");
        Kerberos.RequireSmbTicket("PC1.corp.local", creds, Ok);
        Kerberos.RequireSmbTicket("pc1", creds with { Password = "" }, Ok);                    // the current Windows logon
        Assert.Equal([("cifs/pc1.corp.local", "svc", "CORP.LOCAL"), ("cifs/pc1", null, null)], asked);
        var e = Assert.Throws<KerberosError>(() => Kerberos.RequireSmbTicket("pc1.corp.local", creds, No));
        Assert.Contains("cifs/pc1.corp.local", e.Message);
        Assert.Throws<KerberosError>(() => Kerberos.RequireSmbTicket("10.0.0.5", creds, Ok));
        Kerberos.RequireSmbTicket("10.0.0.5", creds with { NtlmFallback = true }, No);         // allowed by the administrator
        Assert.Equal(2, asked.Count);
    }

    [Fact]
    public void SmbTicketRequestFailsWithoutADomain() =>
        Assert.Throws<KerberosError>(() => Kerberos.RequireSmbTicket("nobody.invalid", new SmbCreds("svc", "pw", "X", "X.INVALID")));

    // ------------------------------------------------------------------ one bad logon file does not stop the others
    [Theory]
    [InlineData("""{"computer":"PC2","computer":"PC2"}""")]
    [InlineData("""{"computer":"\ud800"}""")]
    [InlineData("""{"computer":"PC1","time":"2026-12-01T08:00:00Z","user":"\ud800","domain":"CONTOSO","type":2}""")]
    public void BadLogonFileIsSkipped(string bad)
    {
        Assert.Throws<FormatException>(() => Logins.ParseEntry(Encoding.UTF8.GetBytes(bad)));
        using var tmp = new CoreTemp();
        using var store = InboxFixture.NewStore();
        var dir = Directory.CreateDirectory(tmp.File("logins")).FullName;
        File.WriteAllText(Path.Combine(dir, "AA_20261201080000_5_bbbbbbbb.log"), bad);
        File.WriteAllText(Path.Combine(dir, "PC1_20261201080000_5_aaaaaaaa.log"), """{"computer":"PC1","time":"2026-12-01T08:00:00Z","user":"anna","domain":"CONTOSO","type":2,"ip":""}""");
        var settings = new Settings { Logins = { Enabled = true, Path = dir } };
        var r = Logins.ImportFolder(store, settings, new FakeOwner("S-1-5-21-1-2-3-1105", "CORP\\PC1$"));
        Assert.Equal((1, 1), (r.Imported, r.Failed));
        r = Logins.ImportFolder(store, settings, new FakeOwner("S-1-5-21-1-2-3-1105", "CORP\\PC1$"));
        Assert.Equal((0, 0), (r.Imported, r.Failed));                                         // not read again
    }

    [Theory]
    [InlineData("""{"apps":[{"name":"a","name":"b"}]}""")]
    [InlineData("""{"apps":[{"name":"\ud800"}]}""")]
    public void BadInventoryFileIsAFormatError(string data) =>
        Assert.Throws<FormatException>(() => Offline.ParseFile(Encoding.UTF8.GetBytes(new JsonObject
        {
            ["host"] = "PC1", ["collected_at"] = "2026-12-01T08:00:00Z", ["data"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(data)),
        }.ToJsonString())));

    // ------------------------------------------------------------------ users from several OUs
    [Fact]
    public void UsersAreReadFromTheChosenOus()
    {
        using var f = new ServiceFixture();
        var app = f.App;
        var all = f.Directory.FetchOuUsers();
        var ous = all.Select(u => DnUtil.ParentDn((string)u["dn"]!)).Distinct().ToList();
        Assert.Equal(all.Count, app.SyncAdUsers()["total"]);
        var one = new AdScope(ous[0], false);
        var n = all.Count(u => one.Contains((string)u["dn"]!));
        Assert.Equal(n, app.SyncAdUsers(scopes: [one, new AdScope(ous[0], true)])["total"]);   // overlapping: once
        app.Settings.Ldap.UserScopeOus = [$"OU=Nobody,{Demo.Domain}"];
        Assert.Equal(0, app.SyncAdUsers(scopes: [one])["total"]);                              // nothing outside the settings' scope
        var r = app.SyncAdUsers();
        Assert.Equal((0, all.Count), (r["total"], r["removed"]));
        Assert.DoesNotContain(app.Store.AdUsers().Values, u => Db.Truthy(u["imported"]));
        app.Settings.Ldap.UserScopeOus = [];
        app.Settings.Ldap.UserScopeTrees = [ous[0]];
        Assert.Equal(all.Count(u => DnUtil.IsUnder((string)u["dn"]!, ous[0])), app.SyncAdUsers()["total"]);
    }
}
