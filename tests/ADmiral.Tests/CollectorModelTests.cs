using System.Text.Json.Nodes;
using ADmiral.Core;

namespace ADmiral.Tests;

public class CollectorModelTests
{
    [Theory]
    [InlineData("CORP", "anna", true)]
    [InlineData("CORP", "PC1$", false)]
    [InlineData("NT AUTHORITY", "x", false)]
    [InlineData("Window Manager", "DWM-3", false)]
    [InlineData("CORP", "UMFD-0", false)]
    [InlineData("CORP", "SYSTEM", false)]
    [InlineData("", "", false)]
    public void RealUser(string domain, string user, bool expected) => Assert.Equal(expected, CollectorModel.RealUser(domain, user));

    [Fact]
    public void CleanLogonsFiltersDeduplicatesAndSorts()
    {
        var rows = new JsonNode?[]
        {
            new JsonObject { ["time"] = "2026-01-01T08:00:00", ["user"] = "anna ", ["domain"] = "CORP", ["type"] = 2, ["ip"] = "-" },
            new JsonObject { ["time"] = "2026-01-02T08:00:00", ["user"] = "bela", ["domain"] = "CORP", ["type"] = "10", ["ip"] = "10.0.0.5" },
            new JsonObject { ["time"] = "2026-01-01T08:00:00", ["user"] = "ANNA", ["domain"] = "corp", ["type"] = 2 },     // duplicate
            new JsonObject { ["time"] = "2026-01-03T08:00:00", ["user"] = "svc", ["domain"] = "CORP", ["type"] = 5 },       // service logon
            new JsonObject { ["time"] = "", ["user"] = "x", ["domain"] = "CORP", ["type"] = 2 },
            new JsonObject { ["time"] = "2026-01-03T08:00:00", ["user"] = "PC1$", ["domain"] = "CORP", ["type"] = 2 },
            new JsonObject { ["time"] = "2026-01-03T08:00:00", ["user"] = "x", ["domain"] = "CORP", ["type"] = "nope" },
            JsonValue.Create(3), null,
        };
        var clean = CollectorModel.CleanLogons(rows);
        Assert.Equal(2, clean.Count);
        Assert.Equal("bela", (string?)clean[0]["user"]);
        Assert.Equal(10, (int)clean[0]["type"]!);
        Assert.Equal("anna", (string?)clean[1]["user"]);
        Assert.Equal("", (string?)clean[1]["ip"]);
    }

    [Theory]
    [InlineData(@"PC1\admin", "PC1", true)]
    [InlineData(@"pc1\admin", "PC1", true)]
    [InlineData(@".\admin", "PC1", true)]
    [InlineData(@"CORP\anna", "PC1", false)]
    [InlineData("anna", "PC1", false)]
    [InlineData(@"PC1\admin", null, false)]
    public void LocalAccountName(string account, string? computer, bool expected) =>
        Assert.Equal(expected, CollectorModel.IsLocalAccountName(account, computer));

    [Fact]
    public void CleanLogonsDropsLocalAccountsOfTheComputer()
    {
        var rows = new JsonNode?[]
        {
            new JsonObject { ["time"] = "2026-01-01T08:00:00", ["user"] = "anna", ["domain"] = "CORP", ["type"] = 2 },
            new JsonObject { ["time"] = "2026-01-02T08:00:00", ["user"] = "admin", ["domain"] = "pc1", ["type"] = 2 },
            new JsonObject { ["time"] = "2026-01-03T08:00:00", ["user"] = "helyi", ["domain"] = ".", ["type"] = 2 },
        };
        Assert.Equal(["anna"], CollectorModel.CleanLogons(rows, "PC1").Select(l => (string?)l["user"]));
        Assert.Equal(3, CollectorModel.CleanLogons(rows).Count);      // without the computer's name nothing is known to be local
    }

    [Fact]
    public void CleanLogonsIsCapped()
    {
        var rows = Enumerable.Range(0, CollectorModel.MaxLogons + 100).Select(i => (JsonNode?)new JsonObject
        {
            ["time"] = $"2026-01-01T{i / 3600:00}:{i / 60 % 60:00}:{i % 60:00}", ["user"] = "u", ["domain"] = "d", ["type"] = 2,
        });
        var clean = CollectorModel.CleanLogons(rows);
        Assert.Equal(CollectorModel.MaxLogons, clean.Count);
        Assert.Equal("2026-01-01T00:18:19", (string?)clean[0]["time"]);
    }

    [Fact]
    public void CleanLogonsKeepsSessionEventsWithoutALogonType()
    {
        var rows = new JsonNode?[]
        {
            new JsonObject { ["time"] = "2026-01-01T08:00:00Z", ["user"] = "anna", ["domain"] = "CORP", ["type"] = 2 },
            new JsonObject { ["time"] = "2026-01-01T09:00:00Z", ["user"] = "anna", ["domain"] = "CORP", ["event"] = "lock", ["type"] = 7 },
            new JsonObject { ["time"] = "2026-01-01T10:00:00Z", ["user"] = "anna", ["domain"] = "CORP", ["event"] = "Logoff", ["ip"] = "-" },
            new JsonObject { ["time"] = "2026-01-01T10:00:00Z", ["user"] = "anna", ["domain"] = "CORP", ["event"] = "logon", ["type"] = 10 },  // a logon
            new JsonObject { ["time"] = "2026-01-01T11:00:00Z", ["user"] = "anna", ["domain"] = "CORP", ["event"] = "reboot" },               // unknown
            new JsonObject { ["time"] = "2026-01-01T11:00:00Z", ["user"] = "SYSTEM", ["domain"] = "NT AUTHORITY", ["event"] = "logoff" },
            new JsonObject { ["time"] = "2026-01-01T11:00:00Z", ["user"] = "anna", ["domain"] = "CORP", ["event"] = "logon" },              // logon without type
        };
        var clean = CollectorModel.CleanLogons(rows);
        Assert.Equal(["logoff", null, "lock", null], clean.Select(e => (string?)e["event"]));
        Assert.False(clean[0].ContainsKey("type"));                     // older versions drop it instead of counting a logon
        Assert.Equal("", (string?)clean[0]["ip"]);
        Assert.Equal(10, (int)clean[1]["type"]!);
        Assert.False(clean[2].ContainsKey("type"));
        Assert.True(CollectorModel.IsLogon(clean[1]));
        Assert.False(CollectorModel.IsLogon(clean[0]));
    }

    [Fact]
    public void CleanLogonsMergesTheCopiesOfOneSessionEvent()
    {
        static JsonObject E(string t, string ev, string user = "anna") => new() { ["time"] = t, ["user"] = user, ["domain"] = "CORP", ["event"] = ev };
        var rows = new JsonNode?[]
        {
            E("2026-01-01T17:00:00.1000000Z", "logoff"),     // 4647
            E("2026-01-01T17:00:00.2000000Z", "logoff"),     // 4634 (one per token)
            E("2026-01-01T17:00:01.3000000Z", "logoff"),     // LocalSessionManager 23
            E("2026-01-01T17:00:02.0000000Z", "lock"),       // another kind: kept
            E("2026-01-01T17:00:02.0000000Z", "logoff", "bela"),
            E("2026-01-01T17:05:00.0000000Z", "logoff"),     // a later logoff: kept
        };
        var clean = CollectorModel.CleanLogons(rows);
        Assert.Equal(["17:05:00 logoff anna", "17:00:02 lock anna", "17:00:02 logoff bela", "17:00:01 logoff anna"],
                     clean.Select(e => $"{((string)e["time"]!)[11..19]} {e["event"]} {e["user"]}"));
        Assert.Equal(clean.Select(e => e.ToJsonString()), CollectorModel.CleanLogons(clean).Select(e => e.ToJsonString()));   // stable when merged again
    }

    [Fact]
    public void LocalDomainsCoverNetbiosDnsAndMicrosoftAccounts()
    {
        var d = CollectorModel.LocalDomains(["WORKSTATION-LONGNAME-01", "pc2.corp.local"],
                                            CollectorModel.LocalAccountDomains([new JsonObject { ["type"] = "local", ["domain"] = "REALNAME" },
                                                                                new JsonObject { ["type"] = "domain", ["domain"] = "CORP" }]));
        Assert.Contains("workstation-lon", d);           // the 15-character NetBIOS name
        Assert.Contains("PC2", d);
        Assert.Contains("REALNAME", d);
        Assert.Contains("microsoftaccount", d);
        Assert.Contains(".", d);
        Assert.DoesNotContain("CORP", d);                // a profile of a domain user is not a local domain
        Assert.True(CollectorModel.IsLocalLogon(new JsonObject { ["domain"] = " realname " }, d));
        Assert.False(CollectorModel.IsLocalLogon(new JsonObject { ["domain"] = "CORP" }, d));
    }
}
