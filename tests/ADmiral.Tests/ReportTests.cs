using System.IO.Compression;
using System.Net.Mail;
using ADmiral.Core;

namespace ADmiral.Tests;

/// <summary>Scheduled e-mail reports: content, files, timing, the claim and the mail settings' checks.</summary>
public sealed class ReportTests : IDisposable
{
    private static readonly DateTimeOffset Monday7 = Schedules.ToUtc(new DateTime(2026, 12, 21, 7, 0, 0));
    private readonly ServiceFixture _f = new(settings: new Settings
    {
        Mode = "demo", DbPath = ":memory:", Language = "en",
        Mail = new MailSettings { Host = "smtp.contoso.local", From = "admiral@contoso.local", User = "admiral", Password = "pw" },
    });
    private readonly List<(MailSettings Server, string To, string Subject, string Body, string? File, byte[]? Bytes)> _sent = [];

    private AdmiralService App => _f.App;

    public ReportTests()
    {
        App.MailSender = (server, msg) =>
        {
            byte[]? bytes = null;
            if (msg.Attachments.Count > 0)
            {
                using var ms = new MemoryStream();
                msg.Attachments[0].ContentStream.CopyTo(ms);
                bytes = ms.ToArray();
            }
            _sent.Add((server, string.Join(",", msg.To.Select(a => a.Address)), msg.Subject, msg.Body, msg.Attachments.FirstOrDefault()?.Name, bytes));
        };
    }

    public void Dispose() => _f.Dispose();

    private static ReportSchedule Weekly(string report = "computers", string format = "xlsx") => new()
    {
        Name = "Weekly inventory", Report = report, Format = format, Recipients = ["it@contoso.local", "boss@contoso.local"], Repeat = "weekly", Days = 1, StartTime = new TimeOnly(7, 0),
    };

    [Theory]
    [InlineData("computers")]
    [InlineData("hardware")]
    [InlineData("software")]
    [InlineData("vulns")]
    [InlineData("deployments")]
    public void EveryReportHasAHeaderAndRowsOfTheSameWidth(string kind)
    {
        var t = App.BuildReport(kind);
        Assert.NotEmpty(t.Title);
        Assert.NotEmpty(t.Header);
        Assert.All(t.Rows, r => Assert.Equal(t.Header.Count, r.Count));
        if (kind is "computers" or "hardware") Assert.Equal(App.Store.Computers(App.Settings.StaleDays).Count, t.Rows.Count);
        var (bytes, name, _) = Reports.File(t, "xlsx", Monday7);
        Assert.EndsWith(".xlsx", name, StringComparison.Ordinal);
        using var zip = new ZipArchive(new MemoryStream(bytes));                 // a real workbook
        Assert.Contains(zip.Entries, e => e.FullName == "xl/worksheets/sheet1.xml");
    }

    [Fact]
    public void AnUnknownReportIsRefused() => Assert.Throws<ArgumentException>(() => App.BuildReport("passwords"));

    [Fact]
    public void APdfNeedsTheWindowProgramsRenderer()
    {
        var before = Reports.PdfRenderer;
        try
        {
            Reports.PdfRenderer = null;
            Assert.Throws<InvalidOperationException>(() => Reports.File(App.BuildReport("software"), "pdf", Monday7));
            Assert.Throws<ArgumentException>(() => App.SaveReportSchedule(Weekly(format: "pdf")));
            Reports.PdfRenderer = (title, sub, header, rows) => [0x25, 0x50, 0x44, 0x46];
            Assert.EndsWith(".pdf", Reports.File(App.BuildReport("software"), "pdf", Monday7).FileName, StringComparison.Ordinal);
        }
        finally
        {
            Reports.PdfRenderer = before;
        }
    }

    [Theory]
    [InlineData("it@contoso.local", true)]
    [InlineData("Boss <boss@contoso.local>", false)]                       // only plain addresses: no display names to smuggle text in
    [InlineData("a@b.hu\r\nBcc: evil@x.com", false)]                       // no header injection
    [InlineData("nobody", false)]
    [InlineData("", false)]
    public void AddressesAreChecked(string address, bool ok) => Assert.Equal(ok, Reports.ValidAddress(address));

    [Fact]
    public void RecipientsAreParsedAndChecked()
    {
        Assert.Equal(["a@x.hu", "b@x.hu"], Reports.ParseRecipients("a@x.hu; b@x.hu,\nA@x.hu"));
        Assert.Throws<ArgumentException>(() => Reports.ParseRecipients("a@x.hu, nobody"));
        Assert.Throws<ArgumentException>(() => App.SaveReportSchedule(Weekly() with { Recipients = [] }));
        Assert.Throws<ArgumentException>(() => App.SaveReportSchedule(Weekly() with { Recipients = [.. Enumerable.Range(0, 21).Select(i => $"u{i}@x.hu")] }));
        Assert.Throws<ArgumentException>(() => App.SaveReportSchedule(Weekly() with { Days = 0 }));
        Assert.Throws<ArgumentException>(() => App.SaveReportSchedule(Weekly() with { Report = "secrets" }));
        Assert.Throws<ArgumentException>(() => App.SaveReportSchedule(Weekly() with { Name = "x\r\nBcc: evil@example.com" }));   // the name goes into the subject
    }

    [Fact]
    public void AReportIsSentOnceWhenDueAndThenWaitsForItsNextTime()
    {
        App.ReportClock = () => Monday7.AddDays(-1);                              // Sunday
        var s = App.SaveReportSchedule(Weekly());
        Assert.Equal(Monday7, s.NextRun);

        Assert.Empty(App.RunDueReports(Monday7.AddMinutes(-1)));
        Assert.Equal([s.Id], App.RunDueReports(Monday7.AddMinutes(5)));
        Assert.Empty(App.RunDueReports(Monday7.AddMinutes(6)));                   // claimed: not twice
        var mail = Assert.Single(_sent);
        Assert.Equal("it@contoso.local,boss@contoso.local", mail.To);
        Assert.Contains("Weekly inventory", mail.Subject);
        Assert.Contains("07:00", mail.Body);                                       // when it goes out (in the log language)
        Assert.Matches(@"^ADmiral-[A-Za-z0-9-]+-2026-12-2\d\.xlsx$", mail.File);       // plain ASCII, whatever the language
        Assert.Equal("admiral", mail.Server.User);
        var after = App.Store.ReportSchedule(s.Id)!;
        Assert.Null(after.LastError);
        Assert.Equal(Monday7.AddDays(7), after.NextRun);

        // another ADmiral on the same data (the background service) does not send it again
        Assert.False(App.Store.ClaimReport(s.Id, Monday7, Monday7.AddDays(7), Monday7));
    }

    [Fact]
    public void AReportTooLateIsSkippedAndAFailureIsRecorded()
    {
        App.ReportClock = () => Monday7.AddDays(-1);
        var s = App.SaveReportSchedule(Weekly());
        Assert.Empty(App.RunDueReports(Monday7.AddHours(13)));                    // more than 12 hours late
        Assert.Empty(_sent);
        var skipped = App.Store.ReportSchedule(s.Id)!;
        Assert.Contains("2026-12-21 07:00", skipped.LastError);                    // the missed time
        Assert.Equal(Monday7.AddDays(7), skipped.NextRun);

        App.MailSender = (_, _) => throw new SmtpException("5.7.1 relaying denied");
        Assert.Equal([s.Id], App.RunDueReports(Monday7.AddDays(7).AddMinutes(1)));
        Assert.Contains("relaying denied", App.Store.ReportSchedule(s.Id)!.LastError);
        Assert.Equal(Monday7.AddDays(14), App.Store.ReportSchedule(s.Id)!.NextRun);   // tried once, then the next week
    }

    [Fact]
    public void SendNowKeepsTheScheduleAndDisableOrDeleteStopsIt()
    {
        App.ReportClock = () => Monday7.AddDays(-1);
        var s = App.SaveReportSchedule(Weekly("hardware"));
        Assert.Null(App.SendReportNow(s.Id));
        Assert.Single(_sent);
        Assert.Equal(Monday7, App.Store.ReportSchedule(s.Id)!.NextRun);

        var off = App.SetReportEnabled(s.Id, false);
        Assert.Null(off.NextRun);
        Assert.Empty(App.RunDueReports(Monday7.AddMinutes(1)));
        App.DeleteReportSchedule(s.Id);
        Assert.Empty(App.ReportScheduleList());
        Assert.Throws<ArgumentException>(() => App.SendReportNow(s.Id));
    }

    [Fact]
    public void TheTestMailReportsWhatHappened()
    {
        Assert.True((bool)App.TestMail("it@contoso.local")["ok"]!);
        Assert.Equal("it@contoso.local", Assert.Single(_sent).To);
        Assert.False((bool)App.TestMail("not an address")["ok"]!);
        App.MailSender = (_, _) => throw new SmtpException("Authentication failed");
        Assert.Contains("Authentication failed", (string)App.TestMail("it@contoso.local")["message"]!);
    }

    [Fact]
    public void WithoutAMailServerNothingIsSent()
    {
        using var f = new ServiceFixture();
        Assert.False((bool)f.App.TestMail("it@contoso.local")["ok"]!);
        f.App.ReportClock = () => Monday7.AddDays(-1);
        var s = f.App.SaveReportSchedule(Weekly());
        Assert.NotNull(f.App.SendReportNow(s.Id));
    }

    [Fact]
    public void TheMailPasswordNeverTravelsInClearText()
    {
        var bad = new Settings { Mode = "demo", Mail = new MailSettings { Host = "smtp.x", From = "a@x.hu", Security = "none", User = "admiral" } };
        Assert.Contains("clear text", Assert.ThrowsAny<Exception>(() => Config.ValidateSettings(bad, requireLdap: false)).Message);
        var relay = new Settings { Mode = "demo", Mail = new MailSettings { Host = "smtp.x", From = "a@x.hu", Security = "none" } };
        Config.ValidateSettings(relay, requireLdap: false);                       // a relay without an account is allowed
        Assert.ThrowsAny<Exception>(() => Config.ValidateSettings(new Settings { Mode = "demo", Mail = new MailSettings { Host = "smtp.x", From = "nobody" } }, requireLdap: false));
        Assert.Contains("mail", Config.SecretFields.Keys);
        Assert.Contains("host", AdmiralService.PasswordBinding["mail"]);           // a changed server never gets the old password
    }
}
