using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Row = System.Collections.Generic.Dictionary<string, object?>;

namespace ADmiral.Core;

/// <summary>The identity of a USB storage device: vendor and product id, and the serial number its maker gave it. Windows
/// remembers it for every stick that was ever plugged in (<c>USB\VID_0781&amp;PID_5581\4C530001230101117284</c>).</summary>
public sealed record UsbId(string Vid, string Pid, string Serial)
{
    /// <summary>The device brings its own serial number. Without one Windows makes an id up (its second character is
    /// "&amp;"), which differs per computer and USB port, so it says nothing about which stick it was.</summary>
    public bool Unique => Serial.Length > 0 && !(Serial.Length > 1 && Serial[1] == '&');

    /// <summary>A serial that cheap sticks share (0123456789ABCDEF, 000000...): a match is no proof.</summary>
    public bool Weak => Unique && (Serial.Length < 8 || Serial.Distinct().Count() <= 2
        || "0123456789ABCDEF0123456789".Contains(Serial, StringComparison.Ordinal) || "12345678901234567890".Contains(Serial, StringComparison.Ordinal));
}

/// <summary>What the "usb" inventory section says about the USB storage devices of a computer (untrusted input).</summary>
public static partial class Usb
{
    public const int MaxDevices = 500, MaxEvents = 1000, MaxText = 200;

    /// <summary>The event log and Windows' device properties give the same plugging-in a few seconds apart.</summary>
    public static readonly TimeSpan SameEvent = TimeSpan.FromMinutes(1);

    [GeneratedRegex(@"\AUSB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(?:&[^\\]*)?\\([^\\\p{C}]{1,200})\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Instance();

    [GeneratedRegex(@"\AUSBSTOR\\[^\\]+\\([^\\\p{C}]{1,200}?)(?:&\d+)?\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StorInstance();

    /// <summary>A Windows device instance id; null for anything that is not a USB device.</summary>
    public static UsbId? Parse(string? instanceId) => Instance().Match((instanceId ?? "").Trim()) is { Success: true } m
        ? new UsbId(m.Groups[1].Value.ToUpperInvariant(), m.Groups[2].Value.ToUpperInvariant(), m.Groups[3].Value.Trim().ToUpperInvariant()) : null;

    /// <summary>What a person types or pastes: an instance id (USB\... or USBSTOR\...) or the bare serial number, which
    /// then counts for any maker. Null when it is none of them.</summary>
    public static UsbId? ParseTyped(string? text)
    {
        var s = (text ?? "").Trim();
        if (Parse(s) is { } id) return id;
        if (StorInstance().Match(s) is { Success: true } m) s = m.Groups[1].Value;
        return s.Length is 0 or > MaxText || s.Contains('\\') || s.Any(char.IsControl) ? null : new UsbId("", "", s.ToUpperInvariant());
    }

    internal static string Text(JsonNode? n)
    {
        if (n is not JsonValue v || v.GetValueKind() != System.Text.Json.JsonValueKind.String) return "";
        var s = string.Concat(v.GetValue<string>().Where(c => !char.IsControl(c))).Trim();
        return s.Length > MaxText ? s[..MaxText] : s;
    }

    /// <summary>A time a computer reported, in the database's format; null when missing or impossible.</summary>
    internal static string? Time(JsonNode? n) =>
        Db.ParseIso(Text(n)) is { } t && t.Year >= 2000 && t <= DateTimeOffset.UtcNow.AddDays(1) ? Db.FormatUtc(t) : null;

    internal static double? Size(JsonNode? n) => Collector.Number(n) is { } d && d > 0 && d < 1e6 ? d : null;

    internal static IEnumerable<JsonObject> Rows(JsonNode? n, int max) =>
        (n is JsonArray a ? a.OfType<JsonObject>() : n is JsonObject o ? [o] : []).Take(max);
}

public sealed partial class Store
{
    private const string WatchMatch = "w.serial = d.serial AND (w.vid = '' OR (w.vid = d.vid AND w.pid = d.pid))";

    /// <summary>Add what a collection found to the USB history of a computer. Nothing is dropped when Windows forgets a
    /// device later. A watched device that is new there, or was plugged in again, is marked and goes into the log.</summary>
    private void RecordUsb(string guid, JsonObject inventory)
    {
        if (!inventory.ContainsKey("usb_devices") && !inventory.ContainsKey("usb_events")) return;     // the section failed
        var now = Db.UtcNow();
        var computer = Query("SELECT name FROM computers WHERE guid = ?", guid).Select(r => r["name"] as string).FirstOrDefault();
        if (computer is null) return;
        if (inventory.ContainsKey("usb_devices")) Execute("UPDATE usb_device SET connected = 0 WHERE guid = ?", guid);
        var hits = new HashSet<UsbId>();
        var events = new List<(UsbId Id, string Time, string Event)>();

        void Put(UsbId id, string name, string label, double? size, string? first, string? arrival, string? removal, bool connected)
        {
            var old = Query("SELECT last_arrival FROM usb_device WHERE guid = ? AND vid = ? AND pid = ? AND serial = ?", guid, id.Vid, id.Pid, id.Serial);
            if (old.Count == 0 || (arrival is not null && Later(arrival, old[0]["last_arrival"] as string))) hits.Add(id);
            Execute("""
                INSERT INTO usb_device (guid, vid, pid, serial, computer, name, label, size_gb, first_install, last_arrival, last_removal, connected, first_found, last_found)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (guid, vid, pid, serial) DO UPDATE SET computer = excluded.computer,
                    name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE name END,
                    label = CASE WHEN excluded.label <> '' THEN excluded.label ELSE label END,
                    size_gb = COALESCE(excluded.size_gb, size_gb),
                    first_install = MIN(COALESCE(first_install, excluded.first_install), COALESCE(excluded.first_install, first_install)),
                    last_arrival = MAX(COALESCE(last_arrival, excluded.last_arrival), COALESCE(excluded.last_arrival, last_arrival)),
                    last_removal = MAX(COALESCE(last_removal, excluded.last_removal), COALESCE(excluded.last_removal, last_removal)),
                    connected = MAX(connected, excluded.connected), last_found = excluded.last_found
                """, guid, id.Vid, id.Pid, id.Serial, computer, name, label, size, first, arrival, removal, connected ? 1 : 0, now, now);
        }

        foreach (var e in Usb.Rows(inventory["usb_events"], Usb.MaxEvents))
        {
            if (Usb.Parse(Usb.Text(e["id"])) is not { } id || Usb.Time(e["time"]) is not { } time) continue;
            var kind = Usb.Text(e["event"]) == "out" ? "out" : "in";
            events.Add((id, time, kind));
            Put(id, Usb.Text(e["name"]), "", Usb.Size(e["size_gb"]), null, kind == "in" ? time : null, kind == "out" ? time : null, false);
        }
        foreach (var d in Usb.Rows(inventory["usb_devices"], Usb.MaxDevices))
        {
            if (Usb.Parse(Usb.Text(d["id"])) is not { } id) continue;
            string? first = Usb.Time(d["first_install"]), arrival = Usb.Time(d["last_arrival"]), removal = Usb.Time(d["last_removal"]);
            Put(id, Usb.Text(d["name"]), Usb.Text(d["label"]), Usb.Size(d["size_gb"]), first, arrival, removal, Db.Truthy(d["connected"]));
            if (first is not null) events.Add((id, first, "in"));
            if (arrival is not null) events.Add((id, arrival, "in"));
            if (removal is not null) events.Add((id, removal, "out"));
        }
        foreach (var g in events.GroupBy(e => (e.Id, e.Event)))
        {
            var (id, kind) = g.Key;
            var have = Query("SELECT time FROM usb_event WHERE guid = ? AND vid = ? AND pid = ? AND serial = ? AND event = ?", guid, id.Vid, id.Pid, id.Serial, kind)
                .Select(r => Db.ParseIso((string)r["time"]!)!.Value).ToList();
            foreach (var (_, time, _) in g)
            {
                var t = Db.ParseIso(time)!.Value;
                if (have.Exists(h => (h - t).Duration() <= Usb.SameEvent)) continue;
                have.Add(t);
                Execute("INSERT OR IGNORE INTO usb_event (guid, vid, pid, serial, time, event) VALUES (?, ?, ?, ?, ?, ?)", guid, id.Vid, id.Pid, id.Serial, time, kind);
            }
        }
        // a computer cannot fill the database: the newest entries, and every watched device
        Execute("DELETE FROM usb_event WHERE guid = ? AND rowid NOT IN (SELECT rowid FROM usb_event WHERE guid = ? ORDER BY time DESC LIMIT 5000) AND NOT EXISTS (SELECT 1 FROM usb_watch w WHERE w.serial = usb_event.serial)", guid, guid);
        Execute("DELETE FROM usb_device WHERE guid = ? AND rowid NOT IN (SELECT rowid FROM usb_device WHERE guid = ? ORDER BY last_found DESC, last_arrival DESC LIMIT 2000) AND NOT EXISTS (SELECT 1 FROM usb_watch w WHERE w.serial = usb_device.serial)", guid, guid);

        foreach (var id in hits)
            foreach (var w in Query($"SELECT w.id, w.name, d.last_arrival FROM usb_watch w JOIN usb_device d ON {WatchMatch} WHERE d.guid = ? AND d.vid = ? AND d.pid = ? AND d.serial = ?", guid, id.Vid, id.Pid, id.Serial))
            {
                Execute("UPDATE usb_watch SET alert = ? WHERE id = ?", computer, w["id"]);
                Log("usb", I18n.T("log.usb_found", ("name", w["name"]), ("computer", computer), ("time", w["last_arrival"] as string ?? "?")));
            }
    }

    private static bool Later(string a, string? b) => b is null || Db.ParseIso(a) - Db.ParseIso(b) > Usb.SameEvent;

    /// <summary>A computer left the list: its USB history goes too, except that of the watched devices.</summary>
    private void ForgetUsb(string guid)
    {
        foreach (var t in new[] { "usb_event", "usb_device" })
            Execute($"DELETE FROM {t} WHERE guid = ? AND NOT EXISTS (SELECT 1 FROM usb_watch w WHERE w.serial = {t}.serial)", guid);
    }

    /// <summary>Every USB storage device found so far, once per device: where and when it was last plugged in.</summary>
    public List<Row> UsbDevices() => Query($"""
        SELECT d.vid, d.pid, d.serial, MAX(d.name) AS name, MAX(d.label) AS label, MAX(d.size_gb) AS size_gb, COUNT(DISTINCT d.guid) AS computers,
               MAX(d.last_arrival) AS last_arrival, MAX(d.connected) AS connected,
               (SELECT x.computer FROM usb_device x WHERE x.vid = d.vid AND x.pid = d.pid AND x.serial = d.serial ORDER BY COALESCE(x.last_arrival, x.first_found) DESC LIMIT 1) AS last_computer,
               EXISTS (SELECT 1 FROM usb_watch w WHERE {WatchMatch}) AS watched
        FROM usb_device d GROUP BY d.vid, d.pid, d.serial ORDER BY MAX(COALESCE(d.last_arrival, d.first_found)) DESC
        """);

    public List<Row> UsbWatches() => Query("SELECT * FROM usb_watch ORDER BY name COLLATE NOCASE, id");

    /// <summary>The computers a watched device was found on.</summary>
    public List<Row> UsbFindings(long watch) =>
        Query($"SELECT d.* FROM usb_device d JOIN usb_watch w ON {WatchMatch} WHERE w.id = ? ORDER BY COALESCE(d.last_arrival, d.first_found) DESC", watch);

    /// <summary>When a watched device was plugged in and out, newest first.</summary>
    public List<Row> UsbEvents(long watch) => Query($"""
        SELECT d.guid, d.time, d.event, (SELECT x.computer FROM usb_device x WHERE x.guid = d.guid LIMIT 1) AS computer
        FROM usb_event d JOIN usb_watch w ON {WatchMatch} WHERE w.id = ? ORDER BY d.time DESC LIMIT 5000
        """, watch);

    /// <summary>The USB storage devices of one computer.</summary>
    public List<Row> UsbOfComputer(string guid) =>
        Query("SELECT vid, pid, serial, name, label, size_gb, first_install, last_arrival, last_removal, connected FROM usb_device WHERE guid = ? ORDER BY COALESCE(last_arrival, first_found) DESC", guid);

    public long AddUsbWatch(UsbId id, string name, string holder, string note, string lentAt) => InTx(() =>
    {
        Execute("INSERT INTO usb_watch (vid, pid, serial, name, holder, note, lent_at, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                id.Vid, id.Pid, id.Serial, name, holder, note, lentAt, Db.UtcNow());
        return LastId();
    });

    public void UpdateUsbWatch(long id, string name, string holder, string note, string lentAt) => InTx(() =>
        Execute("UPDATE usb_watch SET name = ?, holder = ?, note = ?, lent_at = ? WHERE id = ?", name, holder, note, lentAt, id));

    public void DeleteUsbWatch(long id) => InTx(() => Execute("DELETE FROM usb_watch WHERE id = ?", id));

    /// <summary>Its new findings were looked at.</summary>
    public void UsbWatchSeen(long id) => InTx(() => Execute("UPDATE usb_watch SET alert = NULL WHERE id = ?", id));
}

// USB sticks lent out: which computers they were plugged into, from what Windows remembers of them.
public sealed partial class AdmiralService
{
    /// <summary>Replaces the PowerShell that reads this computer's own devices (tests).</summary>
    internal IPowerShellRunner? LocalPowerShell { get; set; }

    private static UsbId IdOf(Row r) => new((string)r["vid"]!, (string)r["pid"]!, (string)r["serial"]!);

    private static Row WithFlags(Row r)
    {
        var id = IdOf(r);
        r["unique"] = id.Unique;
        r["weak"] = id.Weak;
        return r;
    }

    /// <summary>The watched devices, each with the number of computers it was found on and the last one.</summary>
    public List<Row> UsbWatches() =>
    [
        .. Store.UsbWatches().Select(w =>
        {
            var found = Store.UsbFindings((long)w["id"]!);
            w["computers"] = found.Count;
            w["last_computer"] = found.FirstOrDefault()?["computer"];
            w["last_arrival"] = found.FirstOrDefault()?["last_arrival"];
            w["connected"] = found.Any(f => (long)f["connected"]! == 1);
            w["model"] = found.Select(f => Str(f["name"])).FirstOrDefault(n => n.Length > 0) ?? "";
            return WithFlags(w);
        }),
    ];

    /// <summary>Every device found on the computers so far (to pick one to watch).</summary>
    public List<Row> UsbDevices() => [.. Store.UsbDevices().Select(WithFlags)];

    private Row UsbWatchOr404(long id) => Store.UsbWatches().FirstOrDefault(w => (long)w["id"]! == id) ?? throw new NotFound(T("err.usb_404"));

    private static (string Name, string Holder, string Note, string LentAt) UsbFields(JsonObject data)
    {
        string S(string k, int max) => Str(data[k]).Trim() is var s && s.Length > max ? s[..max] : s;
        var lent = S("lent_at", 10);
        if (lent.Length > 0 && !DateOnly.TryParseExact(lent, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new ArgumentException(T("err.usb_date"));
        var name = S("name", 200);
        return (name.Length > 0 ? name : throw new ArgumentException(T("err.usb_name")), S("holder", 200), S("note", 2000), lent);
    }

    /// <summary>Watch a device: {device: instance id or serial number, name, holder, note, lent_at (yyyy-MM-dd)}. What was
    /// collected before counts too. A device without a serial number of its own is refused: it cannot be recognised.</summary>
    public long UsbWatchAdd(JsonObject data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var id = Usb.ParseTyped(Str(data["device"])) ?? throw new ArgumentException(T("err.usb_id"));
        if (!id.Unique) throw new ArgumentException(T("err.usb_no_serial"));
        var f = UsbFields(data);
        if (Store.UsbWatches().Any(w => IdOf(w) is var o && o.Serial == id.Serial && (o.Vid == id.Vid && o.Pid == id.Pid || o.Vid.Length == 0 || id.Vid.Length == 0)))
            throw new ArgumentException(T("err.usb_dup"));
        var no = Store.AddUsbWatch(id, f.Name, f.Holder, f.Note, f.LentAt);
        Store.Log("usb", T("log.usb_add", ("name", f.Name), ("serial", id.Serial)));
        return no;
    }

    public void UsbWatchUpdate(long id, JsonObject data)
    {
        ArgumentNullException.ThrowIfNull(data);
        UsbWatchOr404(id);
        var f = UsbFields(data);
        Store.UpdateUsbWatch(id, f.Name, f.Holder, f.Note, f.LentAt);
    }

    public void UsbWatchDelete(long id)
    {
        var w = UsbWatchOr404(id);
        Store.DeleteUsbWatch(id);
        Store.Log("usb", T("log.usb_delete", ("name", w["name"])));
    }

    /// <summary>Where a watched device was: {watch, computers, events}. Every computer also names the last person who logged
    /// on there before the device was last plugged in (a hint, not proof), and whether that was after it was lent.</summary>
    public Row UsbHistory(long id)
    {
        var w = WithFlags(UsbWatchOr404(id));
        var lent = DateTime.TryParseExact(Str(w["lent_at"]), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var day)
            ? new DateTimeOffset(day) : (DateTimeOffset?)null;
        object? After(string? time) => lent is { } l && Db.ParseIso(time) is { } t ? t >= l : null;
        var known = Store.Query("SELECT guid FROM computers").Select(r => (string)r["guid"]!).ToHashSet();
        var computers = Store.UsbFindings(id);
        foreach (var c in computers)
        {
            var arrival = c["last_arrival"] as string;
            c["after"] = After(arrival);
            c["listed"] = known.Contains((string)c["guid"]!);
            c["user"] = Db.ParseIso(arrival) is { } at && c["listed"] is true
                ? Store.Items((string)c["guid"]!)["logons"].Where(l => Str(l["event"]).Length == 0 && Db.ParseIso(Str(l["time"])) is { } t && t <= at)
                       .MaxBy(l => Db.ParseIso(Str(l["time"]))) is { } last ? Str(last["user"]) : "" : "";
        }
        var events = Store.UsbEvents(id);
        foreach (var e in events) e["after"] = After(e["time"] as string);
        return new Row { ["watch"] = w, ["computers"] = computers, ["events"] = events };
    }

    public void UsbWatchSeen(long id) => Store.UsbWatchSeen(id);

    /// <summary>The USB storage devices plugged into the computer ADmiral runs on right now.</summary>
    public List<Row> UsbLocal()
    {
        JsonObject data;
        if (LocalPowerShell is null && IsDemo) data = Demo.LocalUsb();
        else
        {
            var runner = LocalPowerShell ?? (OperatingSystem.IsWindows() ? PowerShellProcessRunner.WindowsPowerShell() : throw new CollectError(T("err.usb_windows")));
            var request = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(new JsonObject { ["driver"] = Collector.Script("usb") }.ToJsonString()));
            data = Collector.DecodeOutput(runner.Run(request, TimeSpan.FromMinutes(2), Collector.MaxOutputBytes).Stdout);
        }
        var rows = new List<Row>();
        foreach (var d in Usb.Rows(data["usb_devices"], Usb.MaxDevices))
        {
            if (!Db.Truthy(d["connected"]) || Usb.Parse(Usb.Text(d["id"])) is not { } id) continue;
            rows.Add(WithFlags(new Row
            {
                ["vid"] = id.Vid, ["pid"] = id.Pid, ["serial"] = id.Serial, ["name"] = Usb.Text(d["name"]), ["label"] = Usb.Text(d["label"]), ["size_gb"] = Usb.Size(d["size_gb"]),
            }));
        }
        return rows;
    }
}
