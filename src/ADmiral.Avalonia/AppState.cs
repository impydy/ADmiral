#pragma warning disable CA1873 // log arguments are cheap here
using System.Text.Json.Nodes;
using ADmiral.Core;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

internal sealed record TreeNode(string Id, string Label, string Icon, int? Count = null)
{
    public List<TreeNode> Children { get; init; } = [];
    /// <summary>A group: it lists other nodes instead of computers.</summary>
    public bool IsGroup { get; init; }
}

internal sealed record SortBy(string Key, int Dir);

/// <summary>The window's data and its logic without any control (port of app.js: the tree, the built-in collections,
/// filtering, sorting). Everything is read on the UI thread; <see cref="LoadAsync"/> swaps the lists in one step.</summary>
internal sealed class AppState
{
    public AdmiralService Service { get; }
    public UiStore Store { get; }

    public List<Comp> Computers { get; private set; } = [];
    public Dictionary<string, Comp> ByGuid { get; private set; } = [];
    public List<JsonObject> Fleets { get; private set; } = [];
    public List<JsonObject> Tags { get; private set; } = [];
    public string Section { get; set; }
    public string Node { get; set; }
    public HashSet<string> Expanded { get; }
    public HashSet<string> Selected { get; } = [];
    public string Filter { get; set; } = "";
    public string TreeFilter { get; set; } = "";
    public SortBy Sort { get; set; }
    public List<string>? Columns { get; set; }
    public JobInfo? Job { get; set; }

    public AppState(AdmiralService service, UiStore store)
    {
        Service = service;
        Store = store;
        Lang = service.Settings.Language == "en" ? "en" : "hu";
        Section = store.Get("section", "overview");
        Node = store.Get("node", "all");
        Expanded = [.. store.Get("expanded", new List<string> { "ad", "my" })];
        Sort = store.Get("sort", new SortBy("name", 1));
        Columns = store.Get<List<string>?>("cols", null);
    }

    public async Task LoadAsync()
    {
        var (comps, fleets, tags) = await Task.Run(() => (
            J.Rows(J.Of(Service.Computers())).Select(c => new Comp(c)).ToList(),
            J.Rows(J.Of(Service.Fleets())).ToList(),
            J.Rows(J.Of(Service.Store.AllTags())).ToList()));
        SetData(comps, fleets, tags);
    }

    internal void SetData(List<Comp> comps, List<JsonObject> fleets, List<JsonObject> tags)
    {
        Computers = comps;
        ByGuid = comps.ToDictionary(c => c.Guid);
        Fleets = fleets;
        Tags = tags;
        Selected.RemoveWhere(g => !ByGuid.ContainsKey(g));
    }

    public bool JobRunning => Job?.Status == "running";
    public string? Phase(Comp c) => JobRunning ? Job!.Active.GetValueOrDefault(c.Guid) : null;

    // ------------------------------------------------------------------ built-in collections
    public static readonly IReadOnlyList<(string Id, Func<Comp, bool> Match)> Builtin =
    [
        ("online", c => c.Online == true), ("offline", c => c.Online == false), ("unscanned", c => c.Online is null),
        ("failed", c => c.ScanState == "failed"), ("stale", c => c.Data.Truthy("stale")), ("disabled", c => !c.Enabled),
        ("noscan", c => !c.AllowScan), ("winrm", c => c.Ports.Contains(5985) || c.Ports.Contains(5986)),
        ("reboot", c => c.Inv.Truthy("pending_reboot")), ("lowdisk", c => c.Inv.Num("c_free_gb") < 15),
        ("smb1", c => c.Inv.Truthy("smb1_server") || c.Inv.Truthy("smb1_client")),
        ("servers", c => c.IsServer), ("workstations", c => !c.IsServer),
        ("sec_missing", c => c.Security == "missing"), ("sec_pending", c => c.Security == "pending"),
        ("sec_current", c => c.Security == "current"), ("sec_unknown", c => c.Security is "" or "unknown"),
    ];

    // ------------------------------------------------------------------ tree
    public string DomainName => Computers.Select(c => c.Ou).FirstOrDefault(o => o.Length > 0)?.Split('/')[0] ?? "AD";
    private string OuOf(Comp c) => c.Ou.Length > 0 ? c.Ou : DomainName;
    private static string OsOf(Comp c) => c.S("os") is { Length: > 0 } os ? os : "?";

    public List<TreeNode> BuildTree()
    {
        TreeNode Coll(string id) => new("b:" + id, T("b." + id), "coll_builtin", Computers.Count(Builtin.First(b => b.Id == id).Match));
        var nodes = new List<TreeNode>
        {
            new("all", T("tree.all"), "computers", Computers.Count),
            new("lib", T("tree.library"), "library")
            {
                IsGroup = true,
                Children =
                [
                    .. Builtin.Where(b => !b.Id.StartsWith("sec_", StringComparison.Ordinal)).Select(b => Coll(b.Id)),
                    new("upd", T("tree.updates"), "patch") { IsGroup = true, Children = [.. Builtin.Where(b => b.Id.StartsWith("sec_", StringComparison.Ordinal)).Select(b => Coll(b.Id))] },
                    new("os", T("tree.os"), "window_os") { IsGroup = true, Children = Values("os:", OsOf) },
                    new("hw", T("tree.hw"), "hardware") { IsGroup = true, Children = Values("hw:", c => c.I("manufacturer")) },
                ],
            },
        };
        if (Computers.Count > 0) nodes.Add(OuTree());
        nodes.Add(new("my", T("tree.my"), "library")
        {
            IsGroup = true,
            Children = [.. Fleets.Select(f => new TreeNode("f:" + f.S("id"), f.S("name"), f.S("kind") == "dynamic" ? "coll_dyn" : "coll_stat", (int?)f.Num("count")))],
        });
        nodes.Add(new("tags", T("tree.tags"), "tag") { IsGroup = true, Children = [.. Tags.Select(x => new TreeNode("t:" + x.S("tag"), x.S("tag"), "tag", (int?)x.Num("count")))] });
        nodes.Add(new("log", T("tree.log"), "log"));
        return nodes;
    }

    private List<TreeNode> Values(string prefix, Func<Comp, string> key) =>
        [.. Computers.GroupBy(key).Where(g => g.Key.Length > 0).OrderBy(g => g.Key, StringComparer.Ordinal)
                     .Select(g => new TreeNode(prefix + g.Key, g.Key, "coll_builtin", g.Count()))];

    private TreeNode OuTree()
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        var kids = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var c in Computers)
        {
            string? path = null;
            foreach (var p in OuOf(c).Split('/').Skip(1).Prepend(DomainName))
            {
                var next = path is null ? p : path + "/" + p;
                counts[next] = counts.GetValueOrDefault(next) + 1;
                if (path is not null)
                {
                    if (!kids.TryGetValue(path, out var set)) kids[path] = set = [];
                    set.Add(next);
                }
                path = next;
            }
        }
        var order = StringComparer.Create(Culture, ignoreCase: false);
        TreeNode Build(string path, bool root) => new(root ? "ad" : "ou:" + path, path[(path.LastIndexOf('/') + 1)..], root ? "domain" : "ou", counts[path])
        {
            Children = kids.TryGetValue(path, out var k) ? [.. k.Select(x => Build(x, false)).OrderBy(n => n.Label, order)] : [],
        };
        return Build(DomainName, true);
    }

    public static TreeNode? Find(IEnumerable<TreeNode> nodes, string id)
    {
        foreach (var n in nodes)
        {
            if (n.Id == id) return n;
            if (Find(n.Children, id) is { } f) return f;
        }
        return null;
    }

    /// <summary>The tree as the rows to show: open nodes only, or with a filter every match and its parents.</summary>
    public List<(TreeNode Node, int Depth, bool Open)> VisibleRows(List<TreeNode> nodes)
    {
        var q = TreeFilter.Trim();
        var outp = new List<(TreeNode, int, bool)>();
        bool Visible(TreeNode n) => q.Length == 0 || n.Label.Contains(q, StringComparison.CurrentCultureIgnoreCase) || n.Children.Any(Visible);
        void Walk(IEnumerable<TreeNode> list, int depth)
        {
            foreach (var n in list.Where(Visible))
            {
                var open = n.Children.Count > 0 && (q.Length > 0 || Expanded.Contains(n.Id));
                outp.Add((n, depth, open));
                if (open) Walk(n.Children, depth + 1);
            }
        }
        Walk(nodes, 0);
        return outp;
    }

    public void Toggle(string id)
    {
        if (!Expanded.Remove(id)) Expanded.Add(id);
        Store.Set("expanded", Expanded.ToList());
    }

    /// <summary>Select a node and open its parents so that it is visible.</summary>
    public void Select(string id)
    {
        if (Node != id)
        {
            Selected.Clear();
            Filter = "";
        }
        Node = id;
        Store.Set("node", id);
        var prefix = id[..(id.IndexOf(':') + 1)];
        if (prefix is "b:" or "os:" or "hw:") Expanded.Add("lib");
        if (prefix is "os:" or "hw:") Expanded.Add(prefix[..^1]);
        if (id.StartsWith("b:sec_", StringComparison.Ordinal)) Expanded.Add("upd");
        if (prefix == "f:") Expanded.Add("my");
        if (prefix == "t:") Expanded.Add("tags");
        if (prefix == "ou:")
        {
            Expanded.Add("ad");
            var parts = id[3..].Split('/');
            for (var i = 2; i < parts.Length; i++) Expanded.Add("ou:" + string.Join('/', parts.Take(i)));
        }
    }

    // ------------------------------------------------------------------ node -> computers
    public JsonObject? CurrentFleet => Node.StartsWith("f:", StringComparison.Ordinal) ? Fleets.FirstOrDefault(f => f.S("id") == Node[2..]) : null;

    public List<Comp> NodeComputers(string id)
    {
        if (id is "all" or "ad") return Computers;
        var at = id.IndexOf(':');
        if (at < 0) return [];
        var v = id[(at + 1)..];
        switch (id[..at])
        {
            case "b": return Builtin.FirstOrDefault(b => b.Id == v).Match is { } m ? [.. Computers.Where(m)] : [];
            case "os": return [.. Computers.Where(c => OsOf(c) == v)];
            case "hw": return [.. Computers.Where(c => c.I("manufacturer") == v)];
            case "ou": return [.. Computers.Where(c => c.Ou == v || c.Ou.StartsWith(v + "/", StringComparison.Ordinal))];
            case "t": return [.. Computers.Where(c => c.Tags.Contains(v))];
            case "f":
                var guids = (Fleets.FirstOrDefault(f => f.S("id") == v)?["guids"] as JsonArray ?? []).Select(J.Text).ToHashSet();
                return [.. Computers.Where(c => guids.Contains(c.Guid))];
            default: return [];
        }
    }

    /// <summary>The rows of the grid: the node's computers that contain every word of the filter, sorted.</summary>
    public List<Comp> List()
    {
        IEnumerable<Comp> rows = NodeComputers(Node);
        var words = Filter.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (words.Length > 0)
            rows = rows.Where(c =>
            {
                var hay = string.Join(' ', c.Name, c.S("dns_hostname"), c.S("ip"), c.S("os"), c.Ou, c.S("description"), c.S("location"), string.Join(' ', c.Tags),
                                      c.I("model"), c.I("manufacturer"), c.I("serial"), c.I("logged_on_user"), c.I("user_display_name"), c.I("os_display_version"),
                                      c.ScanStatus(Phase(c)).Text);
                return words.All(w => hay.Contains(w, StringComparison.CurrentCultureIgnoreCase));
            });
        var key = (ComputerColumns.All.FirstOrDefault(c => c.Id == Sort.Key) ?? ComputerColumns.All[0]).Key(this);
        var sorted = rows.Select(c => (Row: c, Key: key(c))).ToList();
        sorted.Sort((a, b) =>
        {
            var r = a.Key is string x && b.Key is string y ? string.CompareOrdinal(x, y) : Comparer<IComparable>.Default.Compare(a.Key, b.Key);
            if (r == 0) r = string.Compare(a.Row.Name, b.Row.Name, StringComparison.CurrentCultureIgnoreCase);
            return r * Sort.Dir;
        });
        return [.. sorted.Select(x => x.Row)];
    }
}

/// <summary>A column of the computer grid: what it sorts by and the text it shows (cells with icons or colours are made by
/// DevicesPage).</summary>
internal sealed record ComputerColumn(string Id, Func<AppState, Func<Comp, IComparable>> Key, Func<Comp, string> Text, bool Num = false);

internal static class ComputerColumns
{
    public static readonly IReadOnlyList<string> Default =
        ["name", "online", "scan_status", "os", "os_version", "release", "security", "uptime", "ip", "user", "model", "last_logon"];

    private static ComputerColumn Txt(string id, Func<Comp, string> text) => new(id, _ => text, text);
    private static ComputerColumn Col(string id, Func<Comp, IComparable> key, Func<Comp, string> text, bool num = false) => new(id, _ => key, text, num);

    public static readonly IReadOnlyList<ComputerColumn> All =
    [
        Col("name", c => c.Name.ToLowerInvariant(), c => c.Name),
        Col("online", c => c.Online == true ? 0 : c.Online == false ? 2 : 1, c => Fmt.YesNo(c.Online)),
        new("scan_status", s => c => c.ScanStatus(s.Phase(c)).Text, c => c.ScanStatus(null).Text),
        Txt("os", c => c.OsShort),
        Txt("os_version", c => c.I("os_version") is { Length: > 0 } v ? v : c.S("os_version").Replace(" (", ".", StringComparison.Ordinal).Replace(")", "", StringComparison.Ordinal)),
        Txt("release", c => c.I("os_display_version")),
        Txt("security", c => c.SecurityState.Text),
        Col("uptime", c => c.Data.Num("uptime_s") ?? -1, c => Fmt.Uptime(c.Data.Num("uptime_s"))),
        Col("ip", c => string.Join('.', c.S("ip").Split('.').Select(n => n.PadLeft(3, '0'))), c => c.S("ip")),
        Txt("user", c => c.I("logged_on_user")),
        Txt("manufacturer", c => c.I("manufacturer")),
        Txt("model", c => c.I("model")),
        Txt("serial", c => c.I("serial")),
        Col("memory", c => c.Inv.Num("memory_gb") ?? -1, c => Fmt.Gb(c.Inv.Num("memory_gb")), true),
        Col("cfree", c => c.Inv.Num("c_free_gb") ?? -1, c => Fmt.Gb(c.Inv.Num("c_free_gb")), true),
        Col("last_logon", c => c.S("last_logon"), c => c.S("last_logon") is { Length: > 0 } d ? Fmt.Date(d) : T("v.never")),
        Col("scanned", c => c.S("collected_at"), c => c.ScanState == "failed" ? "" : Fmt.Date(c.S("collected_at"))),
        Col("ou", c => c.Ou, c => string.Join('/', c.Ou.Split('/').Skip(1))),
        Txt("os_name", c => c.I("os_caption") is { Length: > 0 } v ? v : c.S("os")),
        Txt("chassis", c => c.I("chassis")),
        Col("reboot", c => c.Inv.Truthy("pending_reboot") ? 1 : 0, c => c.I("pending_reboot").Length == 0 ? "" : Fmt.YesNo(c.Inv.Truthy("pending_reboot"))),
        Txt("location", c => c.S("location")),
        Txt("description", c => c.S("description")),
        Txt("tags", c => string.Join(",", c.Tags)),
    ];

    public static List<ComputerColumn> Visible(IReadOnlyList<string>? chosen) =>
        [.. (chosen ?? Default).Select(id => All.FirstOrDefault(c => c.Id == id)).OfType<ComputerColumn>()];
}
