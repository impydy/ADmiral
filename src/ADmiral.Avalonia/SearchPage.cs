using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ADmiral.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Threading;
using static ADmiral.Ui.Strings;

namespace ADmiral.Ui;

/// <summary>A remembered search of the Devices page: a tree node and the words of the filter box.</summary>
internal sealed record SavedSearch(string Name, string Node, string Filter);

/// <summary>One hit of the quick search (Ctrl+K): what it is, its texts and what opening it does.</summary>
internal sealed record SearchHit(string Group, string Icon, string Title, string Sub, Action Open);

/// <summary>Saved searches and the quick search (Ctrl+K) over pages, computers, users, software, printers.</summary>
internal sealed partial class MainWindow
{
    internal const int MaxSavedSearches = 50, HitsPerGroup = 8;

    [GeneratedRegex(@"^CVE-\d{4}-\d{4,}$", RegexOptions.IgnoreCase)] private static partial Regex CveRe();

    // ------------------------------------------------------------------ saved searches
    internal List<SavedSearch> SavedSearches
    {
        get => [.. State.Store.Get("saved_searches", new List<SavedSearch>()).Where(s => s is { Name.Length: > 0, Node.Length: > 0 })];
        set => State.Store.Set("saved_searches", value.Take(MaxSavedSearches).ToList());
    }

    /// <summary>The tree node and filter words of a saved search, on the Devices page.</summary>
    internal void ApplySaved(SavedSearch s)
    {
        Go(AppState.Find(_nodes, s.Node) is null ? "all" : s.Node);
        State.Filter = s.Filter;
        RenderPage();
    }

    /// <summary>The Devices page's "Saved searches" menu: open one, save the current one, or delete one.</summary>
    private void SavedMenu(Button b)
    {
        var m = new MenuFlyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
        var saved = SavedSearches;
        foreach (var s in saved) m.Items.Add(Ui.Item(s.Name, "filter", () => ApplySaved(s)));
        if (saved.Count == 0) m.Items.Add(Ui.Item(T("ss.none"), null, () => { }, enabled: false));
        m.Items.Add(new Separator());
        m.Items.Add(Ui.Item(T("ss.save"), "edit", SaveSearchDialog, enabled: saved.Count < MaxSavedSearches));
        if (saved.Count > 0)
        {
            var del = new MenuItem { Header = T("ss.delete"), Icon = Ui.Icon("delete") };
            foreach (var s in saved)
                del.Items.Add(Ui.Item(s.Name, null, () =>
                {
                    SavedSearches = [.. SavedSearches.Where(x => x.Name != s.Name)];
                    Toast(T("ss.deleted", ("name", s.Name)));
                }));
            m.Items.Add(del);
        }
        m.ShowAt(b);
    }

    /// <summary>Save the open tree node and the filter words under a name (the same name is overwritten).</summary>
    internal void SaveSearchDialog()
    {
        var node = AppState.Find(_nodes, State.Node);
        var name = new TextBox { Text = State.Filter.Trim() is { Length: > 0 } f ? $"{node?.Label} – {f}" : node?.Label ?? "", MaxLength = 80 };
        var what = Ui.Text(T("ss.what", ("node", node?.Label ?? State.Node), ("filter", State.Filter.Trim() is { Length: > 0 } w ? w : "–")), "faint");
        what.TextWrapping = Avalonia.Media.TextWrapping.Wrap;
        Layer? layer = null;
        void Save()
        {
            var n = (name.Text ?? "").Trim();
            if (n.Length == 0) return;
            SavedSearches = [.. SavedSearches.Where(x => x.Name != n), new SavedSearch(n, State.Node, State.Filter.Trim())];
            layer!.Close();
            Toast(T("ss.saved", ("name", n)));
        }
        name.KeyDown += (_, e) =>
        {
            if (e.Key != Key.Enter) return;
            e.Handled = true;
            Save();
        };
        layer = Dialog(T("ss.save_title"), Ui.Col(8, Ui.Field(T("ss.name"), name), what),
            [Ui.Btn(T("d.cancel"), () => layer!.Close()), Ui.Btn(T("d.save"), Save, primary: true)], width: 440);
        Dispatcher.UIThread.Post(() => { name.Focus(); name.SelectAll(); }, DispatcherPriority.Input);
    }

    // ------------------------------------------------------------------ quick search
    /// <summary>Everything the quick search can find for the words (each word must occur), grouped, at most
    /// <see cref="HitsPerGroup"/> per group. Users, software and printers are read once per opened search.</summary>
    internal List<SearchHit> SearchHits(string query, SearchSources src)
    {
        var words = query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var hits = new List<SearchHit>();
        bool Has(params string?[] texts)
        {
            var hay = string.Join(' ', texts);
            return words.All(w => hay.Contains(w, StringComparison.CurrentCultureIgnoreCase));
        }
        void Add(string group, IEnumerable<SearchHit> found, int max = HitsPerGroup) => hits.AddRange(found.Take(max).Select(h => h with { Group = group }));

        var pages = RailGroups.SelectMany(g => g.Items).Where(i => i.Id != "-").Prepend(("overview", "home")).Append(("settings", "settings"));
        Add(T("qs.pages"), pages.Where(p => words.Length == 0 || Has(T("nav." + p.Item1), p.Item1))
            .Select(p => new SearchHit("", p.Item2, T("nav." + p.Item1), "", () => SetSection(p.Item1))), max: 100);
        Add(T("qs.saved"), SavedSearches.Where(s => words.Length == 0 || Has(s.Name, s.Filter))
            .Select(s => new SearchHit("", "filter", s.Name, s.Filter, () => ApplySaved(s))));
        if (words.Length == 0) return hits;

        if (CveRe().IsMatch(query.Trim()))
        {
            var cve = query.Trim().ToUpperInvariant();
            Add(T("qs.vulns"), [new SearchHit("", "shield", cve, T("qs.open_cve"), () => OpenWindow(new VulnWindow(this, [cve], cve)))]);
        }
        Add(T("qs.computers"), State.Computers
            .Where(c => Has(c.Name, c.S("dns_hostname"), c.S("ip"), c.S("description"), c.S("location"), c.I("serial"), c.I("model"), c.I("logged_on_user"), c.I("user_display_name")))
            .OrderBy(c => c.Name.StartsWith(words[0], StringComparison.CurrentCultureIgnoreCase) ? 0 : 1).ThenBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase)
            .Select(c => new SearchHit("", c.IsServer ? "server" : "computer", c.Name,
                string.Join(" · ", new[] { c.S("ip"), c.I("logged_on_user"), c.I("model") }.Where(x => x.Length > 0)), () => OpenComputer(c.Guid))));
        Add(T("qs.users"), src.Users.Where(u => Has(u.S("name"), u.S("display_name"), u.S("mail"), u.S("department"), u.S("last_computer")))
            .Select(u => new SearchHit("", "user", UserLabel(u), UserAccount(u), () => OpenWindow(new UserWindow(this, [u.S("key")], u.S("key"))))));
        Add(T("qs.software"), src.Software.Where(s => Has(s.S("name"), s.S("publisher")))
            .OrderByDescending(s => s.Num("devices") ?? 0)
            .Select(s => new SearchHit("", "apps", s.S("name"), s.S("publisher"), () => OpenWindow(new SoftwareWindow(this, [s.S("key")], s.S("key"))))));
        Add(T("qs.printers"), src.Printers.Where(p => Has(p.S("name"), p.S("ip"), p.S("model"), p.S("location")))
            .Select(p => new SearchHit("", "printer", p.S("name") is { Length: > 0 } n ? n : p.S("ip"), string.Join(" · ", new[] { p.S("ip"), p.S("model") }.Where(x => x.Length > 0)), () =>
            {
                SetSection("printers");
                _ = PrinterHistory(p);
            })));
        return hits;
    }

    /// <summary>The lists the quick search reads from the service (once, when it opens).</summary>
    internal sealed record SearchSources(List<JsonObject> Users, List<JsonObject> Software, List<JsonObject> Printers)
    {
        public static readonly SearchSources None = new([], [], []);
    }

    /// <summary>Ctrl+K: one box that finds a page, a saved search, a computer, a user, a program or a printer. Up / Down
    /// move, Enter opens, Escape closes.</summary>
    internal void QuickSearch()
    {
        if (_layerStack.Count > 0) return;
        var box = new TextBox { PlaceholderText = T("qs.placeholder"), FontSize = 15, MinHeight = 34 };
        var list = new ListBox { MaxHeight = Math.Max(240, Bounds.Height * 0.55), SelectionMode = SelectionMode.Single }.Cls("plain");
        var note = Ui.Text("", "faint");
        note.TextWrapping = Avalonia.Media.TextWrapping.Wrap;
        var src = SearchSources.None;
        List<SearchHit> hits = [];
        Layer? layer = null;

        void Fill()
        {
            hits = SearchHits(box.Text ?? "", src);
            var items = new List<Control>();
            string? group = null;
            foreach (var h in hits)
            {
                if (h.Group != group)
                {
                    group = h.Group;
                    var head = Ui.Text(group, "faint", 11);
                    head.Margin = new Thickness(6, items.Count == 0 ? 2 : 8, 0, 2);
                    items.Add(new ListBoxItem { Content = head, IsEnabled = false, Focusable = false });
                }
                var title = Ui.Text(h.Title);
                var row = Ui.Row(8, Ui.Icon(h.Icon), title);
                if (h.Sub.Length > 0) row.Children.Add(Ui.Text(h.Sub, "faint"));
                row.Margin = new Thickness(6, 3);
                items.Add(new ListBoxItem { Content = row, Tag = h });
            }
            list.ItemsSource = items;
            list.SelectedIndex = items.FindIndex(i => i is ListBoxItem { Tag: SearchHit });
            note.Text = (box.Text ?? "").Trim().Length == 0 ? T("qs.hint") : hits.Count == 0 ? T("qs.nothing") : "";
            note.IsVisible = note.Text.Length > 0;
        }
        void Move(int step)
        {
            if (list.ItemsSource is not List<Control> items || items.Count == 0) return;
            var i = list.SelectedIndex;
            for (var n = 0; n < items.Count; n++)
            {
                i = (i + step + items.Count) % items.Count;
                if (items[i] is ListBoxItem { Tag: SearchHit }) break;
            }
            list.SelectedIndex = i;
            list.ScrollIntoView(i);
        }
        void Open(SearchHit? h)
        {
            if (h is null) return;
            layer!.Close();
            Dispatcher.UIThread.Post(() => _ = Guard(() => { h.Open(); return Task.CompletedTask; }));
        }
        SearchHit? Current() => (list.SelectedItem as ListBoxItem)?.Tag as SearchHit;

        box.TextChanged += (_, _) => Fill();
        box.KeyDown += (_, e) =>
        {
            switch (e.Key)
            {
                case Key.Down: Move(1); break;
                case Key.Up: Move(-1); break;
                case Key.Enter: Open(Current()); break;
                default: return;
            }
            e.Handled = true;
        };
        list.DoubleTapped += (_, _) => Open(Current());
        list.KeyDown += (_, e) =>
        {
            if (e.Key != Key.Enter) return;
            e.Handled = true;
            Open(Current());
        };
        layer = Dialog(T("qs.title"), Ui.Col(8, box, note, list), [Ui.Btn(T("d.close"), () => layer!.Close())], width: 620);
        Fill();
        Dispatcher.UIThread.Post(() => box.Focus(), DispatcherPriority.Input);
        _ = Task.Run(() =>
        {
            List<JsonObject> Read(Func<object> f)
            {
                try { return J.List(f()); }
                catch (Exception exc) when (exc is not OutOfMemoryException) { return []; }        // no LDAP, no data yet: that group stays empty
            }
            return new SearchSources(Read(Service.Users), Read(Service.SoftwareList), Read(Service.PrinterList));
        }).ContinueWith(t =>
        {
            src = t.Result;
            if (_layerStack.Contains(layer!)) Fill();
        }, TaskScheduler.FromCurrentSynchronizationContext());
    }
}
