namespace ADmiral.Core;

/// <summary>The background jobs a user interface can start (the web API's <c>POST /api/jobs/{kind}</c> and the Avalonia
/// window), with the checks that belong to starting them.</summary>
public static class ServiceJobs
{
    public static readonly IReadOnlyList<string> Kinds = ["ad-sync", "ad-users", "sync", "updates", "vulns", "choco", "scan", "collect", "full"];

    private static readonly string[] NonScanKinds =
        ["ad-sync", "ad-users", "sync", "updates", "vulns", "choco", "deploy", "wuinstall", "message", "power"];

    public static JobInfo Start(AdmiralService a, string kind, long? fleetId = null, IReadOnlyList<string>? ids = null,
                                string? baseDn = null, string? packageId = null)
    {
        ArgumentNullException.ThrowIfNull(a);
        if (!Kinds.Contains(kind)) throw new ArgumentException($"Not a job kind: '{kind}'");
        if (ids is { Count: 0 }) ids = null;
        if (fleetId is { } f && f != 0) a.GetFleet(f);          // not found: early
        if (ids is not null) a.Store.ResolveNames(ids);         // unknown computer: early
        Func<Progress, object?> fn = kind switch
        {
            "ad-sync" => p => a.SyncAd(p, baseDn),
            "sync" => p => a.Sync.Run(p),
            "ad-users" => p => a.SyncAdUsers(p, baseDn),
            "vulns" => p => a.RefreshVulns(p),
            "choco" => p => a.ChocoCheck(p, packageId),
            "updates" => p => a.RefreshUpdates(p),
            "scan" => p => a.Scan(fleetId, p, ids),
            "collect" => p => a.Collect(fleetId, p, ids),
            _ => p => a.FullScan(fleetId, p, ids),
        };
        if (kind is "scan" or "collect" or "full")
        {
            // one scanning job at a time, whatever its kind
            var busy = a.Jobs.List().FirstOrDefault(j => j.Status == "running" && !NonScanKinds.Contains(j.Kind));
            if (busy is not null) throw new JobBusy(I18n.T("err.job_busy", ("kind", busy.Kind)));
        }
        return a.Jobs.Start(kind, kind, fn);
    }
}
