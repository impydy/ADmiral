using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace ADmiral.Core;

/// <summary>Result of one remote step (copy, delete, script, reboot ...) run as SYSTEM on a computer.</summary>
public sealed record RemoteRunResult(int? ExitCode, string Error, string Output, int? Seconds, string State = "");

/// <summary>Package chains: the steps of a package (<see cref="PackageStep"/>) run one after the other on each target
/// computer. The remote steps use the same agentless path as the installer (<see cref="Deploy"/>): the files go over SMB
/// into a protected run folder, a one-off service starts PowerShell as SYSTEM, the result is read back and everything
/// is removed.
/// <para>What the administrator types is never spliced into a command line: paths go into PowerShell single-quoted
/// literals (<see cref="Deploy.Q"/>), script text is written into its own file (<c>-user.ps1</c> / <c>-user.cmd</c>) that
/// is run as a file, and the computer name is validated like everywhere else.</para></summary>
public static partial class Chain
{
    public static readonly IReadOnlyList<string> StepTypes = ["install", "copy", "delete", "scan", "reboot", "shutdown", "wol", "powershell", "cmd", "wait", "message"];

    public const int MaxSteps = 50;
    public const int MaxScriptChars = 64 * 1024;
    public const int MaxOutputChars = 8000;
    /// <summary>reboot / shutdown: at least this delay, so the result can be written before Windows goes down.</summary>
    public const int MinPowerDelay = 15;
    public const int DefaultPowerDelay = 30;
    public const int DefaultWolWait = 300;
    public const int MaxWait = 4 * 3600;
    public const int DefaultWait = 60;
    public const int MaxMessageChars = 500;
    /// <summary>reboot / shutdown: the longest message shutdown.exe /c takes.</summary>
    public const int MaxPowerMessageChars = 512;
    /// <summary>reboot / shutdown: the message shown when the step has none.</summary>
    public const string DefaultPowerMessage = "ADmiral";
    public const int DefaultMessageSeconds = 300;

    // C:\folder\file.ext - absolute, local drive, no wildcard / stream / control characters. Each segment is exactly
    // "\" + name, so the pattern matches in linear time (no nested optional quantifier to backtrack on). A time limit
    // guards it anyway.
    [GeneratedRegex(@"^[A-Za-z]:(?:\\[^\\/:*?""<>|\x00-\x1f]+)*$", RegexOptions.None, matchTimeoutMilliseconds: 200)]
    private static partial Regex LocalPathRe();

    private static readonly HashSet<string> DeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    /// <summary>Folders a path may start with instead of a drive letter; the computer resolves them (64-bit Program Files,
    /// the 32-bit one - the same folder on 32-bit Windows - and ProgramData).</summary>
    public static readonly IReadOnlyList<string> PathTokens = ["{ProgramFiles}", "{ProgramFilesX86}", "{ProgramData}"];

    /// <summary>A checked absolute local path on the target (copy destination / file to delete); <paramref name="minDepth"/>
    /// folders deep at least, so a drive root or a top folder cannot be named by mistake. It may start with one of
    /// <see cref="PathTokens"/> (it counts as one folder, and at least one more must follow it).</summary>
    public static string ValidLocalPath(string? path, int minDepth = 1)
    {
        var p = (path ?? "").Trim().TrimEnd('\\');
        string token = "", shapePath = p;
        if (p.StartsWith('{'))
        {
            var end = p.IndexOf('}');
            token = end > 0 ? PathTokens.FirstOrDefault(t => string.Equals(t, p[..(end + 1)], StringComparison.OrdinalIgnoreCase)) ?? "" : "";
            var rest = end > 0 ? p[(end + 1)..] : "";
            if (token.Length == 0 || !rest.StartsWith('\\') || rest.Length < 2)
                throw new ArgumentException(I18n.T("err.chain_path", ("path", path ?? "")));
            shapePath = @"C:\T" + rest;
            p = token + rest;
            minDepth = Math.Max(minDepth, 2);
        }
        bool shape;
        try { shape = shapePath.Length is >= 3 and <= 240 && LocalPathRe().IsMatch(shapePath); }
        catch (RegexMatchTimeoutException) { shape = false; }
        if (!shape) throw new ArgumentException(I18n.T("err.chain_path", ("path", path ?? "")));
        var parts = shapePath[3..].Split('\\');
        // no empty, "." / ".." or blank segment, no segment Windows would silently trim (trailing dot / space), no device name
        if (parts.Any(s => s.Trim().Trim('.').Length == 0 || s != s.TrimEnd('.', ' ') || s != s.TrimStart(' ')
                           || DeviceNames.Contains(s.Split('.')[0].Trim()))
            || parts.Length < minDepth)
            throw new ArgumentException(I18n.T("err.chain_path", ("path", path ?? "")));
        return p;
    }

    /// <summary>A literal path into the Windows folder or the user profiles (X:\Windows, X:\Users). The computer checks
    /// again with its own folders (another drive, another profile folder).</summary>
    public static bool IsSystemPath(string path)
    {
        if (path.Length < 4 || path[1] != ':') return false;
        var first = path[3..].Split('\\')[0];
        return first.Equals("Windows", StringComparison.OrdinalIgnoreCase) || first.Equals("Users", StringComparison.OrdinalIgnoreCase);
    }

    [GeneratedRegex(@"^(?:S-1-[0-9]{1,10}(?:-[0-9]{1,10}){1,14}|(?:[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}\\)?[A-Za-z0-9][A-Za-z0-9 ._$-]{0,63})$")]
    private static partial Regex ReaderRe();

    /// <summary>Accounts and groups that cover (nearly) everybody: never a reader of a restricted file. The computer checks
    /// the resolved SID again (names are translated there, in any language).</summary>
    public static readonly IReadOnlyList<string> BroadSids =
    [
        "S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-1", "S-1-5-2", "S-1-5-3", "S-1-5-4", "S-1-5-6", "S-1-5-7", "S-1-5-11", "S-1-5-13", "S-1-5-14",
        "S-1-5-15", "S-1-5-113", "S-1-5-1000", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-64-10", "S-1-5-64-14", "S-1-5-64-21", "S-1-5-65-1",
        "S-1-15-2-1", "S-1-15-2-2", "S-1-18-1", "S-1-18-2",
    ];

    private static readonly HashSet<string> BroadNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Everyone", "Users", "Authenticated Users", "Guests", "Interactive", "Domain Users", "Domain Guests", "Domain Computers", "Anonymous Logon",
        // (one-word built-ins like NETWORK or SERVICE could be real account names here: the computer refuses their SIDs)
        "Console Logon", "Terminal Server User", "Remote Interactive Logon", "This Organization",
        "Other Organization", "Local account", "NTLM Authentication", "SChannel Authentication", "Digest Authentication",
        "This Organization Certificate", "All Application Packages", "All Restricted Application Packages",
        "Authentication authority asserted identity", "Service asserted identity",
    };

    /// <summary>A SID string as Windows writes it (no leading zeros): S-1-01-0 is S-1-1-0.</summary>
    private static string CanonicalSid(string sid) =>
        "S-" + string.Join("-", sid.Split('-').Skip(1).Select(n => ulong.Parse(n, System.Globalization.CultureInfo.InvariantCulture)));

    /// <summary>The extra reader of a copy with acl "admins": DOMAIN\name, name or a SID; never a group of (nearly) everybody.</summary>
    public static string? ValidReader(string? reader)
    {
        var r = (reader ?? "").Trim();
        if (r.Length == 0) return null;
        bool shape;
        try { shape = ReaderRe().IsMatch(r); }
        catch (RegexMatchTimeoutException) { shape = false; }
        var bare = r[(r.LastIndexOf('\\') + 1)..];
        var sid = shape && Regex.IsMatch(r, @"^S-1-[0-9]{1,10}(?:-[0-9]{1,10}){1,14}$", RegexOptions.IgnoreCase) ? CanonicalSid(r) : null;
        if (!shape || (sid is not null && (BroadSids.Contains(sid) || Regex.IsMatch(sid, @"^S-1-5-21-\d+-\d+-\d+-51[345]$")))
            || BroadNames.Contains(bare))
            throw new ArgumentException(I18n.T("err.chain_reader", ("reader", r)));
        return sid ?? r;
    }

    private static string ValidScript(string? script)
    {
        var s = (script ?? "").Replace("\r\n", "\n");
        if (s.Trim().Length == 0) throw new ArgumentException(I18n.T("err.chain_script"));
        if (s.Length > MaxScriptChars || s.Contains('\0')) throw new ArgumentException(I18n.T("err.chain_script"));
        return s;
    }

    /// <summary>The message text: one paragraph of at most <see cref="MaxMessageChars"/>; line breaks become spaces,
    /// control characters and double quotes (they would break msg.exe's command line) are replaced, and it never starts
    /// with '/' or '-' (msg.exe would take it for one of its options, e.g. /SERVER:).</summary>
    public static string ValidMessage(string? text) => CleanMessage(text, MaxMessageChars)
        ?? throw new ArgumentException(I18n.T("err.chain_message", ("n", MaxMessageChars)));

    /// <summary>The optional message of a reboot / shutdown step (shutdown.exe /c): the rules of <see cref="ValidMessage"/>,
    /// at most <see cref="MaxPowerMessageChars"/>; null when it is empty (the step shows <see cref="DefaultPowerMessage"/>).</summary>
    public static string? ValidPowerMessage(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        return CleanMessage(text, MaxPowerMessageChars)
               ?? throw new ArgumentException(I18n.T("err.chain_message", ("n", MaxPowerMessageChars)));
    }

    private static string? CleanMessage(string? text, int max)
    {
        var sb = new StringBuilder();
        foreach (var ch in (text ?? "").Replace("\r\n", "\n"))
            sb.Append(ch is '\n' or '\t' ? ' ' : ch == '"' ? '\'' : char.IsControl(ch) || ch is '\u2028' or '\u2029' ? ' ' : ch);
        var t = string.Join(' ', sb.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries)).TrimEnd('\\', ' ').TrimStart('/', '-', ' ');
        return t.Length == 0 || t.Length > max ? null : t;
    }

    /// <summary>The cleaned chain of <paramref name="entry"/>: every step checked, unknown fields dropped. Files must belong
    /// to the package or - with <paramref name="library"/> - to any package of the library (an installation chain uses
    /// the library's files); install needs an .msi / .exe or a Windows update (.msu / .cab). Throws
    /// <see cref="ArgumentException"/> naming the bad step.</summary>
    public static List<PackageStep> ValidateSteps(PackageEntry entry, IEnumerable<PackageStep?>? steps, IEnumerable<PackageEntry>? library = null)
    {
        var lib = library?.ToList() ?? [];
        var list = (steps ?? []).ToList();
        if (list.Count > MaxSteps) throw new ArgumentException(I18n.T("err.chain_many", ("n", MaxSteps)));
        var outp = new List<PackageStep>();
        for (var i = 0; i < list.Count; i++)
        {
            var s = list[i] ?? throw new ArgumentException(I18n.T("err.chain_step", ("n", i + 1), ("why", "empty")));
            try
            {
                outp.Add(Clean(entry, lib, s));
            }
            catch (ArgumentException exc)
            {
                throw new ArgumentException(I18n.T("err.chain_step", ("n", i + 1), ("why", exc.Message)), exc);
            }
        }
        return outp;
    }

    /// <summary>The file of a step: one of the package's own, else one of the library's (never a chain's).</summary>
    public static PackageFile? FindFile(PackageEntry entry, IEnumerable<PackageEntry> library, string? path) =>
        entry.Files.FirstOrDefault(x => x.Path == path)
        ?? library.Where(p => p.Kind != "chain").SelectMany(p => p.Files).FirstOrDefault(x => x.Path == path);

    private static PackageStep Clean(PackageEntry entry, List<PackageEntry> library, PackageStep s)
    {
        var type = (s.Type ?? "").Trim().ToLowerInvariant();
        if (!StepTypes.Contains(type)) throw new ArgumentException($"unknown step type '{s.Type}'");
        var c = new PackageStep { Type = type, ContinueOnError = s.ContinueOnError == true ? true : null };
        PackageFile File()
        {
            var f = FindFile(entry, library, s.File);
            return f ?? throw new ArgumentException(I18n.T("err.chain_file", ("file", s.File ?? "")));
        }
        switch (type)
        {
            case "install":
                var inst = File();
                if (inst.Kind == "secret") throw new ArgumentException(I18n.T("err.dep_file"));
                c.File = inst.Path;
                if (WinUpdate.IsUpdateFile(inst.Path)) break;                    // a Windows update: no switches
                if (Deploy.InstallerKind(inst.Path) is null) throw new ArgumentException(I18n.T("err.dep_file"));
                try { c.Args = Deploy.ValidArgs(s.Args); }
                catch (DeployError exc) { throw new ArgumentException(exc.Message, exc); }
                break;
            case "copy":
                var cf = File();
                c.File = cf.Path;
                c.Path = ValidLocalPath(s.Path);
                c.SystemPath = s.SystemPath == true ? true : null;
                if (c.SystemPath != true && IsSystemPath(c.Path)) throw new ArgumentException(I18n.T("err.chain_syspath", ("path", c.Path)));
                var acl = string.IsNullOrWhiteSpace(s.Acl) ? "inherit" : s.Acl.Trim().ToLowerInvariant();
                if (acl is not ("inherit" or "admins")) throw new ArgumentException($"unknown access setting '{s.Acl}'");
                // a key / password file is never left readable by everybody through the folder's permissions
                if (cf.Kind == "secret" && acl != "admins") throw new ArgumentException(I18n.T("err.chain_secret_acl"));
                c.Acl = acl == "admins" ? acl : null;
                c.Reader = acl == "admins" ? ValidReader(s.Reader) : null;
                c.Overwrite = s.Overwrite == false ? false : null;
                c.Backup = s.Backup == true && c.Overwrite != false ? true : null;
                break;
            case "delete":
                c.Path = ValidLocalPath(s.Path, minDepth: 2);
                break;
            case "powershell":
            case "cmd":
                c.Script = ValidScript(s.Script);
                break;
            case "reboot":
            case "shutdown":
                c.Seconds = Math.Clamp(s.Seconds ?? DefaultPowerDelay, MinPowerDelay, 3600);
                if (type == "reboot") c.Wait = s.Wait != false;
                else c.OnlyIfWoken = s.OnlyIfWoken == true ? true : null;
                c.Text = ValidPowerMessage(s.Text);
                break;
            case "wol":
                c.Seconds = Math.Clamp(s.Seconds ?? DefaultWolWait, 0, 3600);
                break;
            case "wait":
                c.Seconds = Math.Clamp(s.Seconds ?? DefaultWait, 1, MaxWait);
                break;
            case "message":
                c.Text = ValidMessage(s.Text);
                c.Seconds = Math.Clamp(s.Seconds ?? DefaultMessageSeconds, 10, 86400);
                break;
        }
        return c;
    }

    /// <summary>One line describing the step (the deployment list / log).</summary>
    public static string Describe(PackageStep s) => s.Type switch
    {
        "install" => $"install {System.IO.Path.GetFileName(s.File)}" + (string.IsNullOrEmpty(s.Args) ? "" : $" {s.Args}")
                     + (WinUpdate.IsUpdateFile(s.File) ? " (Windows update, DISM)" : ""),
        "wait" => $"wait {s.Seconds}s",
        "message" => $"message to the logged-on users ({s.Seconds}s): {FirstLine(s.Text)}",
        "copy" => $"copy {System.IO.Path.GetFileName(s.File)} -> {s.Path}"
                  + (s.Acl == "admins" ? " (administrators only" + (string.IsNullOrEmpty(s.Reader) ? "" : $" + read: {s.Reader}") + ")" : "")
                  + (s.Overwrite == false ? " (keep an existing file)" : "") + (s.Backup == true ? " (backup)" : "")
                  + (s.SystemPath == true ? " (system folder allowed)" : ""),
        "delete" => $"delete {s.Path}",
        "reboot" => $"reboot in {s.Seconds}s" + (s.Wait == true ? " and wait" : "") + PowerText(s.Text),
        "shutdown" => $"shutdown in {s.Seconds}s" + (s.OnlyIfWoken == true ? " (only if woken by wake on LAN)" : "") + PowerText(s.Text),
        "wol" => $"wake on LAN (wait {s.Seconds}s)",
        "powershell" or "cmd" => $"{s.Type}: {FirstLine(s.Script)}",
        "uninstall" => $"uninstall {s.Path}" + (string.IsNullOrEmpty(s.Args) ? "" : $" (switches for an uninstaller without a quiet command: {s.Args})"),
        _ => s.Type,
    } + (s.ContinueOnError == true ? " [continue on error]" : "");

    private static string PowerText(string? text) => string.IsNullOrEmpty(text) ? "" : $", message: {FirstLine(text)}";

    private static string FirstLine(string? text)
    {
        var l = (text ?? "").Split('\n').Select(x => x.Trim()).FirstOrDefault(x => x.Length > 0) ?? "";
        return l.Length > 60 ? l[..60] + "…" : l;
    }

    // ------------------------------------------------------------------ Wake on LAN
    [GeneratedRegex(@"^[0-9A-Fa-f]{2}([-:]?)[0-9A-Fa-f]{2}(\1[0-9A-Fa-f]{2}){4}$")]
    private static partial Regex MacRe();

    /// <summary>The 102-byte magic packet for <paramref name="mac"/> (6 × 0xFF, then the MAC 16 times); null for a bad MAC.</summary>
    public static byte[]? MagicPacket(string? mac)
    {
        var m = (mac ?? "").Trim();
        if (!MacRe().IsMatch(m)) return null;
        var hex = m.Replace("-", "").Replace(":", "");
        var bytes = Convert.FromHexString(hex);
        if (bytes.All(b => b == 0) || bytes.All(b => b == 0xFF)) return null;
        var packet = new byte[102];
        for (var i = 0; i < 6; i++) packet[i] = 0xFF;
        for (var r = 0; r < 16; r++) bytes.CopyTo(packet, 6 + r * 6);
        return packet;
    }

    /// <summary>Where the magic packet is sent: the limited broadcast, plus the computer's /24 directed broadcast when its
    /// last IPv4 address is known (routers may forward that one to the computer's subnet).</summary>
    public static List<string> WolAddresses(string? lastIp)
    {
        var outp = new List<string> { "255.255.255.255" };
        if (Ipv4.TryParse(lastIp ?? "", out _))
        {
            var parts = lastIp!.Trim().Split('.');
            var directed = $"{parts[0]}.{parts[1]}.{parts[2]}.255";
            if (!outp.Contains(directed)) outp.Add(directed);
        }
        return outp;
    }

    // ------------------------------------------------------------------ the PowerShell run on the target
    /// <summary>Common frame: mark the start, run <paramref name="body"/> (it sets $code / $out, or throws), write
    /// <c>{exit, error, seconds, output}</c> through <paramref name="tmp"/> to <paramref name="out_"/>.</summary>
    private static string Frame(string body, string run, string out_, string tmp) => string.Join("\n",
        "$ErrorActionPreference = 'Stop'",
        $"Set-Content -LiteralPath {Deploy.Q(run)} -Value 'started'",
        "$t0 = Get-Date; $code = $null; $err = ''; $out = ''",
        "try {",
        body,
        "} catch { $err = $_.Exception.Message; if ($code -eq $null) { $code = 1 } }",
        $"if ($out.Length -gt {MaxOutputChars}) {{ $out = $out.Substring($out.Length - {MaxOutputChars}) }}",
        "$o = [ordered]@{ exit = $code; error = $err; seconds = [int]((Get-Date) - $t0).TotalSeconds; output = $out } | ConvertTo-Json -Compress",
        $"[IO.File]::WriteAllText({Deploy.Q(tmp)}, $o)",
        $"Move-Item -LiteralPath {Deploy.Q(tmp)} -Destination {Deploy.Q(out_)} -Force",
        "");

    /// <summary>What a copy step does with the file on the computer (see <see cref="PackageStep"/>).</summary>
    public sealed record CopyOptions(bool AdminsOnly = false, string? Reader = null, bool Overwrite = true, bool Backup = false, bool SystemPath = false)
    {
        public static CopyOptions Of(PackageStep s) =>
            new(s.Acl == "admins", s.Acl == "admins" ? s.Reader : null, s.Overwrite != false, s.Backup == true && s.Overwrite != false, s.SystemPath == true);
    }

    /// <summary>Rights that let somebody replace, rename, delete or re-permission a folder (or what is in it):
    /// Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership, GenericAll. Creating new entries
    /// (WriteData / AppendData, e.g. Users in C:\ and C:\ProgramData) is fine: the copy never opens an existing name.</summary>
    internal const int FolderDangerMask = 0x10000 | 0x40 | 0x40000 | 0x80000 | 0x10000000;

    /// <summary>The PowerShell functions the copy and delete steps share (Windows PowerShell 5.1, as SYSTEM):
    /// <list type="bullet">
    /// <item><c>Resolve-Dir</c>: a {ProgramFiles} / {ProgramFilesX86} / {ProgramData} start becomes the computer's own folder.</item>
    /// <item><c>Test-Folder</c>: a real folder (not a junction / symbolic link), owned by SYSTEM / Administrators /
    /// TrustedInstaller (or a domain admin group), and nobody else may delete, replace or re-permission it.</item>
    /// <item><c>Open-Dir</c>: checks every folder from the drive root down, creating the missing ones one at a time
    /// and checking each right after it is made, so a folder a user planted (or swapped for a junction) on the way
    /// stops the step before anything is written through it.</item>
    /// </list></summary>
    internal static string FolderGuard() => string.Join("\n",
        "  function Resolve-Dir([string]$d) {",
        "    $pf = $env:ProgramW6432; if (-not $pf) { $pf = $env:ProgramFiles }",
        "    $px = ${env:ProgramFiles(x86)}; if (-not $px) { $px = $pf }",
        "    $tk = @{ '{programfiles}' = $pf; '{programfilesx86}' = $px; '{programdata}' = $env:ProgramData }",
        "    if ($d.StartsWith('{')) {",
        "      $i = $d.IndexOf('}'); $k = $d.Substring(0, $i + 1).ToLowerInvariant()",
        "      if (-not $tk.ContainsKey($k) -or -not $tk[$k]) { throw ('unknown folder: ' + $k) }",
        "      $d = $tk[$k].TrimEnd('\\') + $d.Substring($i + 1)",
        "    }",
        "    $d = $d.TrimEnd('\\')",
        "    if ($d -notmatch '^[A-Za-z]:\\\\[^\\\\]' -or $d -match '\\\\\\.{1,2}(\\\\|$)') { throw ('not a local folder: ' + $d) }",
        "    return $d",
        "  }",
        "  function Test-AdminSid([string]$s) {",
        "    ($s -eq 'S-1-5-18') -or ($s -eq 'S-1-5-32-544') -or ($s -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') -or ($s -match '^S-1-5-21-\\d+-\\d+-\\d+-(500|512|519)$')",
        "  }",
        "  function Test-Folder([string]$p) {",
        "    $it = Get-Item -LiteralPath $p -Force -ErrorAction Stop",
        "    if (-not $it.PSIsContainer) { throw ('not a folder: ' + $p) }",
        "    if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ('a junction or symbolic link, not a real folder: ' + $p) }",
        "    $acl = Get-Acl -LiteralPath $p",
        "    $own = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value",
        "    if (-not (Test-AdminSid $own)) { throw ('owned by ' + $own + ', not by an administrator: ' + $p) }",
        "    foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {",
        "      if ($r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }",
        "      if ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }",
        "      $sid = $r.IdentityReference.Value",
        "      if (Test-AdminSid $sid) { continue }",
        $"      if ($r.FileSystemRights.value__ -band {FolderDangerMask}) {{ throw ('not only administrators can delete, replace or change ' + $p + ' (' + $sid + ': ' + $r.FileSystemRights + ')') }}",
        "    }",
        "  }",
        "  function Open-Dir([string]$d, [bool]$create) {",
        "    $cur = $d.Substring(0, 2) + '\\'",
        "    Test-Folder $cur",
        "    foreach ($s in $d.Substring(3).Split('\\')) {",
        "      $cur = $cur.TrimEnd('\\') + '\\' + $s",
        "      if (-not (Test-Path -LiteralPath $cur)) {",
        "        if (-not $create) { return $false }",
        "        [void][IO.Directory]::CreateDirectory($cur)",
        "      }",
        "      Test-Folder $cur",
        "    }",
        "    return $true",
        "  }",
        // can somebody other than the administrators create files in the folder (Users in a ProgramData subfolder)?
        "  function Test-OthersCreate([string]$p) {",
        "    foreach ($r in (Get-Acl -LiteralPath $p).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {",
        "      if ($r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }",
        "      if ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }",
        "      if (Test-AdminSid $r.IdentityReference.Value) { continue }",
        "      if ($r.FileSystemRights.value__ -band 0x50000002) { return $true }",
        "    }",
        "    return $false",
        "  }",
        "  function Test-PlainFile([string]$p) {",
        "    $i = Get-Item -LiteralPath $p -Force -ErrorAction Stop",
        "    if ($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw ('not a plain file: ' + $p) }",
        "  }");

    /// <summary>Copy the uploaded file into <paramref name="destDir"/> as <paramref name="name"/>, as safely as SYSTEM can:
    /// <list type="number">
    /// <item>the folder (a {ProgramFiles}-style start resolved on the computer) is checked from the drive root down
    /// (<see cref="FolderGuard"/>); the Windows folder and the user profiles are refused unless the step allows them;</item>
    /// <item>the file is first written under a random temporary name in that folder - created new, never opened
    /// through an existing name - with its final permissions from the start (administrators only: SYSTEM and
    /// Administrators, plus the reader, inheritance off; otherwise the folder's inherited ones), and its SHA-256 checked;</item>
    /// <item>an existing file must be a plain file (not a folder or link); its content is copied into a new
    /// &lt;name&gt;.admiral-bak if asked (with the new file's permissions), its directory entry removed, and the
    /// temporary file renamed into place - an existing file is never written through, so a hard link a user planted
    /// cannot redirect the write;</item>
    /// <item>the SHA-256 is checked once more at the final name.</item>
    /// </list></summary>
    public static string CopyScript(string src, string destDir, string name, string sha256, CopyOptions opt, string run, string out_, string tmp)
    {
        static string B(bool v) => v ? "$true" : "$false";
        return Frame(string.Join("\n",
            FolderGuard(),
            $"  $src = {Deploy.Q(src)}; $name = {Deploy.Q(name)}; $want = {Deploy.Q(sha256.ToLowerInvariant())}",
            $"  $adminsOnly = {B(opt.AdminsOnly)}; $reader = {Deploy.Q(opt.Reader ?? "")}; $overwrite = {B(opt.Overwrite)}; $backup = {B(opt.Backup)}; $systemOk = {B(opt.SystemPath)}",
            $"  $dir = Resolve-Dir {Deploy.Q(destDir)}",
            "  if (-not $systemOk) {",
            "    $roots = @($env:SystemRoot)",
            "    $pd = (Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList' -ErrorAction SilentlyContinue).ProfilesDirectory",
            "    if ($pd) { $roots += [Environment]::ExpandEnvironmentVariables([string]$pd) }",
            "    foreach ($r in $roots) {",
            "      $r = ([string]$r).TrimEnd('\\')",
            "      if ($r -and ($dir -eq $r -or $dir.StartsWith($r + '\\', [StringComparison]::OrdinalIgnoreCase))) { throw ('the Windows folder or a user profile, not allowed for this step: ' + $dir) }",
            "    }",
            "  }",
            // the extra reader: resolved here (names in any language), never a group of (nearly) everybody
            "  $readerSid = $null",
            "  if ($reader) {",
            "    if ($reader -match '^S-1-') { $readerSid = New-Object Security.Principal.SecurityIdentifier($reader) }",
            "    else { $readerSid = (New-Object Security.Principal.NTAccount($reader)).Translate([Security.Principal.SecurityIdentifier]) }",
            $"    $broad = @({string.Join(", ", BroadSids.Select(Deploy.Q))})",
            "    if ($broad -contains $readerSid.Value -or $readerSid.Value -match '^S-1-5-21-\\d+-\\d+-\\d+-51[345]$') { throw ('too broad a reader for a restricted file: ' + $reader) }",
            "  }",
            "  $sec = $null",
            "  if ($adminsOnly) {",
            "    $sec = New-Object Security.AccessControl.FileSecurity",
            "    $sec.SetAccessRuleProtection($true, $false)",
            "    foreach ($a in @('S-1-5-18', 'S-1-5-32-544')) { $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($a)), 'FullControl', 'Allow'))) }",
            "    if ($readerSid) { $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($readerSid, 'ReadAndExecute', 'Allow'))) }",
            "  }",
            "  function New-File([string]$p) {",
            "    if ($sec) { return New-Object IO.FileStream($p, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 65536, [IO.FileOptions]::None, $sec) }",
            "    return New-Object IO.FileStream($p, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)",
            "  }",
            "  function Copy-Into([string]$from, [string]$to) {",
            "    $i = [IO.File]::OpenRead($from)",
            "    try { $o = New-File $to; try { $i.CopyTo($o) } finally { $o.Dispose() } } finally { $i.Dispose() }",
            "  }",
            "  function Get-Sha([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }",
            // the existing file is read for the backup through a handle that shares no delete (its name cannot be removed
            // or swapped meanwhile) and only when it has this one name: a hard link a user planted to a file only SYSTEM
            // can read would otherwise have its content copied into a backup the folder lets the user read
            "  function Copy-Backup([string]$from, [string]$to) {",
            "    $i = New-Object IO.FileStream($from, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)",
            "    try {",
            "      $it = Get-Item -LiteralPath $from -Force -ErrorAction Stop",
            "      if ($it.PSIsContainer -or ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $it.LinkType) { throw ('a link (more than one name), not backed up: ' + $from) }",
            "      $o = New-File $to; try { $i.CopyTo($o) } finally { $o.Dispose() }",
            "    } finally { $i.Dispose() }",
            "  }",
            "  [void](Open-Dir $dir $true)",
            "  $dest = $dir + '\\' + $name",
            "  $bak = $dest + '.admiral-bak'",
            "  $part = $dir + '\\.' + $name + '.' + [guid]::NewGuid().ToString('N') + '.admiral-tmp'",
            "  $note = @()",
            "  try {",
            "    $exists = Test-Path -LiteralPath $dest",
            "    if ($exists) { Test-PlainFile $dest }",
            "    if ($exists -and -not $overwrite) {",
            // where others may create files, a file there may be theirs: it is kept only when an administrator owns it
            // and it has no other name (a planted hard link), else the step stops (nothing is replaced either)
            "      if (Test-OthersCreate $dir) {",
            "        $eo = (Get-Acl -LiteralPath $dest).GetOwner([Security.Principal.SecurityIdentifier]).Value",
            "        if (-not (Test-AdminSid $eo)) { throw ('the existing file is owned by ' + $eo + ', not by an administrator, and others can create files in this folder: it is not kept as the step''s file - check it, delete it or let the step replace it: ' + $dest) }",
            "        if ((Get-Item -LiteralPath $dest -Force).LinkType) { throw ('the existing file has another name too (a hard link), not kept: ' + $dest) }",
            "      }",
            "      $out = 'Already there, kept as it is (the step does not replace it): ' + $dest",
            "    } else {",
            "      Copy-Into $src $part",
            "      $h = Get-Sha $part",
            "      if ($h -ne $want) { throw ('SHA-256 mismatch after copy: ' + $h) }",
            "      if ($exists) {",
            "        if ((Get-Sha $dest) -eq $want) { $note += 'same content as before' }",
            "        if ($backup) {",
            "          if (Test-Path -LiteralPath $bak) { Test-PlainFile $bak; [IO.File]::Delete($bak) }",
            "          Copy-Backup $dest $bak",
            "          $note += 'the previous file is kept as ' + $bak",
            "        }",
            "        try { [IO.File]::Delete($dest) } catch { throw ('the existing file cannot be replaced (read-only or in use?): ' + $_.Exception.Message) }",
            "      }",
            "      [IO.File]::Move($part, $dest)",
            "      $h = Get-Sha $dest",
            "      if ($h -ne $want) { throw ('SHA-256 mismatch at the destination: ' + $h) }",
            "      if ($adminsOnly) { $note += 'access: administrators only' + $(if ($readerSid) { ', read: ' + $reader } else { '' }) }",
            "      $out = 'Copied to ' + $dest + $(if ($note.Count) { ' (' + ($note -join '; ') + ')' } else { '' })",
            "    }",
            "    $code = 0",
            "  } finally {",
            "    if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }",
            "  }"), run, out_, tmp);
    }

    /// <summary>Delete one file (never a folder; a missing file is not an error). The folders on the way are checked like
    /// the copy's (<see cref="FolderGuard"/>): a folder a user could swap for a junction would let SYSTEM delete a file
    /// somewhere else.</summary>
    public static string DeleteScript(string path, string run, string out_, string tmp) => Frame(string.Join("\n",
        FolderGuard(),
        $"  $p = Resolve-Dir {Deploy.Q(path)}",
        "  $parent = $p.Substring(0, $p.LastIndexOf('\\'))",
        "  if ($parent.Length -lt 3) { throw ('not a file in a folder: ' + $p) }",
        "  if (-not (Open-Dir $parent $false)) { $out = 'Not present: ' + $p }",
        "  else {",
        // a file-only delete: a folder or junction swapped in after the check makes it fail instead of removing a folder
        "    $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue",
        "    if (-not $i) { $out = 'Not present: ' + $p }",
        "    elseif ($i.PSIsContainer) { throw ('is a folder, not a file: ' + $p) }",
        "    else {",
        "      if ($i.Attributes -band [IO.FileAttributes]::ReadOnly) { $i.Attributes = $i.Attributes -band -bnot [IO.FileAttributes]::ReadOnly }",
        "      [IO.File]::Delete($p); $out = 'Deleted ' + $p",
        "    }",
        "  }",
        "  $code = 0"), run, out_, tmp);

    /// <summary>Run the uploaded script file (PowerShell or cmd) and keep its output and exit code.</summary>
    public static string ScriptRunner(string kind, string userFile, string run, string out_, string tmp)
    {
        var call = kind == "cmd"
            ? $"  $out = (& cmd.exe /d /c {Deploy.Q(userFile)} 2>&1 | Out-String)"
            : $"  $out = (& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {Deploy.Q(userFile)} 2>&1 | Out-String)";
        return Frame(string.Join("\n", "  $ErrorActionPreference = 'Continue'", call, "  $code = $LASTEXITCODE",
                                 "  if ($code -eq $null) { $code = 0 }"), run, out_, tmp);
    }

    /// <summary>Remove a program as SYSTEM. <paramref name="namesFile"/> (UTF-8, one per line) holds the exact display names
    /// the inventory reported for it; they are data, never script text. Every matching entry of the computer's own
    /// uninstall register is removed: an MSI product with <c>msiexec /x {code} /qn /norestart</c>, anything else with its
    /// QuietUninstallString, or its UninstallString plus <paramref name="args"/> (the uninstaller's silent switches). An entry
    /// with neither is refused rather than started with a window nobody can answer. Exit code: 0, 3010 (restart needed) or
    /// the first failure; 1605 (not installed) counts as done. Nothing found: 0, "not installed".</summary>
    public static string UninstallScript(string namesFile, string args, string run, string out_, string tmp)
    {
        args = Deploy.ValidArgs((args ?? "").Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' '));
        return Frame(string.Join("\n",
            $"  $want = @([IO.File]::ReadAllLines({Deploy.Q(namesFile)}, [Text.Encoding]::UTF8) | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ }})",
            $"  $extra = {Deploy.Q(args)}",
            "  $keys = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
            "  function Find-Entries { @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and ($want -contains ([string]$_.DisplayName).Trim()) -and -not $_.ParentKeyName }) }",
            "  function Run-Line($line) {",
            "    $p = Start-Process -FilePath $env:ComSpec -ArgumentList @('/d', '/s', '/c', ('\"' + $line + '\"')) -Wait -PassThru -WindowStyle Hidden",
            "    [int]$p.ExitCode",
            "  }",
            "  $hits = Find-Entries",
            "  $lines = @(); $code = 0; $fail = $null; $reboot = $false",
            "  if ($hits.Count -eq 0) { $lines += 'Not installed: nothing to remove' }",
            "  foreach ($h in $hits) {",
            "    $id = [string]$h.PSChildName; $u = [string]$h.UninstallString; $qu = [string]$h.QuietUninstallString; $label = ([string]$h.DisplayName + ' ' + [string]$h.DisplayVersion).Trim()",
            "    if ($id -match '^\\{[0-9A-Fa-f-]{36}\\}$' -and ($h.WindowsInstaller -eq 1 -or $u -match 'msiexec')) {",
            "      $lines += \"${label}: msiexec /x $id /qn /norestart\"",
            "      $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\\msiexec.exe') -ArgumentList @('/x', $id, '/qn', '/norestart') -Wait -PassThru -WindowStyle Hidden",
            "      $c = [int]$p.ExitCode",
            "    } elseif ($qu) { $lines += \"${label}: $qu $extra\".TrimEnd(); $c = Run-Line (($qu + ' ' + $extra).Trim()) }",
            "    elseif ($u -and $extra) { $lines += \"${label}: $u $extra\"; $c = Run-Line ($u + ' ' + $extra) }",
            "    else { $lines += \"${label}: no silent uninstall command is registered; give the uninstaller's silent switches (e.g. /S)\"; $c = 1 }",
            "    if ($c -eq 1605) { $c = 0 }",
            "    $lines += \"  exit code $c\"",
            "    if ($c -eq 3010 -or $c -eq 1641) { $reboot = $true } elseif ($c -ne 0 -and $fail -eq $null) { $fail = $c }",
            "  }",
            "  if ($hits.Count -gt 0 -and $fail -eq $null) {",
            "    Start-Sleep -Seconds 3",
            "    $left = Find-Entries",
            "    if ($left.Count -gt 0) { $lines += ('Still listed: ' + (($left | ForEach-Object { [string]$_.DisplayName }) -join ', ') + ' (the uninstaller may still be running or wait for a restart)') }",
            "  }",
            "  $out = $lines -join \"`n\"",
            "  $code = $(if ($fail -ne $null) { $fail } elseif ($reboot) { 3010 } else { 0 })"), run, out_, tmp);
    }

    /// <summary>The display names an uninstall looks for, as the file sent with it (UTF-8, one per line).</summary>
    public static byte[] NamesFileBytes(IEnumerable<string> names) =>
        new UTF8Encoding(false).GetBytes(string.Join("\n", names.Select(n => n.Replace('\r', ' ').Replace('\n', ' ').Trim()).Where(n => n.Length > 0)) + "\n");

    /// <summary>Show the message in <paramref name="textFile"/> (UTF-8) to every user logged on to the computer
    /// (msg.exe *, for <paramref name="seconds"/>). No logged-on user is not an error: there is nobody to tell.</summary>
    public static string MessageScript(string textFile, int seconds, string run, string out_, string tmp) => Frame(string.Join("\n",
        $"  $m = [IO.File]::ReadAllText({Deploy.Q(textFile)}, [Text.Encoding]::UTF8).Trim()",
        "  $s = @(Get-CimInstance Win32_Process -Filter \"Name='explorer.exe'\" -ErrorAction SilentlyContinue)",
        "  if ($s.Count -eq 0) { $code = 0; $out = 'No user is logged on: the message was not shown' }",
        "  else {",
        "    $ErrorActionPreference = 'Continue'",
        $"    $r = (& \"$env:SystemRoot\\System32\\msg.exe\" '*' '/TIME:{Math.Clamp(seconds, 10, 86400).ToString(CultureInfo.InvariantCulture)}' $m 2>&1 | Out-String).Trim()",
        "    $code = $LASTEXITCODE; if ($code -eq $null) { $code = 0 }",
        "    $out = 'Shown in ' + $s.Count + ' session(s)' + $(if ($r) { ': ' + $r } else { '' })",
        "  }"), run, out_, tmp);

    /// <summary>The message as the file sent along (UTF-8, no BOM).</summary>
    public static byte[] MessageFileBytes(string text) => new UTF8Encoding(false).GetBytes(text);

    /// <summary>shutdown.exe /r or /s after <paramref name="seconds"/> (planned, forced) with the message of
    /// <paramref name="textFile"/> (UTF-8, sent along) or <see cref="DefaultPowerMessage"/>. The text is never part of the
    /// script: it is read into a variable and handed to shutdown.exe as one argument; what could break the argument
    /// (control characters, double quotes, a trailing backslash) is removed again on the computer.</summary>
    public static string PowerScript(bool reboot, int seconds, string run, string out_, string tmp, string? textFile = null) => Frame(string.Join("\n",
        textFile is null
            ? $"  $m = {Deploy.Q(DefaultPowerMessage)}"
            : $"  $m = [IO.File]::ReadAllText({Deploy.Q(textFile)}, [Text.Encoding]::UTF8)",
        "  $m = ($m -replace '[\\x00-\\x1f\\x7f\"\\u2028\\u2029]', ' ')",
        // cap first, then trim: a cut must not leave a trailing backslash (it would escape the closing quote)
        $"  if ($m.Length -gt {MaxPowerMessageChars}) {{ $m = $m.Substring(0, {MaxPowerMessageChars}) }}",
        "  $m = ($m -replace '^[\\s/-]+', '') -replace '[\\s\\\\]+$', ''",
        $"  if ($m.Length -eq 0) {{ $m = {Deploy.Q(DefaultPowerMessage)} }}",
        $"  $out = (& shutdown.exe {(reboot ? "/r" : "/s")} /f /t {Math.Clamp(seconds, MinPowerDelay, 3600).ToString(CultureInfo.InvariantCulture)} /d p:4:1 /c $m 2>&1 | Out-String)",
        "  $code = $LASTEXITCODE"), run, out_, tmp);

    /// <summary>The user's cmd script as a file: no echo, UTF-8 code page, CRLF line ends.</summary>
    public static byte[] CmdFileBytes(string script) =>
        Encoding.UTF8.GetBytes("@echo off\r\nchcp 65001 >nul\r\n" + script.Replace("\r\n", "\n").Replace("\n", "\r\n") + "\r\n");

    /// <summary>A file to send along: the local file (hashed while sent and checked against <paramref name="Sha256"/>) or bytes.</summary>
    public sealed record Payload(string Suffix, string? LocalPath = null, byte[]? Bytes = null, string? Sha256 = null);

    /// <summary>Run one PowerShell <paramref name="buildScript"/> as SYSTEM on <paramref name="host"/> with the
    /// <paramref name="payloads"/> next to it (their remote paths are passed to the builder by suffix). The flow and the
    /// cleanup are the installer's (<see cref="Deploy.DeployOne"/>). Throws <see cref="Unreachable"/> /
    /// <see cref="DeployError"/>; a script that ran is a result (exit code, error, output).</summary>
    public static RemoteRunResult RunRemote(string host, SmbCreds creds, CollectSettings cfg, IReadOnlyList<Payload> payloads,
                                            Func<IReadOnlyDictionary<string, string>, string, string, string, string> buildScript,
                                            Action<string, int?> onStep, int timeoutSeconds = 600, PdqBackend? backend = null,
                                            IReadOnlyList<string>? scratch = null, string? progressSuffix = null, Action<string>? onProgress = null,
                                            bool requireEncryption = false)
    {
        try { Remote.ValidateHost(host); }
        catch (CollectError exc) { throw new DeployError(exc.Message, exc); }
        try { backend ??= PdqBackend.Default(); }
        catch (CollectError exc) { throw new DeployError(exc.Message, exc); }

        var tag = Remote.NewTag();
        var svc = $"ADmiral_{tag}";
        var names = new Dictionary<string, string>();
        foreach (var s in new[] { "ps1", "out", "tmp", "run", "log" }) names[s] = Pdq.SharePath(tag, "." + s);
        var shared = payloads.ToDictionary(p => p.Suffix, p => Pdq.SharePath(tag, p.Suffix));
        // files the script itself creates (progress, logs): their paths are passed like the payloads' and removed at the end
        foreach (var sfx in scratch ?? []) shared.TryAdd(sfx, Pdq.SharePath(tag, sfx));
        var remote = shared.ToDictionary(kv => kv.Key, kv => Pdq.RemotePath(kv.Value));
        var script = buildScript(remote, Pdq.RemotePath(names["run"]), Pdq.RemotePath(names["out"]), Pdq.RemotePath(names["tmp"]));
        var inner = $"powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass -File \"{Pdq.RemotePath(names["ps1"])}\" " +
                    $"> \"{Pdq.RemotePath(names["log"])}\" 2>&1 < nul";
        var command = Pdq.StartIn(tag, inner);
        string[] files = [.. shared.Values, .. names.Values];

        onStep("connecting", null);
        IRemoteSession sess;
        try
        {
            sess = backend.Files.Connect(host, creds, cfg.SmbTimeout);
        }
        catch (Exception exc) when (exc is not OutOfMemoryException)
        {
            if (Deploy.IsUnreachable(exc)) throw new Unreachable($"SMB {exc.GetType().Name}: {exc.Message}", exc);
            throw new DeployError($"SMB {exc.GetType().Name}: {exc.Message}", exc);
        }
        var started = false;
        JsonObject? got = null;
        var logText = "";
        try
        {
            try
            {
                // a secret file goes over an encrypted SMB connection only: nothing is sent on a plain one
                if (requireEncryption && sess.Encrypted() != true) throw new DeployError(I18n.T("err.smb_not_encrypted", ("host", host)));
                onStep("copying", 0);
                Pdq.MakeRunDir(sess, tag);
                foreach (var p in payloads)
                {
                    if (p.LocalPath is { } local)
                    {
                        using var source = new FileStream(local, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16);
                        using var hashing = new HashingReadStream(source);
                        var last = -1;
                        sess.PutLocal(shared[p.Suffix], hashing, (sent, total) =>
                        {
                            var pct = total > 0 ? (int)(sent * 100 / total) : 100;
                            if (pct != last) onStep("copying", last = pct);
                        });
                        if (!string.IsNullOrEmpty(p.Sha256) && !string.Equals(hashing.HashHex(), p.Sha256, StringComparison.OrdinalIgnoreCase))
                            throw new DeployError(I18n.T("err.dep_hash", ("file", Path.GetFileName(local))));
                    }
                    else sess.PutFile(shared[p.Suffix], p.Bytes ?? []);
                }
                sess.PutFile(names["ps1"], Pdq.ScriptBytes(script));
                onStep("starting", null);
                backend.Services.RunCommand(host, creds, command, svc);
                started = true;
            }
            catch (Exception exc) when (exc is not OutOfMemoryException and not DeployError)
            {
                throw new DeployError($"{exc.GetType().Name}: {exc.Message}", exc);
            }
            var clock = backend.Clock;
            var deadline = clock.Elapsed + TimeSpan.FromSeconds(Math.Max(30, timeoutSeconds));
            var seenRun = false;
            var nextProgress = TimeSpan.Zero;
            void ReadProgress()
            {
                if (onProgress is null || progressSuffix is null || !shared.TryGetValue(progressSuffix, out var prg)) return;
                try
                {
                    var data = sess.ReadFile(prg, Deploy.MaxResultBytes);
                    if (data.Length > 0) onProgress(Encoding.UTF8.GetString(data));
                }
                catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogDebug(exc, "Chain: no progress yet"); }
            }
            while (clock.Elapsed < deadline)
            {
                if (!seenRun)
                {
                    try { seenRun = sess.FileExists(names["run"]); }
                    catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogDebug(exc, "Chain: ignored error"); }
                    if (seenRun) onStep("running", null);
                }
                if (seenRun && clock.Elapsed >= nextProgress)
                {
                    ReadProgress();
                    nextProgress = clock.Elapsed + TimeSpan.FromSeconds(5);
                }
                try
                {
                    var data = sess.ReadFile(names["out"], Deploy.MaxResultBytes);
                    if (data.Length > 0 && Encoding.UTF8.GetString(data).Trim().Length > 0)
                    {
                        got = Collector.ParseJson(data, 8) as JsonObject ?? throw new FormatException("not a JSON object");
                        break;
                    }
                }
                catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogDebug(exc, "Chain: no result yet"); }
                clock.Sleep(TimeSpan.FromSeconds(1));
            }
            ReadProgress();                                                  // the last lines (or what there is on a timeout)
            if (got is null) throw new DeployError($"the step did not finish within {timeoutSeconds}s");
            try
            {
                var t = Encoding.UTF8.GetString(sess.ReadFile(names["log"], Deploy.MaxLogBytes)).Trim();
                logText = t.Length > 1500 ? t[^1500..] : t;
            }
            catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogDebug(exc, "Chain: no script log"); }
        }
        finally
        {
            onStep("cleanup", null);
            foreach (var path in files.Reverse())
            {
                try { sess.DeleteFile(path); }
                catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogDebug(exc, "Chain: could not delete a file"); }
            }
            Pdq.RemoveRunDir(sess, tag);
            try { sess.Dispose(); }
            catch (Exception exc) when (exc is not OutOfMemoryException) { Log.Logger.LogDebug(exc, "Chain: ignored error"); }
            if (started) Pdq.RunSelfCheck(backend, host, creds, svc, tag, files, cfg, null);
        }
        static string S(JsonNode? n) => n is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : "";
        var output = S(got["output"]).Trim();
        if (logText.Length > 0) output = output.Length > 0 ? output + "\n" + logText : logText;
        return new RemoteRunResult(Collector.Int(got["exit"]), S(got["error"]).Trim(), output, Collector.Int(got["seconds"]), S(got["state"]).Trim());
    }
}
