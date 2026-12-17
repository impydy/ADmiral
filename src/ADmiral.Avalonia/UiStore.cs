using System.Text.Json;
using System.Text.Json.Nodes;
using ADmiral.Core;
using Microsoft.Extensions.Logging;

namespace ADmiral.Ui;

/// <summary>What the window remembers per Windows user (selected page and tree node, columns, sorting, the last report's layout and filter): the counterpart of
/// the web UI's localStorage. Never secrets.</summary>
internal sealed class UiStore(string? path)
{
    private readonly JsonObject _values = Read(path);

    /// <summary>%LOCALAPPDATA%\ADmiral\ui.json (private to the user); elsewhere in the data folder.</summary>
    public static string PathFor(string home, DesktopEnv env) =>
        Path.Combine(env.IsWindows && env.GetEnv("LOCALAPPDATA") is { Length: > 0 } local ? Path.Combine(local, DesktopLogic.AppName) : home, "ui.json");

    private static JsonObject Read(string? path)
    {
        try
        {
            if (path is not null && File.Exists(path) && new FileInfo(path).Length < 1024 * 1024)
                return JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? [];
        }
        catch (Exception exc) when (exc is IOException or UnauthorizedAccessException or JsonException)
        {
            Log.Logger.LogWarning("Window state not readable, starting with the defaults: {Error}", exc.Message);
        }
        return [];
    }

    public T Get<T>(string key, T fallback)
    {
        try { return _values[key] is { } n ? n.Deserialize<T>() ?? fallback : fallback; }
        catch (JsonException) { return fallback; }
    }

    public void Set<T>(string key, T value)
    {
        _values[key] = JsonSerializer.SerializeToNode(value);
        if (path is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path + ".tmp", _values.ToJsonString());
            File.Move(path + ".tmp", path, overwrite: true);
        }
        catch (Exception exc) when (exc is IOException or UnauthorizedAccessException)
        {
            Log.Logger.LogWarning("Window state not saved: {Error}", exc.Message);
        }
    }
}
