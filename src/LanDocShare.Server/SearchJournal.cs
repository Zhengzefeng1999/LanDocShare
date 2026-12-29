using System.Text.Json;
using LanDocShare.Core.Discovery;

namespace LanDocShare.Server;

// 本机最近七个自然日的逐节点统计。只写固定字段，不记录检索词、文件名或地址。
internal sealed class SearchJournal(string directory)
{
    private sealed record Entry(DateTimeOffset At, SearchTrace Trace);
    private readonly object _sync = new();
    private DateOnly _lastCleanup;
    private string PathFor(DateOnly date) => Path.Combine(directory, $"search-{date:yyyyMMdd}.jsonl");
    public bool Incomplete { get; private set; }

    public void Append(IEnumerable<SearchTrace> traces)
    {
        var now = DateTimeOffset.Now;
        var day = DateOnly.FromDateTime(now.DateTime);
        var rows = traces.Select(t => JsonSerializer.Serialize(new Entry(now, t))).ToList();
        if (rows.Count == 0) return;
        try
        {
            lock (_sync)
            {
                Directory.CreateDirectory(directory);
                File.AppendAllLines(PathFor(day), rows);
                if (_lastCleanup == day) return;
                foreach (var path in Directory.EnumerateFiles(directory, "search-????????.jsonl"))
                {
                    var name = Path.GetFileNameWithoutExtension(path);
                    if (name.Length == 15 && DateOnly.TryParseExact(name[7..], "yyyyMMdd",
                        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var date)
                        && date < day.AddDays(-6))
                        File.Delete(path);
                }
                _lastCleanup = day;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Incomplete = true; }
    }

    private sealed class Counts
    {
        public int Total, Answered, Timeout, Denied, Retries, Queued, Limited;
        public long Elapsed;
        public DateTimeOffset Last;
    }

    public object Summarize(IReadOnlyDictionary<string, string> online, IReadOnlyList<object>? reachabilityNodes = null)
    {
        var day = DateOnly.FromDateTime(DateTime.Today);
        var groups = new Dictionary<string, Counts>();
        bool incomplete = Incomplete;
        for (int i = 0; i < 7; i++)
        {
            var path = PathFor(day.AddDays(-i));
            if (!File.Exists(path)) continue;
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                while (reader.ReadLine() is { } line)
                {
                    Entry? entry;
                    try { entry = JsonSerializer.Deserialize<Entry>(line); }
                    catch (JsonException) { incomplete = true; continue; }
                    if (entry?.Trace is not { } t || string.IsNullOrEmpty(t.LibKey)) { incomplete = true; continue; }
                    if (!groups.TryGetValue(t.LibKey, out var count)) groups[t.LibKey] = count = new();
                    count.Total++;
                    if (t.ErrorType == "") { count.Answered++; count.Elapsed += t.ElapsedMs; }
                    if (t.ErrorType == "timeout") count.Timeout++;
                    if (t.ErrorType is "auth" or "forbidden") count.Denied++;
                    if (t.ErrorType == "rate_limited") count.Limited++;
                    if (t.ErrorType == "queue_timeout") count.Queued++;
                    count.Retries += t.RetryCount;
                    if (entry.At > count.Last) count.Last = entry.At;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { incomplete = true; }
        }
        foreach (var key in online.Keys) groups.TryAdd(key, new());
        var nodes = groups.OrderByDescending(x => x.Value.Total).Select(pair =>
        {
            var c = pair.Value;
            return new
            {
                libKey = pair.Key, name = online.GetValueOrDefault(pair.Key, pair.Key),
                online = online.ContainsKey(pair.Key), total = c.Total, answered = c.Answered,
                avgMs = c.Answered > 0 ? (long?)Math.Round((double)c.Elapsed / c.Answered) : null,
                timeout = c.Timeout, denied = c.Denied, queued = c.Queued, limited = c.Limited,
                retries = c.Retries, last = c.Total > 0 ? (DateTimeOffset?)c.Last : null
            };
        }).ToList();
        return new
        {
            incomplete,
            nodes,
            reachabilityNodes = reachabilityNodes ?? []
        };
    }
}
