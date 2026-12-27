using System.Diagnostics;
using System.Net;
using System.Text.Json;

namespace LanDocShare.Core.Discovery;

public sealed record SearchFailure(string LibKey, string ErrorType);

// 仅把粗粒度分类给查询端，状态码和诊断详情留在发起端本机。
public sealed record SearchTrace(
    string RequestId, string Channel, string LibKey, int QueueMs,
    int ElapsedMs, int? HttpStatus, string ErrorType, string ErrorReason, int RetryCount, int ResultCount)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public SearchFailure? Failure => ErrorType == "" ? null : new(LibKey, ErrorType);
}

public sealed class PeerSearchAttempt(string requestId, string channel, string libKey, int queueMs)
{
    public const string Header = "X-LanDoc-Request-Id";
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private int? _status;
    private int _retry;
    private string _reason = "";

    public static string ReasonCode(string? reason) => reason switch
    {
        "ip not registered" => "source_unrecognized",
        "ip mismatch for name" => "identity_mismatch",
        "name not registered" => "name_unrecognized",
        "name has no IP registered" => "no_binding",
        "department roster empty" => "roster_empty",
        "rate_limited" => "rate_limited",
        _ => ""
    };

    public static string Classify(int status) => status switch
    {
        401 => "auth", 403 => "forbidden", 429 => "rate_limited",
        >= 500 => "service", _ => "http"
    };

    public SearchTrace Finish(string errorType, int hits = 0) =>
        new(requestId, channel, libKey, queueMs, (int)_clock.ElapsedMilliseconds, _status,
            errorType, _reason, _retry, hits);

    // 只补查已经结束的瞬时故障。保持原始截止时间，每次重新构造并签名。
    public async Task<HttpResponseMessage> SendAsync(HttpClient client, Func<HttpRequestMessage> create,
        TimeSpan remaining, CancellationToken ct, bool allowRetry = true)
    {
        bool CanRetry() => allowRetry && _retry == 0 && !ct.IsCancellationRequested
            && remaining - _clock.Elapsed >= TimeSpan.FromMilliseconds(750);
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            using var request = create();
            request.Headers.TryAddWithoutValidation(Header, requestId);
            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(request, ct).ConfigureAwait(false);
            }
            catch (HttpRequestException e) when (CanRetry() &&
                e.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.ResponseEnded)
            {
                _retry++;
                await Task.Delay(100, ct).ConfigureAwait(false);
                continue;
            }
            if (CanRetry() && response.StatusCode is (HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable)
                && !response.Headers.Contains("Retry-After"))
            {
                response.Dispose();
                _retry++;
                await Task.Delay(100, ct).ConfigureAwait(false);
                continue;
            }
            _status = (int)response.StatusCode;
            if (_status is 401 or 403 && response.Content.Headers.ContentLength is > 0 and <= 4096)
            {
                try
                {
                    using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
                    if (json.RootElement.TryGetProperty("error", out var reason))
                        _reason = ReasonCode(reason.GetString());
                }
                catch (Exception ex) when (ex is JsonException or InvalidOperationException) { }
            }
            return response;
        }
    }
}
