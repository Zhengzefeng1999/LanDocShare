using System.Net;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public sealed class SearchReliabilityTests
{
    private sealed class Handler(Func<int, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal("test", request.Headers.GetValues(PeerSearchAttempt.Header).Single());
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(respond(++Calls));
        }
    }

    private static HttpRequestMessage NewRequest() => new(HttpMethod.Get, "http://localhost/api/search");

    [Theory]
    [InlineData(401, "auth")]
    [InlineData(403, "forbidden")]
    [InlineData(429, "rate_limited")]
    public async Task RejectionIsNotRetried(int status, string category)
    {
        var handler = new Handler(_ => new HttpResponseMessage((HttpStatusCode)status) {
            Content = new StringContent("""{"error":"untrusted-response-text"}""")
        });
        using var http = new HttpClient(handler);
        var attempt = new PeerSearchAttempt("test", "hub", "lib-key", 21);
        using var response = await attempt.SendAsync(http, NewRequest, TimeSpan.FromSeconds(8), default);
        var trace = attempt.Finish(PeerSearchAttempt.Classify((int)response.StatusCode));
        Assert.Equal(1, handler.Calls);
        Assert.Equal(category, trace.ErrorType);
        Assert.Equal(status, trace.HttpStatus);
        Assert.Equal("", trace.ErrorReason);
        Assert.DoesNotContain("untrusted", JsonSerializer.Serialize(trace.Failure));
    }

    [Theory]
    [InlineData(3000, true, 2)]
    [InlineData(200, true, 1)]
    [InlineData(3000, false, 1)]
    public async Task RetriesUseFreshRequestWithinBudget(int remainingMs, bool automatic, int expected)
    {
        var handler = new Handler(n => new HttpResponseMessage(n == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK));
        using var http = new HttpClient(handler);
        var attempt = new PeerSearchAttempt("test", "desktop", "lib-key", 25);
        using var response = await attempt.SendAsync(http, NewRequest, TimeSpan.FromMilliseconds(remainingMs), default, automatic);
        Assert.Equal(expected, handler.Calls);
        Assert.Equal(expected - 1, attempt.Finish("").RetryCount);
        Assert.Equal(expected == 2, response.IsSuccessStatusCode);
    }

    [Fact]
    public async Task NoRetryOnActiveTimeout()
    {
        var handler = new Handler(_ => throw new TaskCanceledException());
        using var http = new HttpClient(handler);
        var attempt = new PeerSearchAttempt("test", "hub", "lib-key", 0);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            attempt.SendAsync(http, NewRequest, TimeSpan.FromSeconds(8), default));
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public void SevenDayReportSeparatesRefusalAndTimeoutFromSuccessfulEmptyResult()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            string oldFile = Path.Combine(dir.FullName, $"search-{DateTime.Today.AddDays(-7):yyyyMMdd}.jsonl");
            File.WriteAllText(oldFile, "{}");
            var log = new SearchJournal(dir.FullName);
            var ok = new SearchTrace("req", "hub", "lib-key", 100, 123, 200, "", "", 0, 0);
            log.Append([ok, ok with { HttpStatus = 401, ErrorType = "auth" },
                ok with { HttpStatus = null, ErrorType = "timeout", ElapsedMs = 5000 },
                ok with { HttpStatus = null, ErrorType = "queue_timeout" }]);
            var report = JsonSerializer.SerializeToElement(log.Summarize(new Dictionary<string, string> { ["lib-key"] = "Demo" }));
            var node = report.GetProperty("nodes")[0];
            Assert.Equal(4, node.GetProperty("total").GetInt32());
            foreach (var field in new[] { "answered", "timeout", "denied", "queued" })
                Assert.Equal(1, node.GetProperty(field).GetInt32());
            Assert.Equal(123, node.GetProperty("avgMs").GetInt32());
            Assert.False(File.Exists(oldFile));
            Assert.DoesNotContain("HttpStatus", report.ToString());
        }
        finally { dir.Delete(true); }
    }
}
