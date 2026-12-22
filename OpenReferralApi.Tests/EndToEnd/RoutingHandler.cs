using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace OpenReferralApi.Tests.EndToEnd;

/// <summary>
/// Stands in for the network during end-to-end tests. Requests to <c>localhost</c> are sent
/// back into the in-process application, so the validator fetches the mock feed from the app
/// under test. Requests for a vendored document are answered from disk: the URL
/// <c>https://host/a/b.json</c> maps to <c>{vendoredRoot}/host/a/b.json</c>. Anything else gets a
/// 502 and is recorded, so a test can fail loudly if the validator starts depending on a URL
/// that has not been vendored.
/// </summary>
internal sealed class RoutingHandler : HttpMessageHandler
{
    private readonly Lazy<HttpMessageInvoker> _application;
    private readonly string _vendoredRoot;
    private readonly ConcurrentQueue<string> _unroutedRequests;

    public RoutingHandler(
        Func<HttpMessageHandler> applicationHandlerFactory,
        string vendoredRoot,
        ConcurrentQueue<string> unroutedRequests)
    {
        _application = new Lazy<HttpMessageInvoker>(
            () => new HttpMessageInvoker(applicationHandlerFactory(), disposeHandler: true));
        _vendoredRoot = Path.GetFullPath(vendoredRoot);
        _unroutedRequests = unroutedRequests;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("Request has no URI.");

        if (uri.IsLoopback)
        {
            return await _application.Value.SendAsync(request, cancellationToken);
        }

        var path = Path.GetFullPath(Path.Combine(_vendoredRoot, uri.Host, uri.AbsolutePath.TrimStart('/')));
        if (path.StartsWith(_vendoredRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal) && File.Exists(path))
        {
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent(
                    await File.ReadAllTextAsync(path, cancellationToken), Encoding.UTF8, "application/json")
            };
        }

        _unroutedRequests.Enqueue($"{request.Method} {uri}");
        return new HttpResponseMessage(HttpStatusCode.BadGateway)
        {
            RequestMessage = request,
            Content = new StringContent($"No vendored document for {uri}")
        };
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && _application.IsValueCreated)
        {
            _application.Value.Dispose();
        }

        base.Dispose(disposing);
    }
}
