using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;

namespace OpenReferralApi.Tests.EndToEnd;

/// <summary>
/// Golden (characterisation) tests for the validator as a whole.
///
/// Each test posts to <c>/openreferraluk/validate</c> on the real application, pointed at one
/// of the application's own mock feeds, and compares the verdict with the one recorded here.
/// Nothing between the HTTP request and the HTTP response is mocked, which is the point: the
/// unit tests cover each service in isolation, and these cover the services wired together.
///
/// The recorded verdicts are what the validator is known to do correctly today. If one of
/// these tests fails, either the validator has stopped detecting something it used to detect,
/// or a mock fixture or the vendored specification was changed on purpose. Only in the second
/// case should the expectation be updated.
///
/// The assertions deliberately avoid message wording, which belongs to the schema library and
/// may change. They pin what a consumer relies on: whether the feed is valid, which endpoint
/// and field each finding is about, and what kind of finding it is.
/// </summary>
[TestFixture]
public class MockFeedGoldenTests
{
    private const string DefaultFeed = "/api/Mock";
    private const string WarnFeed = "/api/Mock/warn";
    private const string FailFeed = "/api/Mock/fail";

    private readonly ConcurrentQueue<string> _unroutedRequests = new();
    private readonly ConcurrentDictionary<string, Lazy<Task<JsonElement>>> _results = new();
    private WebApplicationFactory<Program> _factory = null!;
    private HttpClient _client = null!;

    [OneTimeSetUp]
    public void StartApplication()
    {
        var vendoredRoot = Path.Combine(AppContext.BaseDirectory, "EndToEnd", "Specifications");

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    // Both are background services that would reach for the network or a database.
                    ["SchemaWarmup:Enabled"] = "false",
                    ["FeedValidation:Enabled"] = "false"
                }));

            // Every HttpClient the application creates goes through IHttpClientFactory, so
            // replacing the primary handler here takes the whole application off the network.
            builder.ConfigureTestServices(services => services.ConfigureAll<HttpClientFactoryOptions>(
                options => options.HttpMessageHandlerBuilderActions.Add(handlerBuilder =>
                    handlerBuilder.PrimaryHandler = new RoutingHandler(
                        () => _factory.Server.CreateHandler(), vendoredRoot, _unroutedRequests))));
        });

        _client = _factory.CreateClient();
    }

    [OneTimeTearDown]
    public async Task StopApplication()
    {
        _client.Dispose();
        await _factory.DisposeAsync();
    }

    [TestCase(DefaultFeed, true)]
    [TestCase(WarnFeed, true)]
    [TestCase(FailFeed, false)]
    public async Task Validate_MockFeed_GivesKnownVerdict(string feed, bool expectedIsValid)
    {
        var result = await ValidateAsync(feed);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.GetProperty("service").GetProperty("isValid").GetBoolean(), Is.EqualTo(expectedIsValid));
            Assert.That(result.GetProperty("service").GetProperty("profile").GetString(), Is.EqualTo("HSDS-UK-3.0"));
        }
    }

    [Test]
    public async Task Validate_DefaultFeed_ReportsNothing()
    {
        var result = await ValidateAsync(DefaultFeed);

        Assert.That(Findings(result, DefaultFeed), Is.Empty);
    }

    [Test]
    public async Task Validate_WarnFeed_ReportsKnownFindings()
    {
        var result = await ValidateAsync(WarnFeed);

        // endpoint | finding | level | field
        Assert.That(Findings(result, WarnFeed), Is.EquivalentTo(new[]
        {
            "/taxonomy_terms/{id} | VALIDATION_ERROR | Error | term_uri",
            "/taxonomy_terms/{id} | VALIDATION_ERROR | Error | ",
            "/organizations | OPTIONAL_ENDPOINT_NON_SUCCESS | Warning | /organizations",
            "/organizations/{id} | NO_IDS_AVAILABLE | Warning | /organizations/{id}"
        }));
    }

    [Test]
    public async Task Validate_FailFeed_ReportsKnownFindings()
    {
        var result = await ValidateAsync(FailFeed);

        // endpoint | finding | level | field
        Assert.That(Findings(result, FailFeed), Is.EquivalentTo(new[]
        {
            "/ | VALIDATION_ERROR | Error | openapi_url",
            "/ | VALIDATION_ERROR | Error | ",
            "/services | VALIDATION_ERROR | Error | contents.url",
            "/services | VALIDATION_ERROR | Error | contents.email",
            "/services | VALIDATION_ERROR | Error | contents",
            "/services/{id} | VALIDATION_ERROR | Error | url",
            "/services/{id} | VALIDATION_ERROR | Error | email",
            "/taxonomy_terms/{id} | VALIDATION_ERROR | Error | term_uri",
            "/taxonomy_terms/{id} | VALIDATION_ERROR | Error | ",
            "/organizations | OPTIONAL_ENDPOINT_NON_SUCCESS | Warning | /organizations",
            "/organizations/{id} | NO_IDS_AVAILABLE | Warning | /organizations/{id}"
        }));
    }

    /// <summary>
    /// Pins what each error is about without pinning its wording: a format error must name the
    /// format, and a missing-property error must name the property. Any schema library does both.
    /// </summary>
    [TestCase("/", "openapi_url", "uri")]
    [TestCase("/", "", "profile")]
    [TestCase("/services", "contents.url", "uri")]
    [TestCase("/services", "contents.email", "email")]
    [TestCase("/services", "contents", "name")]
    [TestCase("/services/{id}", "url", "uri")]
    [TestCase("/services/{id}", "email", "email")]
    [TestCase("/taxonomy_terms/{id}", "term_uri", "uri")]
    [TestCase("/taxonomy_terms/{id}", "", "description")]
    public async Task Validate_FailFeed_ErrorNamesWhatIsWrong(string endpoint, string field, string expectedMention)
    {
        var result = await ValidateAsync(FailFeed);

        var messages = Messages(result, FailFeed)
            .Where(m => m.Endpoint == endpoint && m.Field == field && m.Level == "Error")
            .Select(m => m.Text)
            .ToList();

        Assert.That(messages, Has.Some.Contains(expectedMention).IgnoreCase);
    }

    [TestCase(DefaultFeed)]
    [TestCase(WarnFeed)]
    [TestCase(FailFeed)]
    public async Task Validate_MockFeed_KeepsResponseShape(string feed)
    {
        var result = await ValidateAsync(feed);

        var suites = result.GetProperty("testSuites").EnumerateArray().ToList();

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.EnumerateObject().Select(p => p.Name),
                Is.EquivalentTo(new[] { "service", "testSuites", "notifications" }));
            Assert.That(result.GetProperty("service").EnumerateObject().Select(p => p.Name),
                Is.SupersetOf(new[] { "url", "isValid", "profile", "profileReason" }));
            Assert.That(suites.Select(s => (s.GetProperty("name").GetString(), s.GetProperty("required").GetBoolean())),
                Is.EqualTo(new[]
                {
                    ("Level 1 Compliance - Basic checks", true),
                    ("Level 2 Compliance - Extended checks", false)
                }));
            Assert.That(TestedEndpoints(result, feed), Is.EqualTo(new[]
            {
                "/", "/services", "/services/{id}",
                "/taxonomies", "/taxonomies/{id}", "/taxonomy_terms", "/taxonomy_terms/{id}",
                "/organizations", "/organizations/{id}", "/service_at_locations", "/service_at_locations/{id}"
            }));
        }
    }

    [Test]
    public async Task Validate_AllFeeds_NeedNothingBeyondTheVendoredSpecification()
    {
        foreach (var feed in new[] { DefaultFeed, WarnFeed, FailFeed })
        {
            _ = await ValidateAsync(feed);
        }

        Assert.That(_unroutedRequests, Is.Empty,
            "The validator requested a URL that is not vendored under EndToEnd/Specifications. " +
            "Vendor it, or the golden tests would depend on the network.");
    }

    private Task<JsonElement> ValidateAsync(string feed) =>
        _results.GetOrAdd(feed, f => new Lazy<Task<JsonElement>>(() => PostAsync(f))).Value;

    private async Task<JsonElement> PostAsync(string feed)
    {
        using var response = await _client.PostAsJsonAsync(
            "/openreferraluk/validate", new { baseUrl = BaseUrl(feed) });

        var body = await response.Content.ReadAsStringAsync();
        Assert.That((int)response.StatusCode, Is.EqualTo(200), body);

        using var document = JsonDocument.Parse(body);
        return document.RootElement.Clone();
    }

    private static string BaseUrl(string feed) => $"http://localhost{feed}";

    private static IEnumerable<string> TestedEndpoints(JsonElement result, string feed) =>
        result.GetProperty("testSuites").EnumerateArray()
            .SelectMany(suite => suite.GetProperty("tests").EnumerateArray())
            .Select(test => RelativeEndpoint(test, feed));

    private static List<string> Findings(JsonElement result, string feed) =>
        Messages(result, feed).Select(m => $"{m.Endpoint} | {m.Name} | {m.Level} | {m.Field}").ToList();

    private static IEnumerable<(string Endpoint, string Name, string Level, string Field, string Text)> Messages(
        JsonElement result, string feed)
    {
        foreach (var suite in result.GetProperty("testSuites").EnumerateArray())
        {
            foreach (var test in suite.GetProperty("tests").EnumerateArray())
            {
                if (!test.TryGetProperty("messages", out var messages) || messages.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var message in messages.EnumerateArray())
                {
                    yield return (
                        RelativeEndpoint(test, feed),
                        message.GetProperty("name").GetString() ?? string.Empty,
                        message.GetProperty("description").GetString() ?? string.Empty,
                        message.GetProperty("errorIn").GetString() ?? string.Empty,
                        message.GetProperty("message").GetString() ?? string.Empty);
                }
            }
        }
    }

    private static string RelativeEndpoint(JsonElement test, string feed)
    {
        var endpoint = test.GetProperty("endpoint").GetString() ?? string.Empty;
        var relative = endpoint.StartsWith(BaseUrl(feed), StringComparison.Ordinal)
            ? endpoint[BaseUrl(feed).Length..]
            : endpoint;
        return relative.Length == 0 ? "/" : relative;
    }
}
