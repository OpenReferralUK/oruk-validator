using System.Text.Json.Serialization;

namespace OpenReferralApi.Core.Models.Validation;

/// <summary>
/// Common interface for metadata objects
/// </summary>
public interface IMetadata
{
    DateTime Timestamp { get; set; }
}

/// <summary>
/// Base class for validation results containing common validation properties
/// </summary>
public abstract class ValidationResultBase
{
    [JsonPropertyName("isValid")]
    public bool IsValid { get; set; }

    [JsonPropertyName("errors")]
    public List<ValidationError> Errors { get; set; } = [];

}

public class ValidationResult : ValidationResultBase
{

    [JsonPropertyName("duration")]
    public TimeSpan Duration { get; set; }

    [JsonPropertyName("schemaVersion")]
    public string? SchemaVersion { get; set; }

    [JsonPropertyName("metadata")]
    public CommonValidationMetadata? Metadata { get; set; }
}

public class ValidationError
{
    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    [JsonPropertyName("errorCode")]
    public string ErrorCode { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = "Error";

    [JsonPropertyName("lineNumber")]
    public int? LineNumber { get; set; }

    [JsonPropertyName("columnNumber")]
    public int? ColumnNumber { get; set; }

    [JsonPropertyName("sourceIdentifier")]
    public string? SourceIdentifier { get; set; }

    [JsonPropertyName("recordId")]
    public string? RecordId { get; set; }

    public static ValidationError OptionalEndpointNonSuccess(string path, string method, int statusCode) => new ValidationError
    {
        Path = path,
        Message = $"Optional endpoint {method} {path} returned non-success status {statusCode}. This may indicate the endpoint is not implemented, which is acceptable for optional endpoints.",
        ErrorCode = "OPTIONAL_ENDPOINT_NON_SUCCESS",
        Severity = "Warning"
    };

    public static ValidationError RequiredEndpointFailed(string path, string method, int statusCode) => new ValidationError
    {
        Path = path,
        Message = $"Required endpoint {method} {path} returned non-success status {statusCode}. Expected 2xx status code.",
        ErrorCode = "REQUIRED_ENDPOINT_FAILED",
        Severity = "Error"
    };

    public static ValidationError EmptyFeedWarning(string path, string method) => new ValidationError
    {
        Path = path,
        Message = $"Paginated endpoint {method} {path} returned 0 items. Consider verifying if this is expected or if the feed should contain data.",
        ErrorCode = "EMPTY_FEED_WARNING",
        Severity = "Warning"
    };
}
