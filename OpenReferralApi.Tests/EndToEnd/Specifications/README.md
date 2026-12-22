# Vendored specifications

Copies of the documents the validator downloads while validating a feed, so that the
end-to-end golden tests in `MockFeedGoldenTests` run without the network and do not change
when a published specification does.

`RoutingHandler` maps a URL to a file by host and path:
`https://openreferraluk.org/specifications/3.0/openapi.json` is served from
`openreferraluk.org/specifications/3.0/openapi.json` in this folder.

| Folder | Source | Retrieved | Licence |
|---|---|---|---|
| `openreferraluk.org/specifications/3.0` | <https://openreferraluk.org/specifications/3.0/openapi.json> and the 22 schema files it references | 22 December 2026 | Creative Commons Attribution Share-Alike 4.0, as stated in the document's `info.license` |
| `json-schema.org/draft/2020-12` | <https://json-schema.org/draft/2020-12/schema> and its 7 vocabulary meta-schemas | 22 December 2026 | Published by the JSON Schema organisation for unrestricted reuse |

## Updating

Refresh these on purpose, in their own change, when HSDS-UK publishes a new version. If the
golden tests then fail, the published specification has changed what counts as valid, and the
expectations in `MockFeedGoldenTests` should be reviewed against that change rather than
simply re-recorded.

If `Validate_AllFeeds_NeedNothingBeyondTheVendoredSpecification` fails, the validator has
started requesting a URL that is not in this folder. Add the document here.
