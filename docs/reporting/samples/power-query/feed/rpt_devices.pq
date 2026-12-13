// The reporting feed (docs/reporting/FEED.md), one view, all pages. Replace rpt_devices with any view of the catalog.
// Parameters (Home > Manage parameters, type Text): FeedBaseUrl = "https://rivet.example.com/reporting/v1", FeedToken = "rvrt_..." (the token is shown once when it is created).
// NOT VERIFIED in Power BI Desktop or the service: the text is structure-checked only. The base URL is fixed and the view goes in RelativePath, which the service needs to refresh.
// A hot view (rpt_device_health_hourly, rpt_check_results, ...) answers at most 31 days per request: add "from" and "to" to Query for a window.
let
    ViewName = "rpt_devices",
    GetPage = (cursor as nullable text) as record =>
        let
            Query = if cursor = null then [limit = "5000"] else [limit = "5000", cursor = cursor],
            Response = Web.Contents(FeedBaseUrl, [RelativePath = ViewName, Query = Query, Headers = [Authorization = "Bearer " & FeedToken, Accept = "application/json"]]),
            Json = Json.Document(Response)
        in
            Json,
    Pages = List.Generate(
        () => GetPage(null),
        each _ <> null,
        each if [next_cursor] = null then null else GetPage([next_cursor]),
        each [rows]
    ),
    Rows = List.Combine(Pages),
    AsTable = Table.FromRecords(Rows)
in
    AsTable
