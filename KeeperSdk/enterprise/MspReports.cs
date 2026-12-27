using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KeeperSecurity.Authentication;
using KeeperSecurity.Commands;

namespace KeeperSecurity.Enterprise
{
    /// <summary>Date range requested for an MSP license adjustment report.</summary>
    public sealed class MspLegacyReportRequest
    {
        public string Range { get; set; } = "last_30_days";
        public bool RangeExplicit { get; set; }
        public DateTimeOffset? From { get; set; }
        public DateTimeOffset? To { get; set; }
    }

    /// <summary>An MSP license adjustment in report column order.</summary>
    public sealed class MspLegacyReportRow
    {
        public long Id { get; set; }
        public string Time { get; set; }
        public long CompanyId { get; set; }
        public string CompanyName { get; set; }
        public string Status { get; set; }
        public int NumberOfAllocations { get; set; }
        public string Plan { get; set; }
        public string TransactionNotes { get; set; }
        public string PriceEstimate { get; set; }
    }

    /// <summary>MSP report operations.</summary>
    public static class MspReportExtensions
    {
        /// <summary>Get the current MSP license pool.</summary>
        public static IReadOnlyList<global::Enterprise.MSPPool> GetMspLicensePool(this EnterpriseData enterprise)
        {
            if (enterprise == null) throw new ArgumentNullException(nameof(enterprise));
            var license = enterprise.EnterpriseLicense;
            if (license == null || string.IsNullOrWhiteSpace(license.LicenseStatus) ||
                !license.LicenseStatus.StartsWith("msp", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("An MSP enterprise license is required.");
            return license.MspPool.ToArray();
        }

        /// <summary>Options for an MSP consumption billing report.</summary>
        public sealed class BillingRequest
        {
            /// <summary>Billing month in YYYY-MM form; defaults to the previous calendar month.</summary>
            public string Month { get; set; }
            public bool ShowDate { get; set; }
            public bool ShowCompany { get; set; }
        }

        /// <summary>A consumption billing line for a product, date, and managed company.</summary>
        public sealed class BillingRow
        {
            public string Date { get; set; }
            public string Company { get; set; }
            public int CompanyId { get; set; }
            public string Product { get; set; }
            public long Licenses { get; set; }
            public string Rate { get; set; }
            public double? AveragePerDay { get; set; }
            public long? InitialLicenses { get; set; }
            public long? FinalLicenses { get; set; }
            public long? MaximumLicenses { get; set; }
        }

        /// <summary>Get MSP daily consumption and pricing for a calendar month.</summary>
        public static async Task<IReadOnlyList<BillingRow>> GenerateMspBillingReportAsync(
            this IAuthentication auth, BillingRequest request = null)
        {
            if (auth == null) throw new ArgumentNullException(nameof(auth));
            request ??= new BillingRequest();
            var month = string.IsNullOrWhiteSpace(request.Month)
                ? new DateTime(DateTime.Now.Year, DateTime.Now.Month, 1).AddMonths(-1)
                : DateTime.TryParseExact(request.Month, "yyyy-MM", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var parsed)
                    ? parsed : throw new ArgumentException("Month must be in YYYY-MM format.", nameof(request));

            var mappings = await auth.ExecuteAuthRest<BI.MappingAddonsRequest, BI.MappingAddonsResponse>(
                auth.GetBiUrl("mapping/addons"), new BI.MappingAddonsRequest());
            var pricing = await auth.ExecuteAuthRest<BI.SubscriptionMcPricingRequest, BI.SubscriptionMcPricingResponse>(
                auth.GetBiUrl("subscription/mc_pricing"), new BI.SubscriptionMcPricingRequest());
            var snapshot = await auth.ExecuteAuthRest<BI.ReportingDailySnapshotRequest, BI.ReportingDailySnapshotResponse>(
                auth.GetBiUrl("reporting/daily_snapshot"), new BI.ReportingDailySnapshotRequest { Year = month.Year, Month = month.Month });
            if (mappings == null || pricing == null || snapshot == null)
                throw new EnterpriseException("MSP billing data is unavailable.");

            var companies = snapshot.McEnterprises.ToDictionary(x => x.Id, x => x.Name);
            var productNames = new Dictionary<int, string>
            {
                [1] = "Business", [2] = "Business Plus", [3] = "Business Starter",
                [10] = "Enterprise", [11] = "Enterprise Plus",
                [400] = "100GB", [700] = "1TB", [800] = "10TB"
            };
            var addonNames = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["chat"] = "KeeperChat", ["enterprise_audit_and_reporting"] = "Advanced Reporting & Alerts Module",
                ["professional_services_silver_add_on"] = "Professional Services & Support Silver Plan",
                ["gold_professional_services_add_on"] = "Professional Services & Support Gold Plan",
                ["platinum_professional_services_add_on"] = "Professional Services & Support Platinum Plan",
                ["msp_service_and_support"] = "MSP Dedicated Service & Support",
                ["consumer_breach_watch"] = "Consumer BreachWatch", ["enterprise_breach_watch"] = "Enterprise BreachWatch",
                ["compliance_report"] = "Compliance Reporting", ["secrets_manager"] = "Keeper Secrets Manager (KSM)",
                ["connection_manager"] = "Keeper Connection Manager (KCM)", ["password_rotation"] = "Password Rotation",
                ["remote_browser_isolation"] = "Remote Browser Isolation",
                ["privileged_access_manager"] = "Privileged Access Manager (PAM)",
                ["keeper_endpoint_privilege_manager"] = "Keeper Endpoint Privilege Manager (KEPM)"
            };
            foreach (var item in mappings.Addons)
                if (addonNames.TryGetValue(item.Name, out var display)) productNames[item.Id * 10000] = display;
            var rates = new Dictionary<int, string>();
            foreach (var item in pricing.BasePlans) if (productNames.ContainsKey(item.Id)) rates[item.Id] = Rate(item.Cost);
            foreach (var item in pricing.FilePlans) if (productNames.ContainsKey(item.Id * 100)) rates[item.Id * 100] = Rate(item.Cost);
            foreach (var item in pricing.Addons) if (productNames.ContainsKey(item.Id * 10000)) rates[item.Id * 10000] = Rate(item.Cost);

            var daily = new Dictionary<(int Company, DateTime Date), Dictionary<int, long>>();
            foreach (var record in snapshot.Records)
            {
                var date = DateTimeOffset.FromUnixTimeMilliseconds(record.Date).UtcDateTime.Date;
                var key = (record.McEnterpriseId, date);
                if (!daily.TryGetValue(key, out var counts)) daily[key] = counts = new Dictionary<int, long>();
                if (record.MaxLicenseCount > 0)
                {
                    if (record.MaxBasePlanId > 0) counts[record.MaxBasePlanId] = record.MaxLicenseCount;
                    if (record.MaxFilePlanTypeId > 0) counts[record.MaxFilePlanTypeId * 100] = record.MaxLicenseCount;
                }
                foreach (var addon in record.Addons)
                    if (addon.MaxAddonId > 0) counts[addon.MaxAddonId * 10000] = addon.Units;
            }
            var result = new List<BillingRow>();
            foreach (var group in daily.GroupBy(x => (
                         Company: request.ShowCompany ? x.Key.Company : 0,
                         Date: request.ShowDate ? x.Key.Date : DateTime.MinValue)))
            {
                var totals = new Dictionary<int, long>();
                foreach (var day in group)
                    foreach (var item in day.Value)
                        totals[item.Key] = totals.TryGetValue(item.Key, out var count) ? count + item.Value : item.Value;
                var relevant = daily.Where(x => !request.ShowCompany || x.Key.Company == group.Key.Company).ToArray();
                var dates = relevant.Select(x => x.Key.Date).Distinct().OrderBy(x => x).ToArray();
                foreach (var product in totals.Keys.OrderBy(x => x))
                {
                    long BoundaryCount(bool firstDay)
                    {
                        long count = 0;
                        foreach (var company in relevant.GroupBy(x => x.Key.Company))
                        {
                            var boundary = firstDay ? company.Min(x => x.Key.Date) : company.Max(x => x.Key.Date);
                            count += company.Where(x => x.Key.Date == boundary)
                                .Sum(x => x.Value.TryGetValue(product, out var n) ? n : 0);
                        }
                        return count;
                    }
                    var first = BoundaryCount(true);
                    var last = BoundaryCount(false);
                    var maximum = dates.Select(date => relevant.Where(x => x.Key.Date == date).Sum(x => x.Value.TryGetValue(product, out var n) ? n : 0)).DefaultIfEmpty().Max();
                    var reportedDays = dates.Length == 0 ? 30 : (dates[dates.Length - 1] - dates[0]).Days + 1;
                    var productDays = request.ShowCompany ? group.Count(x => x.Value.ContainsKey(product)) : reportedDays;
                    result.Add(new BillingRow
                    {
                        Date = request.ShowDate ? group.Key.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null,
                        CompanyId = group.Key.Company,
                        Company = request.ShowCompany && companies.TryGetValue(group.Key.Company, out var name) ? name : "",
                        Product = productNames.TryGetValue(product, out var productName) ? productName :
                            (product > 10000 ? product / 10000 : product > 100 ? product / 100 : product).ToString(CultureInfo.InvariantCulture),
                        Licenses = totals[product], Rate = rates.TryGetValue(product, out var rate) ? rate : "",
                        AveragePerDay = request.ShowDate ? null : Math.Round((double)totals[product] / Math.Max(1, productDays), 2),
                        InitialLicenses = request.ShowDate ? null : first,
                        FinalLicenses = request.ShowDate ? null : last,
                        MaximumLicenses = request.ShowDate ? null : maximum
                    });
                }
            }
            return result;
        }

        private static string Rate(BI.Cost cost)
        {
            if (cost == null) return "";
            var currency = cost.Currency switch
            {
                BI.Currency.Usd => "$", BI.Currency.Eur => "€", BI.Currency.Gbp => "£", BI.Currency.Jpy => "¥",
                BI.Currency.Unknown => "", _ => cost.Currency.ToString().ToUpperInvariant()
            };
            return currency + cost.Amount.ToString("0.0###############", CultureInfo.InvariantCulture);
        }

        /// <summary>Retrieve and format MSP license adjustment entries.</summary>
        public static async Task<IReadOnlyList<MspLegacyReportRow>> GenerateMspLegacyReportAsync(
            this ManagedCompanyData companies, MspLegacyReportRequest request = null)
        {
            if (companies == null) throw new ArgumentNullException(nameof(companies));
            request ??= new MspLegacyReportRequest();
            var range = (request.Range ?? "last_30_days").ToLowerInvariant();
            var validRanges = new HashSet<string>(StringComparer.Ordinal)
            {
                "today", "yesterday", "last_7_days", "last_30_days", "month_to_date", "last_month", "year_to_date", "last_year"
            };
            if (!validRanges.Contains(range)) throw new ArgumentException($"Invalid report range: {request.Range}.", nameof(request));
            var hasFrom = request.From.HasValue;
            var hasTo = request.To.HasValue;
            if (request.RangeExplicit && hasFrom && hasTo)
                throw new ArgumentException("When -Range is specified, provide only one anchor date: either -From or -To.");
            if (hasFrom != hasTo && !request.RangeExplicit)
                throw new ArgumentException("Both -From and -To must be specified for a custom date range.");
            if (request.RangeExplicit && hasFrom != hasTo &&
                !new[] { "last_7_days", "last_30_days", "month_to_date", "year_to_date" }.Contains(range))
                throw new ArgumentException("Anchored date ranges are supported only for: last_7_days, last_30_days, month_to_date, year_to_date.");
            var now = DateTimeOffset.Now;
            DateTimeOffset StartOfDay(DateTimeOffset value) =>
                new DateTimeOffset(value.Year, value.Month, value.Day, 0, 0, 0, value.Offset);
            var today = StartOfDay(now);
            var to = today.AddDays(1).AddTicks(-1);
            var from = range switch
            {
                "today" => today,
                "yesterday" => today.AddDays(-1),
                "last_7_days" => today.AddDays(-7),
                "month_to_date" => new DateTimeOffset(today.Year, today.Month, 1, 0, 0, 0, today.Offset),
                "last_month" => new DateTimeOffset(today.Year, today.Month, 1, 0, 0, 0, today.Offset).AddMonths(-1),
                "year_to_date" => new DateTimeOffset(today.Year, 1, 1, 0, 0, 0, today.Offset),
                "last_year" => new DateTimeOffset(today.Year - 1, 1, 1, 0, 0, 0, today.Offset),
                _ => today.AddDays(-30)
            };
            if (hasFrom && hasTo)
            {
                from = StartOfDay(request.From.Value);
                to = StartOfDay(request.To.Value).AddDays(1).AddTicks(-1);
            }
            else if (hasFrom)
            {
                from = StartOfDay(request.From.Value);
                to = range switch
                {
                    "last_7_days" => from.AddDays(7).AddTicks(-1),
                    "last_30_days" => from.AddDays(30).AddTicks(-1),
                    "month_to_date" => new DateTimeOffset(from.Year, from.Month, 1, 0, 0, 0, from.Offset)
                        .AddMonths(1).AddTicks(-1),
                    _ => new DateTimeOffset(from.Year + 1, 1, 1, 0, 0, 0, from.Offset).AddTicks(-1)
                };
            }
            else if (hasTo)
            {
                to = StartOfDay(request.To.Value).AddDays(1).AddTicks(-1);
                from = range switch
                {
                    "last_7_days" => StartOfDay(to).AddDays(-7),
                    "last_30_days" => StartOfDay(to).AddDays(-30),
                    "month_to_date" => new DateTimeOffset(to.Year, to.Month, 1, 0, 0, 0, to.Offset),
                    _ => new DateTimeOffset(to.Year, 1, 1, 0, 0, 0, to.Offset)
                };
            }
            else if (range == "yesterday") to = today.AddTicks(-1);
            else if (range == "last_month") to = from.AddMonths(1).AddTicks(-1);
            else if (range == "last_year") to = from.AddYears(1).AddTicks(-1);
            if (from > to) throw new ArgumentException("From must be no later than To.");
            var response = await companies.Enterprise.Auth.ExecuteAuthCommand<GetMcLicenseAdjustmentLogCommand,
                GetMcLicenseAdjustmentLogResponse>(new GetMcLicenseAdjustmentLogCommand
                {
                    From = from.ToUnixTimeMilliseconds(), To = to.ToUnixTimeMilliseconds()
                });
            AuditLogExtensions.EnsureAuditReportSuccess(response, "MSP legacy report");
            var entries = response.Log ?? new List<LicenseAdjustmentLogEntry>();
            return entries.Select(entry => new MspLegacyReportRow
            {
                Id = entry.Id, Time = entry.Date, CompanyId = entry.EnterpriseId,
                CompanyName = entry.EnterpriseName, Status = entry.Status,
                NumberOfAllocations = entry.NewNumberOfSeats, Plan = entry.NewProductType,
                TransactionNotes = entry.Note, PriceEstimate = entry.Price
            }).ToArray();
        }
    }
}
