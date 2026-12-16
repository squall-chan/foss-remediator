# .NET / NuGet Adapter Supplement

- Use Central Package Management (`Directory.Packages.props`) when present for minimal single-line security pins.
- Use `WebApplicationFactory<Program>` + `Verify.NET` for black-box ASP.NET Core Golden Master snapshots.
- Enforce `minEolMonths >= 3` against .NET STS/LTS lifecycles (prefer LTS lines like .NET 8/10 over imminent-EOL STS lines).
