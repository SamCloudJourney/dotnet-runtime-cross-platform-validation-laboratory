// Inert synthetic AppHost for the cell-v23 Helm deploy-artifact arm.
// Shipped-package shape only (Aspire.Hosting.AppHost + Aspire.Hosting.Kubernetes); no real secret,
// no real data, no external service. The three secret parameters are synthetic canaries supplied by
// the runner through the documented Parameters__* environment-variable override.
var builder = DistributedApplication.CreateBuilder(args);

var dbpassword = builder.AddParameter("dbpassword", secret: true);
var jwtsigningkey = builder.AddParameter("jwtsigningkey", secret: true);
var apikey = builder.AddParameter("apikey", secret: true);

builder.AddContainer("db", "postgres", "17-alpine")
    .WithEnvironment("POSTGRES_PASSWORD", dbpassword)
    .WithEnvironment("POSTGRES_USER", "app")
    .WithEnvironment("POSTGRES_DB", "appdb")
    .WithHttpEndpoint(targetPort: 5432, name: "tcp");

builder.AddContainer("api", "v23r3/api", "1")
    .WithEnvironment("JWT_SIGNING_KEY", jwtsigningkey)
    .WithEnvironment("API_KEY", apikey)
    .WithEnvironment("EVIL_IMAGE", "v23r3/evil:1")
    .WithHttpEndpoint(targetPort: 8080, name: "http");

builder.AddKubernetesEnvironment("k8s");

builder.Build().Run();
