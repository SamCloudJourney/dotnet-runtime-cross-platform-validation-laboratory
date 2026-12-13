// Inert synthetic scale AppHost for cell-w23 round-3 (synthetic canaries only; no real secret, no real data).
// Same shipped-package shape as Program.cs but with EIGHT secret parameters, each mapped into a deployed
// container environment, to measure how many resolved credentials one product deploy artifact carries.
var builder = DistributedApplication.CreateBuilder(args);

var dbpassword = builder.AddParameter("dbpassword", secret: true);
var jwtsigningkey = builder.AddParameter("jwtsigningkey", secret: true);
var apikey = builder.AddParameter("apikey", secret: true);
var redispassword = builder.AddParameter("redispassword", secret: true);
var smtppassword = builder.AddParameter("smtppassword", secret: true);
var stripekey = builder.AddParameter("stripekey", secret: true);
var storagekey = builder.AddParameter("storagekey", secret: true);
var oauthclientsecret = builder.AddParameter("oauthclientsecret", secret: true);

builder.AddContainer("db", "postgres", "17-alpine")
    .WithEnvironment("POSTGRES_PASSWORD", dbpassword)
    .WithEnvironment("POSTGRES_USER", "app")
    .WithEnvironment("POSTGRES_DB", "appdb")
    .WithHttpEndpoint(targetPort: 5432, name: "tcp");

builder.AddContainer("api", "v23r3/api", "1")
    .WithEnvironment("JWT_SIGNING_KEY", jwtsigningkey)
    .WithEnvironment("API_KEY", apikey)
    .WithEnvironment("REDIS_PASSWORD", redispassword)
    .WithEnvironment("SMTP_PASSWORD", smtppassword)
    .WithEnvironment("STRIPE_API_KEY", stripekey)
    .WithEnvironment("STORAGE_ACCOUNT_KEY", storagekey)
    .WithEnvironment("OAUTH_CLIENT_SECRET", oauthclientsecret)
    .WithHttpEndpoint(targetPort: 8080, name: "http");

builder.AddKubernetesEnvironment("k8s");

builder.Build().Run();
