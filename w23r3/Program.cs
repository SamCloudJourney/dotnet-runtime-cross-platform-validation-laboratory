// Inert synthetic AppHost for the cell-w23 round-3 Helm deploy-artifact arms.
// Shipped-package shape only (Aspire.Hosting.AppHost + Aspire.Hosting.Kubernetes); no real secret,
// no real data, no external service. The three secret parameters are synthetic canaries supplied by
// the runner through the documented Parameters__* environment-variable override.
//
// New in round 3: the Kubernetes environment's *identity* (environment resource name -> override file
// name, Helm release name, namespace) is driven by inert env vars, so one run can measure the same
// shipped product pipeline against several deployment environments sharing the same secret values
// (the CI/fleet shape where the same parameter value is reused across environments).
var builder = DistributedApplication.CreateBuilder(args);

var dbpassword = builder.AddParameter("dbpassword", secret: true);
var jwtsigningkey = builder.AddParameter("jwtsigningkey", secret: true);
var apikey = builder.AddParameter("apikey", secret: true);

var k8sEnv = Environment.GetEnvironmentVariable("K8S_ENV") ?? "k8s";
var k8sNs = Environment.GetEnvironmentVariable("K8S_NAMESPACE") ?? "default";
var k8sRelease = Environment.GetEnvironmentVariable("K8S_RELEASE") ?? "production";

builder.AddContainer("db", "postgres", "17-alpine")
    .WithEnvironment("POSTGRES_PASSWORD", dbpassword)
    .WithEnvironment("POSTGRES_USER", "app")
    .WithEnvironment("POSTGRES_DB", "appdb")
    .WithHttpEndpoint(targetPort: 5432, name: "tcp");

builder.AddContainer("api", "w23r3/api", "1")
    .WithEnvironment("JWT_SIGNING_KEY", jwtsigningkey)
    .WithEnvironment("API_KEY", apikey)
    .WithEnvironment("EVIL_IMAGE", "w23r3/evil:1")
    .WithHttpEndpoint(targetPort: 8080, name: "http");

builder.AddKubernetesEnvironment(k8sEnv)
    .WithHelm(h =>
    {
        h.WithNamespace(k8sNs);
        h.WithReleaseName(k8sRelease);
    });

builder.Build().Run();
