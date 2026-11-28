using Lrf.Auth.Domain.Resources;

namespace Lrf.Auth.UnitTests.Domain;

public sealed class ApiResourceTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

    private static ApiResource NewResource() =>
        ApiResource.Create("expense-tracking-api", null, "Expense Tracking", null, Now).Value;

    [Fact]
    public void Create_WithoutAudience_UsesTheName()
    {
        var resource = NewResource();

        Assert.Equal("expense-tracking-api", resource.Audience);
        Assert.Equal("Expense Tracking", resource.DisplayName);
        Assert.Empty(resource.Scopes);
    }

    [Fact]
    public void Create_AcceptsAUriAsAudience()
    {
        var resource = ApiResource.Create("billing", "https://api.example.test/billing", null, null, Now).Value;

        Assert.Equal("https://api.example.test/billing", resource.Audience);
        Assert.Equal("billing", resource.DisplayName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Expense")]
    [InlineData("expense api")]
    [InlineData("-expense")]
    [InlineData("expense\"api")]
    public void Create_RejectsInvalidNames(string name)
    {
        var result = ApiResource.Create(name, null, null, null, Now);

        Assert.Equal("resource.invalid_name", result.Error.Code);
    }

    [Fact]
    public void Create_RejectsAnAudienceWithSpaces()
    {
        var result = ApiResource.Create("billing", "billing api", null, null, Now);

        Assert.Equal("resource.invalid_audience", result.Error.Code);
    }

    [Fact]
    public void AddScope_AddsIt_WithTheNameAsDefaultDisplayName()
    {
        var resource = NewResource();

        var scope = resource.AddScope("expenses.read", null, "Ler gastos", Now).Value;

        Assert.Equal("expenses.read", scope.DisplayName);
        Assert.Equal("Ler gastos", scope.Description);
        Assert.Equal(resource.Id, scope.ResourceId);
        Assert.Single(resource.Scopes);
    }

    [Theory]
    [InlineData("openid")]
    [InlineData("profile")]
    [InlineData("email")]
    [InlineData("offline_access")]
    public void AddScope_RejectsIdentityScopes(string name)
    {
        var result = NewResource().AddScope(name, null, null, Now);

        Assert.Equal("scope.reserved", result.Error.Code);
    }

    [Theory]
    [InlineData("Expenses.Read")]
    [InlineData("expenses read")]
    [InlineData("")]
    public void AddScope_RejectsInvalidNames(string name)
    {
        var result = NewResource().AddScope(name, null, null, Now);

        Assert.Equal("scope.invalid_name", result.Error.Code);
    }

    [Fact]
    public void AddScope_RejectsADuplicateInTheSameResource()
    {
        var resource = NewResource();
        resource.AddScope("expenses.read", null, null, Now);

        var result = resource.AddScope("expenses.read", null, null, Now);

        Assert.Equal("scope.duplicate", result.Error.Code);
        Assert.Single(resource.Scopes);
    }

    [Fact]
    public void RemoveScope_RemovesIt_OrSaysItIsNotThere()
    {
        var resource = NewResource();
        resource.AddScope("expenses.read", null, null, Now);

        Assert.True(resource.RemoveScope("expenses.read", Now).IsSuccess);
        Assert.Empty(resource.Scopes);
        Assert.Equal("scope.not_found", resource.RemoveScope("expenses.read", Now).Error.Code);
    }
}
