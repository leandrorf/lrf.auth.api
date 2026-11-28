# Build a partir da raiz deste repositorio (context: .), que tem os arquivos de build
# compartilhados (Directory.Build.props / Directory.Packages.props / NuGet.config).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Arquivos de build compartilhados (central package management + feeds).
COPY Directory.Build.props Directory.Packages.props NuGet.config ./

COPY src/ src/

RUN dotnet restore src/Lrf.Auth.Api/Lrf.Auth.Api.csproj
RUN dotnet publish src/Lrf.Auth.Api/Lrf.Auth.Api.csproj \
    -c Release -o /app/publish --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:11.0 AS final
WORKDIR /app
COPY --from=build /app/publish .

EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_ENVIRONMENT=Production

ENTRYPOINT ["dotnet", "Lrf.Auth.Api.dll"]
