FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine AS build
WORKDIR /src

COPY src/SimpleMessenger.csproj ./
RUN dotnet restore "SimpleMessenger.csproj"

COPY src/. ./
RUN dotnet publish "SimpleMessenger.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0-alpine AS final
WORKDIR /app

COPY --from=build /app/publish .

USER $APP_UID
ENTRYPOINT ["dotnet", "SimpleMessenger.dll"]
