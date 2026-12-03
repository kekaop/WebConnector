# Compatibility

[Home](../README.md) · [Tests](TESTING.md)

WebConnector 2.1 is compiled against the Bukkit/Spigot 1.20.1 API with Java 17 bytecode (`api-version: 1.20`). The same JAR uses the public Paper schedulers when available and the Bukkit scheduler on Spigot and older Paper builds. The target range remains 1.20.1–26.2. Support for 26.3 is experimental.

| Minecraft family | Server Java | API test target | Folia test target |
| --- | --- | --- | --- |
| 1.20.1–1.20.4 | 17 | 1.20.1 | 1.20.1 build 17, full player workflow |
| 1.20.5–1.20.6 | 21 | 1.20.6 | Common API coverage |
| 1.21–1.21.11 | 21 | 1.21.11 | 1.21.11 build 14, full player workflow |
| 26.1–26.2 | 25 | 26.2 | 26.1.2 build 8, full player workflow. 26.2 build 7, startup and HTTP/Java API. |
| 26.3 (experimental) | 25 | 26.3 | 26.3 build 30, startup and HTTP/Java API |

The API matrix checks common linkage and core, HTTP, security, and webhook behavior. The live-server matrix uses pinned builds. Folia availability follows the versions published by PaperMC. [API workflow](../.github/workflows/build.yml) · [Live-server workflow](../.github/workflows/minecraft-integration.yml) · [Testing](TESTING.md)

Use the Java runtime required by the selected server build. Player and world access from a Java integration must use the correct owner on Folia. Configured console commands run in the global region and rely on the command provider to route entity or chunk work. Test third-party commands and Skript addons with their own Folia-compatible builds. Install the JAR on the Minecraft server behind any Velocity or BungeeCord proxy. [Java thread ownership](JAVA_API.md#choose-an-execution-context) · [Folia region model](https://docs.papermc.io/folia/reference/overview/)
