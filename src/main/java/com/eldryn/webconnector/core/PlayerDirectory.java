package com.eldryn.webconnector.core;

import com.eldryn.webconnector.api.PlayerState;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** Local history and live join/quit snapshots. No external profile resolution. */
public final class PlayerDirectory {
    private final Map<UUID, PlayerState> players = new HashMap<>();
    private final Map<String, UUID> names = new HashMap<>();
    private final Map<String, UUID> onlineNames = new HashMap<>();
    private final Map<UUID, Long> joinTicks = new HashMap<>();

    public synchronized void joined(UUID id, String name, long tick) {
        remember(id, name, PlayerState.State.ONLINE);
        onlineNames.put(normalize(name), id);
        joinTicks.put(id, tick);
    }

    public synchronized void quit(UUID id, String name) {
        remember(id, name, PlayerState.State.OFFLINE);
        onlineNames.remove(normalize(name), id);
        joinTicks.remove(id);
    }

    private void remember(UUID id, String name, PlayerState.State state) {
        PlayerState old = players.put(id, new PlayerState(state, name, id));
        if (old != null && old.name() != null) {
            names.remove(normalize(old.name()), id);
            if (!old.name().equalsIgnoreCase(name)) onlineNames.remove(normalize(old.name()), id);
        }
        names.put(normalize(name), id);
    }

    public synchronized PlayerState resolve(String name, UUID id) {
        if (id == null && name != null) {
            String key = normalize(name);
            id = onlineNames.getOrDefault(key, names.get(key));
        }
        return players.getOrDefault(id, new PlayerState(PlayerState.State.NEVER_JOINED, name, id));
    }

    synchronized long joinTick(UUID id) { return joinTicks.getOrDefault(id, 0L); }

    static String normalize(String name) { return name.toLowerCase(Locale.ROOT); }

    /** Call on the I/O executor. Profiles are usable only when corroborated by a local player save. */
    public void loadHistory(Path primaryWorld, Path userCache) throws IOException {
        Path worldRoot = primaryWorld.toAbsolutePath().normalize();
        // Newer Paper versions expose the dimension folder as Bukkit's world folder.
        if (worldRoot.endsWith(Path.of("dimensions", "minecraft", "overworld"))) {
            worldRoot = worldRoot.getParent().getParent().getParent();
        }
        Map<UUID, String> history = new HashMap<>();
        for (Path directory : List.of(worldRoot.resolve("playerdata"), worldRoot.resolve("players/data"))) {
            if (Files.notExists(directory)) continue;
            try (DirectoryStream<Path> saves = Files.newDirectoryStream(directory, "*.dat")) {
                for (Path save : saves) {
                    String file = save.getFileName().toString();
                    if (file.length() != 40 || !Files.isRegularFile(save, LinkOption.NOFOLLOW_LINKS)) continue;
                    try { history.put(UUID.fromString(file.substring(0, 36)), null); }
                    catch (IllegalArgumentException ignored) { }
                }
            }
        }
        IOException cacheError = null;
        if (Files.exists(userCache)) {
            try (var reader = Files.newBufferedReader(userCache)) {
                JsonArray profiles = Json.GSON.fromJson(reader, JsonArray.class);
                if (profiles != null) for (JsonElement element : profiles) {
                    try {
                        var profile = element.getAsJsonObject();
                        UUID id = UUID.fromString(profile.get("uuid").getAsString());
                        String name = profile.get("name").getAsString();
                        if (history.containsKey(id) && name.matches("[A-Za-z0-9_]{1,16}")) history.put(id, name);
                    } catch (RuntimeException ignored) { }
                }
            } catch (IOException | RuntimeException e) { cacheError = new IOException("Local player name cache could not be read", e); }
        }
        history.forEach(this::rememberHistory);
        if (cacheError != null) throw cacheError;
    }

    private synchronized void rememberHistory(UUID id, String name) {
        if (players.putIfAbsent(id, new PlayerState(PlayerState.State.OFFLINE, name, id)) == null && name != null) {
            names.putIfAbsent(normalize(name), id);
        }
    }
}
