package com.eldryn.webconnector.events;

import com.eldryn.webconnector.config.PluginSettings.EventBinding;
import org.bukkit.Bukkit;
import org.bukkit.Chunk;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.block.Block;
import org.bukkit.entity.Entity;
import org.bukkit.event.*;
import org.bukkit.plugin.Plugin;
import java.lang.reflect.Method;
import java.util.*;
import java.util.function.Predicate;
import java.util.regex.*;

public final class EventBridge {
    private static final Pattern TOKEN = Pattern.compile("\\{event\\.([A-Za-z0-9_.]+)}");
    private static final Set<String> ENTITY_FIELDS = Set.of("name", "uniqueid", "type", "world", "location", "health", "gamemode", "online");
    private static final Set<String> POSITION_FIELDS = Set.of("x", "y", "z", "blockx", "blocky", "blockz", "yaw", "pitch", "world", "location", "type");
    private static final Set<String> WORLD_FIELDS = Set.of("name", "uid", "key", "environment");
    @FunctionalInterface public interface ChunkOwnership { boolean owns(World world, int x, int z); }
    public record RegionReads(Predicate<Entity> entity, ChunkOwnership chunk) {
        private boolean allows(Object object, String property) {
            if (object instanceof Event) return true;
            if (object instanceof Entity target) return ENTITY_FIELDS.contains(property) && entity.test(target);
            if (object instanceof Block block) {
                return POSITION_FIELDS.contains(property) && chunk.owns(block.getWorld(), block.getX() >> 4, block.getZ() >> 4);
            }
            if (object instanceof Chunk area) return POSITION_FIELDS.contains(property) && chunk.owns(area.getWorld(), area.getX(), area.getZ());
            if (object instanceof Location) return POSITION_FIELDS.contains(property);
            return object instanceof World && WORLD_FIELDS.contains(property);
        }
    }
    private EventBridge() { }
    public static Listener register(Plugin plugin, WebhookDispatcher dispatcher, List<EventBinding> bindings) {
        return register(plugin, dispatcher, bindings, null);
    }
    public static Listener register(Plugin plugin, WebhookDispatcher dispatcher, List<EventBinding> bindings, RegionReads regionReads) {
        Listener listener = new Listener() { };
        try {
            for (EventBinding binding : bindings) {
                Class<? extends Event> event = resolve(binding.eventClass());
                Bukkit.getPluginManager().registerEvent(event, listener, EventPriority.valueOf(binding.priority().toUpperCase(Locale.ROOT)), (ignored, value) -> {
                    Map<String, Object> data = new LinkedHashMap<>();
                    binding.payload().forEach((k, template) -> data.put(k, render(value, template, regionReads)));
                    dispatcher.publish(binding.type(), data, binding.route());
                }, plugin, binding.ignoreCancelled());
            }
            return listener;
        } catch (RuntimeException e) { HandlerList.unregisterAll(listener); throw e; }
    }
    public static Class<? extends Event> resolve(String name) {
        for (String prefix : List.of("", "com.eldryn.webconnector.", "org.bukkit.event.", "org.bukkit.event.player.", "org.bukkit.event.block.", "org.bukkit.event.entity.", "org.bukkit.event.inventory.", "org.bukkit.event.server.", "org.bukkit.event.world.", "io.papermc.paper.event.", "com.destroystokyo.paper.event.")) {
            try { return Class.forName(prefix + name).asSubclass(Event.class); }
            catch (ClassNotFoundException | ClassCastException ignored) { }
        }
        throw new IllegalArgumentException("Unknown event class: " + name);
    }
    public static String render(Event event, String template) {
        return render(event, template, null);
    }
    public static String render(Event event, String template, RegionReads regionReads) {
        Matcher matcher = TOKEN.matcher(template); StringBuilder output = new StringBuilder();
        while (matcher.find()) matcher.appendReplacement(output, Matcher.quoteReplacement(read(event, matcher.group(1), regionReads)));
        matcher.appendTail(output); return output.toString();
    }
    private static String read(Object object, String path, RegionReads regionReads) {
        String[] segments = path.split("\\."); if (segments.length > 8) return "";
        for (String segment : segments) {
            if (object == null || segment.equalsIgnoreCase("class") || segment.equalsIgnoreCase("getClass")) return "";
            Object next = null;
            for (Method method : object.getClass().getMethods()) {
                String name = method.getName();
                if (method.getParameterCount() != 0 || method.getReturnType() == void.class || !(name.startsWith("get") || name.startsWith("is"))) continue;
                String property = name.substring(name.startsWith("get") ? 3 : 2);
                if (property.equalsIgnoreCase(segment) || name.equalsIgnoreCase(segment)) {
                    if (regionReads != null && !regionReads.allows(object, property.toLowerCase(Locale.ROOT))) return "";
                    try { next = method.invoke(object); } catch (Exception ignored) { }
                    break;
                }
            }
            object = next;
        }
        if (regionReads != null && !(object instanceof CharSequence || object instanceof Number || object instanceof Enum<?>
                || object instanceof Boolean || object instanceof Character || object instanceof UUID || object instanceof org.bukkit.NamespacedKey)) return "";
        return object == null ? "" : String.valueOf(object);
    }
}
