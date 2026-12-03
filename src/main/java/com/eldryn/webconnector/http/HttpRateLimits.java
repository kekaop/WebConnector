package com.eldryn.webconnector.http;

import com.eldryn.webconnector.api.ActionException;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** Monotonic token buckets for admitted HTTP requests. All limiter state is bounded. */
public final class HttpRateLimits {
    public record Rule(int perMinute, int burst) {
        public Rule {
            if (perMinute < 1 || perMinute > 1000000 || burst < 1 || burst > 1000000) {
                throw new IllegalArgumentException("HTTP limiter values must be between 1 and 1000000");
            }
        }
        long full() { return burst * MINUTE; }
    }
    public record Settings(boolean enabled, Rule global, Rule ip, Rule apiKey, Rule action, Rule authFailures, int concurrent) { }
    private static final long MINUTE = TimeUnit.MINUTES.toNanos(1);
    private final Settings settings;
    private final LongSupplier nanoTime;
    private final int capacity;
    private record Bucket(Rule rule, long time, long units) {
        // A whole token is MINUTE units, so every elapsed nanosecond adds exactly perMinute units.
        long at(long now) {
            long elapsed = now - time;
            return elapsed >= ceilDivide(rule.full() - units, rule.perMinute()) ? rule.full() : units + elapsed * rule.perMinute();
        }
        long secondsUntil(long amount, long now) {
            return Math.max(1L, ceilDivide(amount - at(now), TimeUnit.SECONDS.toNanos(1) * rule.perMinute()));
        }
    }
    private final Map<String, Bucket> buckets = new HashMap<>();
    private long cleanedAt, spaceAvailableAt;
    private boolean spaceAvailabilityKnown;

    public HttpRateLimits(Settings settings) { this(settings, System::nanoTime, 20000); }
    HttpRateLimits(Settings settings, LongSupplier nanoTime, int capacity) {
        this.settings = settings; this.nanoTime = nanoTime; this.capacity = capacity; cleanedAt = nanoTime.getAsLong();
    }
    Settings settings() { return settings; }
    void global() { acquire("global", settings.global()); }
    void ip(String ip) { acquire("ip:" + ip, settings.ip()); }
    void key(String key) { acquire("key:" + key, settings.apiKey()); }
    void action(String name) { acquire("action:" + name, settings.action()); }
    void beginAuthentication(String ip) { acquire("auth:" + ip, settings.authFailures()); }
    synchronized void refundAuthentication(String ip) {
        String identity = "auth:" + ip;
        Bucket bucket = buckets.get(identity);
        if (bucket == null) return;
        long now = nanoTime.getAsLong();
        long units = bucket.at(now) + MINUTE;
        if (units >= bucket.rule().full()) buckets.remove(identity);
        else buckets.put(identity, new Bucket(bucket.rule(), now, units));
    }

    synchronized void acquire(String key, Rule rule) {
        if (!settings.enabled()) return;
        long now = nanoTime.getAsLong();
        if (now - cleanedAt >= MINUTE) cleanup(now);
        Bucket bucket = buckets.get(key);
        if (bucket == null && buckets.size() >= capacity) {
            if (now - cleanedAt >= TimeUnit.SECONDS.toNanos(1)) cleanup(now);
            if (buckets.size() >= capacity) {
                if (!spaceAvailabilityKnown) {
                    long retry = buckets.values().stream().mapToLong(b -> b.secondsUntil(b.rule().full(), now)).min().orElse(1);
                    spaceAvailableAt = now + TimeUnit.SECONDS.toNanos(retry);
                    spaceAvailabilityKnown = true;
                }
                throw exceeded(Math.max(1, ceilDivide(spaceAvailableAt - now, TimeUnit.SECONDS.toNanos(1))));
            }
        }
        long units = bucket == null ? rule.full() : bucket.at(now);
        if (units < MINUTE) throw exceeded(bucket.secondsUntil(MINUTE, now));
        buckets.put(key, new Bucket(rule, now, units - MINUTE));
    }

    private void cleanup(long now) {
        cleanedAt = now;
        spaceAvailabilityKnown = false;
        buckets.entrySet().removeIf(entry -> entry.getValue().at(now) == entry.getValue().rule().full());
    }
    private static long ceilDivide(long value, long divisor) { return value <= 0 ? 0 : (value - 1) / divisor + 1; }
    static ActionException exceeded(long retryAfter) {
        return new ActionException(429, "rate_limited", "Request rate limit exceeded", retryAfter);
    }
}
