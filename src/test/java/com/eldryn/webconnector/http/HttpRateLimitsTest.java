package com.eldryn.webconnector.http;

import com.eldryn.webconnector.api.ActionException;
import org.junit.jupiter.api.Test;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

class HttpRateLimitsTest {
    @Test void bucketsRefillReportDelayAndRetireIdleKeys() {
        AtomicLong time = new AtomicLong();
        var rule = new HttpRateLimits.Rule(6, 2);
        var limits = new HttpRateLimits(new HttpRateLimits.Settings(true, rule, rule, rule, rule, rule, 8), time::get, 1);
        limits.ip("one"); limits.ip("one");
        assertEquals(10, assertThrows(ActionException.class, () -> limits.ip("one")).retryAfter());
        assertThrows(ActionException.class, () -> limits.ip("two"));
        time.set(TimeUnit.SECONDS.toNanos(7));
        assertEquals(3, assertThrows(ActionException.class, () -> limits.ip("one")).retryAfter());
        time.set(TimeUnit.MINUTES.toNanos(1));
        assertDoesNotThrow(() -> limits.ip("two"));
    }
}
