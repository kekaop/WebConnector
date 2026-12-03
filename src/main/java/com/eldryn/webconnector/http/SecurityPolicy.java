package com.eldryn.webconnector.http;

import com.eldryn.webconnector.api.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;

public final class SecurityPolicy {
    public record Key(String name, String secret, boolean enabled, Instant expiresAt, Set<String> actions,
                      Set<String> permissions, boolean allowDangerous, List<String> allowedAddresses) {
        public Key(String name, String secret, boolean enabled, Instant expiresAt, Set<String> actions,
                   Set<String> permissions, boolean allowDangerous) {
            this(name, secret, enabled, expiresAt, actions, permissions, allowDangerous, null);
        }
        public Key {
            if (name == null || !name.matches("[A-Za-z0-9_.-]{1,64}")) throw new IllegalArgumentException("Invalid API key name");
            if (enabled && !strongSecret(secret)) throw new IllegalArgumentException("Enabled API keys require a non-placeholder secret of at least 32 characters");
            actions = Set.copyOf(actions); permissions = Set.copyOf(permissions);
            if (allowedAddresses != null) allowedAddresses = List.copyOf(allowedAddresses);
        }
    }
    private record Credential(Key key, byte[] digest, List<Cidr> addresses) { }
    private final List<Credential> credentials;
    private final List<Cidr> allowlist;
    private final boolean whitelistEnabled;
    private final List<Cidr> trustedProxies;
    private final boolean localDevelopment;
    public SecurityPolicy(List<Key> keys, List<String> allowlist, boolean localDevelopment) {
        this(keys, !allowlist.isEmpty(), allowlist, List.of(), localDevelopment);
    }
    public SecurityPolicy(List<Key> keys, boolean whitelistEnabled, List<String> allowlist, List<String> trustedProxies, boolean localDevelopment) {
        this.localDevelopment = localDevelopment;
        Set<String> names = new HashSet<>(), secrets = new HashSet<>();
        for (Key key : keys) {
            if (!names.add(key.name()) || (key.enabled() && !secrets.add(key.secret()))) throw new IllegalArgumentException("Duplicate API key name or secret");
        }
        if (!localDevelopment && keys.stream().noneMatch(k -> k.enabled() && (k.expiresAt() == null || Instant.now().isBefore(k.expiresAt()))))
            throw new IllegalArgumentException("Configure at least one enabled, unexpired API key; see docs/CONFIGURATION.md");
        credentials = keys.stream().map(key -> new Credential(key, digest(Objects.toString(key.secret(), "")),
                key.allowedAddresses() == null ? null : key.allowedAddresses().stream().map(Cidr::new).toList())).toList();
        this.whitelistEnabled = whitelistEnabled;
        this.allowlist = allowlist.stream().map(Cidr::new).toList();
        this.trustedProxies = trustedProxies.stream().map(Cidr::new).toList();
    }
    public static boolean strongSecret(String secret) {
        if (secret == null || secret.length() < 32) return false;
        String s = secret.toLowerCase(Locale.ROOT);
        return !(s.contains("change-me") || s.contains("replace-") || s.contains("your-secret"));
    }
    public Caller authenticate(InetAddress address, String secret) {
        checkAddress(address);
        return authenticate(address, secret, true);
    }
    void checkAddress(InetAddress address) {
        if (whitelistEnabled && !matches(allowlist, address)) throw forbidden();
    }
    Caller authenticate(InetAddress address, String secret, boolean localConnection) {
        byte[] incoming = digest(secret == null ? "" : secret);
        Credential match = null;
        // Hashes have fixed length; every configured key is compared without early return.
        Instant now = Instant.now();
        for (Credential credential : credentials) {
            boolean equal = MessageDigest.isEqual(credential.digest(), incoming);
            if (equal && active(credential.key(), now)) match = credential;
        }
        if (match != null) {
            if (match.addresses() != null && !matches(match.addresses(), address)) throw forbidden();
            return caller(match.key());
        }
        if (localDevelopment && localConnection && address.isLoopbackAddress() && (secret == null || secret.isEmpty())) return developmentCaller();
        throw new ActionException(401, "unauthorized", "Valid authentication is required");
    }

    public Caller resolveCaller(String identity, String clientAddress) {
        try {
            InetAddress address = literal(clientAddress);
            checkAddress(address);
            if (identity.equals("development:localhost")) return localDevelopment && address.isLoopbackAddress() ? developmentCaller() : null;
            Instant now = Instant.now();
            for (Credential credential : credentials) {
                if (identity.equals("key:" + credential.key().name()) && active(credential.key(), now)
                        && (credential.addresses() == null || matches(credential.addresses(), address))) return caller(credential.key());
            }
            return null;
        } catch (IllegalArgumentException | ActionException e) { return null; }
    }

    record Client(InetAddress address, boolean direct) { }
    Client clientAddress(InetAddress peer, List<String> forwarded, List<String> real) {
        if (!matches(trustedProxies, peer) || (forwarded == null && real == null)) return new Client(peer, true);
        try {
            if (forwarded == null) return new Client(literal(one(real).strip()), false);
            String header = one(forwarded);
            if (header.length() > 4096) throw new IllegalArgumentException();
            String[] chain = header.split(",", -1);
            if (chain.length > 32) throw new IllegalArgumentException();
            InetAddress address = peer;
            for (int i = chain.length - 1; i >= 0 && matches(trustedProxies, address); i--) {
                address = literal(chain[i].strip());
            }
            return new Client(address, false);
        } catch (IllegalArgumentException e) {
            throw new ActionException(400, "invalid_proxy_chain", "Invalid forwarded client address");
        }
    }

    private static String one(List<String> values) {
        if (values.size() != 1) throw new IllegalArgumentException();
        return values.get(0);
    }
    private static boolean matches(List<Cidr> ranges, InetAddress address) { return ranges.stream().anyMatch(c -> c.contains(address)); }
    private static ActionException forbidden() { return new ActionException(403, "ip_forbidden", "Source address is not allowed"); }
    private static boolean active(Key key, Instant now) { return key.enabled() && (key.expiresAt() == null || now.isBefore(key.expiresAt())); }
    private static Caller caller(Key key) { return new Caller("key:" + key.name(), key.actions(), key.permissions(), key.allowDangerous(), true); }
    private static Caller developmentCaller() { return new Caller("development:localhost", Set.of("*"), Set.of(), false, true); }

    private static InetAddress literal(String value) {
        if (value == null || value.length() > 45) throw new IllegalArgumentException();
        try {
            if (value.indexOf(':') >= 0 && value.matches("[0-9A-Fa-f:.]+")) return InetAddress.getByName(value);
            String[] parts = value.split("\\.", -1);
            if (parts.length != 4) throw new IllegalArgumentException();
            byte[] bytes = new byte[4];
            for (int i = 0; i < bytes.length; i++) {
                if (!parts[i].matches("0|[1-9][0-9]{0,2}")) throw new IllegalArgumentException();
                int octet = Integer.parseInt(parts[i]);
                if (octet > 255) throw new IllegalArgumentException();
                bytes[i] = (byte) octet;
            }
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) { throw new IllegalArgumentException(e); }
    }
    private static byte[] digest(String value) {
        try { return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    static final class Cidr {
        private final byte[] network;
        private final int prefix;
        Cidr(String text) {
            try {
                String[] parts = text.split("/", -1);
                if (parts.length > 2 || (parts.length == 2 && !parts[1].matches("[0-9]{1,3}"))) throw new IllegalArgumentException();
                network = literal(parts[0]).getAddress();
                int offset = network.length == 4 && parts[0].contains(":") ? 96 : 0;
                prefix = parts.length == 2 ? Integer.parseInt(parts[1]) - offset : network.length * 8;
                if (prefix < 0 || prefix > network.length * 8) throw new IllegalArgumentException();
            } catch (Exception e) { throw new IllegalArgumentException("Invalid IP allowlist entry"); }
        }
        boolean contains(InetAddress address) {
            byte[] candidate = address.getAddress();
            if (network.length != candidate.length) return false;
            for (int bit = 0; bit < prefix; bit++) if (((network[bit / 8] ^ candidate[bit / 8]) & (1 << (7 - bit % 8))) != 0) return false;
            return true;
        }
    }
}
