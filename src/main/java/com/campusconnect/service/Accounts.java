package com.campusconnect.service;

import com.campusconnect.util.CampusException;
import com.campusconnect.util.Json;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Usernames, passwords and login tokens.
 * Passwords are stored only as PBKDF2 hashes with a random salt. Login tokens live in memory.
 */
public class Accounts {
    private static final int ITERATIONS = 120_000;
    private static final int MAX_USERS = 5000;
    private static final int MAX_FAILS = 8;
    private static final long LOCK_MILLIS = 10 * 60 * 1000L;
    private static final long SESSION_MILLIS = 14L * 24 * 60 * 60 * 1000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] DUMMY_SALT = new byte[16]; // used so unknown usernames take as long as real ones

    private static class User {
        final String username;
        final String name;
        final String role;
        final byte[] salt;
        final byte[] hash;
        final int iterations;
        final String privilege;
        final boolean suspended;
        final long suspendedUntil;

        User(String username, String name, String role, byte[] salt, byte[] hash, int iterations) {
            this(username, name, role, salt, hash, iterations, "user", false, 0L);
        }

        User(String username, String name, String role, byte[] salt, byte[] hash, int iterations, String privilege, boolean suspended) {
            this(username, name, role, salt, hash, iterations, privilege, suspended, suspended ? Long.MAX_VALUE : 0L);
        }

        User(String username, String name, String role, byte[] salt, byte[] hash, int iterations, String privilege, boolean suspended, long suspendedUntil) {
            this.username = username;
            this.name = name;
            this.role = "teacher".equals(role) ? "teacher" : "student";
            this.salt = salt;
            this.hash = hash;
            this.iterations = iterations;
            this.privilege = "superadmin".equals(privilege) ? "superadmin" :
                    ("admin".equals(privilege) || "moderator".equals(privilege) ? privilege : "user");
            this.suspendedUntil = suspended ? suspendedUntil : 0L;
            this.suspended = suspended && (suspendedUntil == Long.MAX_VALUE || suspendedUntil > System.currentTimeMillis());
        }
    }

    private static class Attempts {
        int fails;
        long lockedUntil;
    }

    private static class Session {
        final String username;
        final long expires;

        Session(String username, long expires) {
            this.username = username;
            this.expires = expires;
        }
    }

    private final Map<String, User> users = new HashMap<>();
    private final Map<String, Attempts> attempts = new HashMap<>();
    private final Map<String, Session> sessions = new HashMap<>();
    private Runnable onChange = () -> { };

    /** Called after a new account is created, so the data can be saved. */
    public void setOnChange(Runnable onChange) {
        this.onChange = onChange;
    }

    private static String normalize(String username) {
        String u = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        return u.length() > 40 ? u.substring(0, 40) : u;
    }

    private static String cleanName(String name, String fallback) {
        String n = name == null ? "" : name.replaceAll("\\p{Cntrl}", "").trim();
        if (n.length() > 40) {
            n = n.substring(0, 40).trim();
        }
        return n.isEmpty() ? fallback : n;
    }

    private static byte[] hash(String password, byte[] salt, int iterations) {
        String safe = password == null || password.length() > 100 ? "" : password;
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(new PBEKeySpec(safe.toCharArray(), salt, iterations, 256)).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Creates an account and logs it in. Returns the login token. */
    public String register(String username, String password, String name) throws CampusException {
        return register(username, password, name, "student");
    }

    /** Creates a role-specific account. Role is a self-selected category, not verified identity. */
    public String register(String username, String password, String name, String role) throws CampusException {
        String selectedRole = "teacher".equalsIgnoreCase(role) ? "teacher" : "student";
        String u = normalize(username);
        if (!u.matches("[a-z0-9_]{3,20}")) {
            throw new CampusException("Username must be 3 to 20 letters, numbers or underscores.");
        }
        if (password == null || password.length() < 6 || password.length() > 100) {
            throw new CampusException("Password must be 6 to 100 characters.");
        }
        synchronized (this) {
            if (users.containsKey(u)) {
                throw new CampusException("That username is taken.");
            }
            if (users.size() >= MAX_USERS) {
                throw new CampusException(503, "Sign-ups are full right now.");
            }
        }
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        String privilege;
        synchronized (this) {
            boolean bootstrap = "jayed".equalsIgnoreCase(System.getenv("CAMPUSCONNECT_BOOTSTRAP_SUPERADMIN"));
            if (bootstrap && users.isEmpty() && !"jayed".equals(u))
                throw new CampusException(403, "The first account must use the reserved username Jayed.");
            if ("jayed".equals(u) && !users.isEmpty() && !users.containsKey(u))
                throw new CampusException(403, "That username is reserved for the super administrator.");
            privilege = users.isEmpty() && bootstrap && "jayed".equals(u) ? "superadmin" : "user";
        }
        User user = new User(u, cleanName(name, u), selectedRole, salt, hash(password, salt, ITERATIONS), ITERATIONS, privilege, false);
        String token;
        synchronized (this) {
            if (users.containsKey(u)) {
                throw new CampusException("That username is taken.");
            }
            users.put(u, user);
            token = newSession(u);
        }
        onChange.run();
        return token;
    }

    /** Checks the password and returns a login token. Eight wrong tries lock the account for ten minutes. */
    public String login(String username, String password) throws CampusException {
        String u = normalize(username);
        User user;
        synchronized (this) {
            Attempts a = attempts.get(u);
            long now = System.currentTimeMillis();
            if (a != null && a.lockedUntil > now) {
                throw new CampusException(429, "Too many wrong tries. Try again in "
                        + ((a.lockedUntil - now) / 60000 + 1) + " minute(s).");
            }
            user = users.get(u);
            if (user != null && user.suspended) throw new CampusException(403, "This account is suspended. Contact a CampusConnect administrator.");
        }
        byte[] salt = user != null ? user.salt : DUMMY_SALT;
        int iterations = user != null ? user.iterations : ITERATIONS;
        byte[] computed = hash(password, salt, iterations);
        boolean ok = user != null && MessageDigest.isEqual(computed, user.hash);
        synchronized (this) {
            if (ok) {
                attempts.remove(u);
                return newSession(u);
            }
            long now = System.currentTimeMillis();
            if (attempts.size() > 10_000) {
                attempts.values().removeIf(x -> x.lockedUntil < now && x.fails == 0);
                if (attempts.size() > 50_000) {
                    attempts.clear();
                }
            }
            Attempts a = attempts.computeIfAbsent(u, k -> new Attempts());
            a.fails++;
            if (a.fails >= MAX_FAILS) {
                a.lockedUntil = now + LOCK_MILLIS;
                a.fails = 0;
            }
        }
        throw new CampusException("Wrong username or password.");
    }

    /** Changes a login username after checking the current password. */
    public void changeUsername(String username, String password, String newUsername) throws CampusException {
        String oldName=normalize(username), next=normalize(newUsername);
        if (!next.matches("[a-z0-9_]{3,20}")) throw new CampusException("Username must be 3 to 20 letters, numbers or underscores.");
        synchronized(this) {
            User user=users.get(oldName);
            if(user==null || !MessageDigest.isEqual(hash(password,user.salt,user.iterations),user.hash))
                throw new CampusException("Current password is incorrect.");
            if(!oldName.equals(next) && users.containsKey(next)) throw new CampusException("That username is already taken.");
            if(!oldName.equals(next)) {
                users.remove(oldName);
                if ("jayed".equals(oldName)) throw new CampusException(403, "The root administrator username is reserved and cannot be changed.");
                users.put(next,new User(next,user.name,user.role,user.salt,user.hash,user.iterations,user.privilege,user.suspended));
                for(Map.Entry<String,Session> e:sessions.entrySet())
                    if(e.getValue().username.equals(oldName)) e.setValue(new Session(next,e.getValue().expires));
            }
        }
        onChange.run();
    }

    /** Changes a password after verifying the current password; other sessions are revoked. */
    public void changePassword(String username, String currentToken, String oldPassword, String newPassword)
            throws CampusException {
        String u=normalize(username);
        if (newPassword==null || newPassword.length()<6 || newPassword.length()>100)
            throw new CampusException("New password must be 6 to 100 characters.");
        User user;
        synchronized(this) { user=users.get(u); }
        if(user==null || !MessageDigest.isEqual(hash(oldPassword,user.salt,user.iterations),user.hash))
            throw new CampusException("Current password is incorrect.");
        byte[] salt=new byte[16]; RANDOM.nextBytes(salt);
        User updated=new User(user.username,user.name,user.role,salt,hash(newPassword,salt,ITERATIONS),ITERATIONS,user.privilege,user.suspended);
        synchronized(this) {
            users.put(u,updated);
            sessions.entrySet().removeIf(e -> e.getValue().username.equals(u) && !e.getKey().equals(currentToken));
        }
        onChange.run();
    }

    public synchronized void logout(String token) {
        if (token != null) {
            sessions.remove(token);
        }
    }

    /** The username this token belongs to, or null if it is unknown or expired. */
    public synchronized String usernameFor(String token) {
        if (token == null) {
            return null;
        }
        Session s = sessions.get(token);
        if (s == null) {
            return null;
        }
        if (s.expires < System.currentTimeMillis() || isSuspended(s.username)) {
            sessions.remove(token);
            return null;
        }
        return s.username;
    }

    public synchronized boolean exists(String username) { return users.containsKey(username); }

    public synchronized String privilegeFor(String username) {
        User user = users.get(normalize(username));
        return user == null ? "user" : user.privilege;
    }

    public synchronized boolean isSuspended(String username) {
        User user = users.get(normalize(username));
        return user != null && user.suspended && (user.suspendedUntil == Long.MAX_VALUE || user.suspendedUntil > System.currentTimeMillis());
    }

    public synchronized List<Map<String,Object>> adminAccounts() {
        List<Map<String,Object>> result = new ArrayList<>();
        for (User u : users.values()) {
            Map<String,Object> item = new HashMap<>();
            item.put("username", u.username); item.put("name", u.name);
            item.put("role", u.role); item.put("privilege", u.privilege);
            boolean activeSuspension = u.suspended && (u.suspendedUntil == Long.MAX_VALUE || u.suspendedUntil > System.currentTimeMillis());
            item.put("suspended", activeSuspension);
            item.put("suspendedUntil", activeSuspension ? u.suspendedUntil : 0L);
            result.add(item);
        }
        result.sort((a,b) -> String.valueOf(a.get("username")).compareTo(String.valueOf(b.get("username"))));
        return result;
    }

    public synchronized void setPrivilege(String actor, String username, String privilege) throws CampusException {
        if (!"superadmin".equals(privilegeFor(actor))) throw new CampusException(403, "Only a Super Admin can assign staff roles.");
        String target = normalize(username);
        User old = users.get(target);
        if (old == null) throw new CampusException(404, "Account not found.");
        boolean rootActor = "jayed".equals(normalize(actor));
        if ("jayed".equals(target)) throw new CampusException(403, "The root Super Admin account is protected.");
        if ("superadmin".equals(old.privilege) && !rootActor)
            throw new CampusException(403, "This account cannot be modified with your current permissions.");
        if (!"user".equals(privilege) && !"admin".equals(privilege) && !"moderator".equals(privilege) && !"superadmin".equals(privilege))
            throw new CampusException("Choose User, Moderator, Admin or Super Admin.");
        if ("superadmin".equals(privilege) && !rootActor)
            throw new CampusException(403, "Only the account owner can appoint a Super Admin.");
        users.put(target, new User(old.username, old.name, old.role, old.salt, old.hash, old.iterations, privilege, isSuspended(target), old.suspendedUntil));
        onChange.run();
    }

    public synchronized void setSuspended(String actor, String username, boolean suspended) throws CampusException {
        setSuspended(actor, username, suspended, suspended ? 7 : 0);
    }

    public synchronized void setSuspended(String actor, String username, boolean suspended, int days) throws CampusException {
        String target = normalize(username);
        User old = users.get(target);
        if (old == null) throw new CampusException(404, "Account not found.");
        boolean rootActor = "jayed".equals(normalize(actor));
        if ("jayed".equals(target)) throw new CampusException(403, "The root Super Admin account is protected.");
        if ("superadmin".equals(old.privilege) && !rootActor)
            throw new CampusException(403, "This account cannot be modified with your current permissions.");
        if (suspended && (days < 1 || days > 365)) throw new CampusException("Choose a suspension period from 1 to 365 days.");
        long until = suspended ? System.currentTimeMillis() + days * 24L * 60L * 60L * 1000L : 0L;
        users.put(target, new User(old.username, old.name, old.role, old.salt, old.hash, old.iterations, old.privilege, suspended, until));
        if (suspended) sessions.entrySet().removeIf(e -> e.getValue().username.equals(target));
        onChange.run();
    }

    public synchronized void deleteAccount(String actor, String username) throws CampusException {
        String target = normalize(username);
        User old = users.get(target);
        if (old == null) throw new CampusException(404, "Account not found.");
        boolean rootActor = "jayed".equals(normalize(actor));
        if ("jayed".equals(target)) throw new CampusException(403, "The root Super Admin account cannot be deleted.");
        if ("superadmin".equals(old.privilege) && !rootActor)
            throw new CampusException(403, "This account cannot be modified with your current permissions.");
        users.remove(target);
        sessions.entrySet().removeIf(e -> e.getValue().username.equals(target));
        attempts.remove(target);
        onChange.run();
    }

    public synchronized List<String> usernames() {
        List<String> names = new ArrayList<>(users.keySet());
        Collections.sort(names);
        return names;
    }

    public synchronized String roleFor(String username) {
        User user = users.get(normalize(username));
        return user == null ? "student" : user.role;
    }

    public synchronized String displayName(String username) {
        User u = users.get(username);
        return u != null ? u.name : username;
    }

    private String newSession(String username) { // caller holds the lock
        long now = System.currentTimeMillis();
        if (sessions.size() > 5000) {
            sessions.values().removeIf(s -> s.expires < now);
        }
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        sessions.put(token, new Session(username, now + SESSION_MILLIS));
        return token;
    }

    // ================= Saving and loading (passwords stay hashed) =================

    public synchronized String toStorageJson() {
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        for (User u : users.values()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append("{\"username\":").append(Json.quote(u.username))
                    .append(",\"name\":").append(Json.quote(u.name))
                    .append(",\"role\":").append(Json.quote(u.role))
                    .append(",\"salt\":").append(Json.quote(Base64.getEncoder().encodeToString(u.salt)))
                    .append(",\"hash\":").append(Json.quote(Base64.getEncoder().encodeToString(u.hash)))
                    .append(",\"iterations\":").append(u.iterations)
                    .append(",\"privilege\":").append(Json.quote(u.privilege))
                    .append(",\"suspended\":").append(isSuspended(u.username))
                    .append(",\"suspendedUntil\":").append(isSuspended(u.username) ? u.suspendedUntil : 0L).append('}');
        }
        return sb.append(']').toString();
    }

    @SuppressWarnings("unchecked")
    public synchronized void load(List<Object> items) {
        for (Object item : items) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<String, Object> m = (Map<String, Object>) item;
            try {
                String username = normalize(Json.getString(m, "username"));
                int iterations = Json.getInt(m, "iterations", ITERATIONS);
                if (!username.matches("[a-z0-9_]{3,20}") || iterations < 1000) {
                    continue;
                }
                byte[] salt = Base64.getDecoder().decode(Json.getString(m, "salt"));
                byte[] hash = Base64.getDecoder().decode(Json.getString(m, "hash"));
                String role = Json.getString(m, "role");
                String privilege = "jayed".equals(username) ? "superadmin" : Json.getString(m, "privilege");
                boolean suspended = Boolean.TRUE.equals(m.get("suspended"));
                long suspendedUntil = m.get("suspendedUntil") instanceof Number ? ((Number)m.get("suspendedUntil")).longValue() : (suspended ? Long.MAX_VALUE : 0L);
                users.put(username, new User(username, cleanName(Json.getString(m, "name"), username),
                        role, salt, hash, iterations, privilege, suspended, suspendedUntil));
            } catch (IllegalArgumentException e) {
                System.err.println("Skipped a damaged account in the data file.");
            }
        }
    }
}
