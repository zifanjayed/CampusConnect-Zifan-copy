package com.campusconnect.web;

import com.campusconnect.util.CampusException;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Serves the few files inside web/ (and nothing else), plus /healthz for the hosting platform. */
public class StaticHandler implements HttpHandler {
    private static final String NO_CACHE = "no-cache";
    private static final String ONE_DAY = "public, max-age=86400";
    private static final Map<String, String[]> FILES = new LinkedHashMap<>(); // url -> {file, type, cache}

    static {
        FILES.put("/", new String[] {"index.html", "text/html; charset=utf-8", NO_CACHE});
        FILES.put("/game.html", new String[] {"game.html", "text/html; charset=utf-8", NO_CACHE});
        FILES.put("/onboarding.html", new String[] {"onboarding.html", "text/html; charset=utf-8", NO_CACHE});
        FILES.put("/index.html", new String[] {"index.html", "text/html; charset=utf-8", NO_CACHE});
        FILES.put("/manifest.webmanifest", new String[] {"manifest.webmanifest", "application/manifest+json", NO_CACHE});
        FILES.put("/sw.js", new String[] {"sw.js", "text/javascript; charset=utf-8", NO_CACHE});
        FILES.put("/robots.txt", new String[] {"robots.txt", "text/plain; charset=utf-8", ONE_DAY});
        FILES.put("/sitemap.xml", new String[] {"sitemap.xml", "application/xml; charset=utf-8", ONE_DAY});
        FILES.put("/icon-192.png", new String[] {"assets/campusconnect-logo.svg", "image/svg+xml", ONE_DAY});
        FILES.put("/icon-512.png", new String[] {"assets/campusconnect-logo.svg", "image/svg+xml", ONE_DAY});
        FILES.put("/campusconnect-favicon.png", new String[] {"assets/campusconnect-logo.svg", "image/svg+xml", NO_CACHE});
        FILES.put("/campusconnect-app-512.png", new String[] {"assets/campusconnect-logo.svg", "image/svg+xml", NO_CACHE});
        FILES.put("/assets/campusconnect-logo.webp", new String[] {"assets/campusconnect-logo.svg", "image/svg+xml", ONE_DAY});
        FILES.put("/assets/campusconnect-logo.svg", new String[] {"assets/campusconnect-logo.svg", "image/svg+xml", ONE_DAY});
        FILES.put("/assets/new-year-2027.svg", new String[] {"assets/new-year-2027.svg", "image/svg+xml", ONE_DAY});
    }

    private final Path dir;
    private final boolean publicMode;
    private final int port;

    public StaticHandler(Path dir, boolean publicMode, int port) {
        this.dir = dir;
        this.publicMode = publicMode;
        this.port = port;
    }

    /** Names of the files that must exist in web/ (Main checks them at start-up). */
    public static Set<String> requiredFiles() {
        Set<String> names = new java.util.LinkedHashSet<>();
        for (String[] f : FILES.values()) {
            names.add(f[0]);
        }
        return names;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/healthz")) { // no Host check, so health probes from the platform always work
                Http.send(exchange, 200, "text/plain; charset=utf-8", "ok".getBytes(StandardCharsets.UTF_8));
                return;
            }
            Http.checkRequest(exchange, publicMode, port);
            Http.secureHeaders(exchange, publicMode);
            String[] file = FILES.get(path);
            if (!exchange.getRequestMethod().equals("GET") || file == null) {
                Http.sendError(exchange, 404, "Not found.");
                return;
            }
            byte[] bytes;
            try {
                bytes = Files.readAllBytes(dir.resolve(file[0]));
            } catch (NoSuchFileException e) {
                System.err.println("Missing file: " + dir.resolve(file[0]));
                Http.sendError(exchange, 500, "A page file is missing on the server.");
                return;
            }
            Http.send(exchange, 200, file[1], bytes, file[2]);
        } catch (CampusException e) {
            Http.sendError(exchange, e.getStatus(), e.getMessage());
        }
    }
}
