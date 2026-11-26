/* Copyright (c) 2026 YOFC IOT and others. SPDX-License-Identifier: EPL-2.0 */
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Repair the four upstream bundle manifests after Milo's relocation of Guava. */
class WireMilo {
    private static final String VERSION = "1.1.2";
    private static final String SHADED = "org.eclipse.milo.shaded.com.google.common.";

    public static void main(String[] args) throws IOException {
        Path input = Path.of(args[0]);
        Path output = Files.createDirectories(Path.of(args[1]));
        wire(input, output, "stack-core", true, "base", "cache", "primitives");
        wire(input, output, "transport", false, "base", "collect", "primitives");
        wire(input, output, "sdk-core", false, "base");
        wire(input, output, "sdk-client", false, "base", "cache", "primitives");
    }

    private static void wire(Path input, Path output, String host, boolean export, String... packages)
            throws IOException {
        Path source = input.resolve("milo-" + host + "-" + VERSION + ".jar");
        try (JarFile jar = new JarFile(source.toFile())) {
            Manifest manifest = jar.getManifest();
            var headers = manifest.getMainAttributes();
            if (!("org.eclipse.milo." + host).equals(headers.getValue("Bundle-SymbolicName"))
                    || !VERSION.equals(headers.getValue("Bundle-Version"))) {
                throw new IOException("Unexpected Milo manifest in " + source);
            }
            String header = export ? "Export-Package" : "Import-Package";
            String range = export ? VERSION : "[" + VERSION + "," + VERSION + "]";
            String additions = Stream.of(packages).map(p -> SHADED + p + ";version=\"" + range + "\"")
                    .collect(Collectors.joining(","));
            headers.putValue(header, headers.getValue(header) + "," + additions);
            // A distinct host revision makes Deployment Admin update already-resolved bundles.
            headers.putValue("Bundle-Version", VERSION + ".kura1");
            try (var out = new JarOutputStream(Files.newOutputStream(output.resolve(host + ".jar")))) {
                var manifestEntry = jar.getJarEntry(JarFile.MANIFEST_NAME);
                out.putNextEntry(entry(manifestEntry));
                manifest.write(out);
                out.closeEntry();
                var entries = jar.entries();
                while (entries.hasMoreElements()) {
                    var original = entries.nextElement();
                    String name = original.getName();
                    if (JarFile.MANIFEST_NAME.equalsIgnoreCase(name)) {
                        continue;
                    }
                    if (name.toUpperCase(Locale.ROOT).matches("META-INF/(SIG-[^/]+|[^/]+\\.(SF|RSA|DSA|EC))")) {
                        throw new IOException("Cannot rewrite a signed Milo bundle: " + source);
                    }
                    out.putNextEntry(entry(original));
                    try (var in = jar.getInputStream(original)) {
                        in.transferTo(out);
                    }
                    out.closeEntry();
                }
            }
        }
    }

    private static JarEntry entry(JarEntry source) {
        var entry = new JarEntry(source.getName());
        entry.setTime(source.getTime());
        return entry;
    }
}
