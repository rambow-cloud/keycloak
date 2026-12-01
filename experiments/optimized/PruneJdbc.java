import io.quarkus.bootstrap.model.ApplicationModelBuilder;
import io.quarkus.bootstrap.model.MutableJarApplicationModel;
import io.quarkus.maven.dependency.ArtifactKey;
import io.quarkus.maven.dependency.ResolvedDependency;
import io.quarkus.maven.dependency.ResolvedDependencyBuilder;

import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Set;

// Build only. Use the model types shipped in the pinned Keycloak distribution.
class PruneJdbc {
    private static final Set<String> REMOVED = Set.of(
            "org.mariadb.jdbc:mariadb-java-client",
            "com.mysql:mysql-connector-j",
            "com.microsoft.sqlserver:mssql-jdbc",
            "com.h2database:h2",
            "com.oracle.database.jdbc:ojdbc17",
            "com.oracle.database.nls:orai18n"
    );
    private static final Set<String> EXTENSIONS = Set.of("h2", "mariadb", "mssql", "mysql", "oracle");

    private static boolean excluded(String group, String artifact) {
        if (REMOVED.contains(group + ":" + artifact)) {
            return true;
        }
        return group.equals("io.quarkus") && EXTENSIONS.stream().anyMatch(vendor ->
                artifact.equals("quarkus-jdbc-" + vendor) || artifact.equals("quarkus-jdbc-" + vendor + "-deployment"));
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]).toRealPath();
        Path file = root.resolve("lib/deployment/appmodel.dat");
        MutableJarApplicationModel original;
        try (var input = new ObjectInputStream(Files.newInputStream(file))) {
            original = (MutableJarApplicationModel) input.readObject();
        }
        var model = original.getAppModel(root);
        var builder = new ApplicationModelBuilder()
                .setAppArtifact(ResolvedDependencyBuilder.newInstance().fromMap(model.getAppArtifact().asMap()))
                .setPlatformImports(model.getPlatforms());
        var retained = new HashMap<ArtifactKey, List<String>>();
        var removed = new ArrayList<Path>();
        boolean mariadb = false;
        boolean postgres = false;
        for (ResolvedDependency dep : model.getDependencies()) {
            String group = dep.getGroupId();
            String name = dep.getArtifactId();
            boolean drop = excluded(group, name);
            mariadb |= group.equals("org.mariadb.jdbc") && name.equals("mariadb-java-client");
            postgres |= group.equals("org.postgresql") && name.equals("postgresql");
            var paths = new ArrayList<String>();
            for (Path path : dep.getResolvedPaths()) {
                Path resolved = path.normalize();
                if (!resolved.startsWith(root.resolve("lib")) || !Files.isRegularFile(resolved)) {
                    throw new IllegalStateException("Unexpected dependency path: " + path);
                }
                if (drop) {
                    removed.add(resolved);
                } else {
                    paths.add(root.relativize(resolved).toString());
                }
            }
            if (!drop) {
                retained.put(dep.getKey(), paths);
                builder.addDependency(ResolvedDependencyBuilder.newInstance().fromMap(dep.asMap()));
            }
        }
        if (!mariadb || !postgres) {
            throw new IllegalStateException("Review the upstream distribution's JDBC inventory");
        }
        for (var capability : model.getExtensionCapabilities()) {
            String[] coords = capability.getExtension().split(":");
            if (coords.length < 2 || !excluded(coords[0], coords[1])) {
                builder.addExtensionCapabilities(capability);
            }
        }
        model.getReloadableWorkspaceDependencies().stream().filter(retained::containsKey)
                .forEach(builder::addReloadableWorkspaceModule);
        model.getRemovedResources().forEach((key, resources) -> {
            if (retained.containsKey(key)) {
                builder.addRemovedResources(key, resources);
            }
        });
        Path app = model.getAppArtifact().getResolvedPaths().getSinglePath();
        var pruned = new MutableJarApplicationModel(original.getBaseName(), retained, builder.build(),
                original.getUserProvidersDirectory(), root.relativize(app).toString());
        try (var output = new ObjectOutputStream(Files.newOutputStream(file))) {
            output.writeObject(pruned);
        }
        for (Path path : removed.stream().distinct().toList()) {
            Files.delete(path);
            System.out.println("Removed " + root.relativize(path));
        }
    }
}
