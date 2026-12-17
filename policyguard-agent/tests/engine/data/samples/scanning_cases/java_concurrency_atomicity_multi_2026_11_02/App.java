import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
public class App {
    static void create(Path path) throws IOException {
        if (Files.exists(path)) return;
        Files.write(path, new byte[0]);  // EXPECT_FINDING
    }
    static void replace(Path source, Path target) throws IOException {
        if (!Files.exists(target)) return;
        Files.move(source, target);  // EXPECT_FINDING
    }
}
