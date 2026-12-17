import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
public class App {
    static void remove(Path path) throws IOException {
        if (!Files.isRegularFile(path)) return;
        Files.delete(path);  // EXPECT_FINDING
    }
    static void initialize(Path path) throws IOException {
        if (Files.exists(path)) return;
        Files.write(path, new byte[0]);  // EXPECT_FINDING
    }
}
