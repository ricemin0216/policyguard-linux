import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
public class App {
    static void remove(Path path) throws IOException {
        Files.deleteIfExists(path);
    }
    static void initialize(Path path) throws IOException {
        Files.write(path, new byte[0], StandardOpenOption.CREATE_NEW);
    }
}
