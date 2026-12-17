public class App {
    static int bufferSize(int count, int size) {
        int bytes = count * size;  // EXPECT_FINDING
        return bytes;
    }
}
