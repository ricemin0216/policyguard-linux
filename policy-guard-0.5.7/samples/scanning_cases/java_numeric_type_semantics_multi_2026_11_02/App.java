public class App {
    static int bufferSize(int count, int size) {
        return count * size;  // EXPECT_FINDING
    }
    static int combinedCount(int left, int right) {
        return left + right;  // EXPECT_FINDING
    }
}
