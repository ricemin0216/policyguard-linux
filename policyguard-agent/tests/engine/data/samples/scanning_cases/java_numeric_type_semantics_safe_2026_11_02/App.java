public class App {
    static int bufferSize(int count, int size) {
        return Math.multiplyExact(count, size);
    }
    static int combinedCount(int left, int right) {
        return Math.addExact(left, right);
    }
}
