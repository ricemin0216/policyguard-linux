public class App {
    static int packetSize(int payload, int header) {
        return payload + header;  // EXPECT_FINDING
    }
    static int capacity(int units, int unitSize) {
        return units * unitSize;  // EXPECT_FINDING
    }
}
