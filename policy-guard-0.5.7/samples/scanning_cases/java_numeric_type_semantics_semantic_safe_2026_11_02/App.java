public class App {
    static int packetSize(int payload, int header) {
        if (payload > Integer.MAX_VALUE - header) throw new ArithmeticException("overflow");
        return payload + header;
    }
    static int capacity(int units, int unitSize) {
        return Math.multiplyExact(units, unitSize);
    }
}
