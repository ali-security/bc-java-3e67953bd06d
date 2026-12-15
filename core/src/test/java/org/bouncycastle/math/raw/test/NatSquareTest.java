package org.bouncycastle.math.raw.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.math.raw.Nat192;
import org.bouncycastle.math.raw.Nat224;
import org.bouncycastle.math.raw.Nat256;
import org.bouncycastle.math.raw.Nat384;
import org.bouncycastle.math.raw.Nat512;

/**
 * Checks the fixed-size NatXXX.square implementations against BigInteger, including inputs that
 * triggered the carry propagation bug in NatXXX.square (CVE-2016-1000340).
 */
public class NatSquareTest
    extends TestCase
{
    private static final SecureRandom RANDOM = new SecureRandom();

    public void testSquare_Random()
    {
        int COUNT = 1000;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(6, generateSquareInput_Random(6));
            checkSquare(7, generateSquareInput_Random(7));
            checkSquare(8, generateSquareInput_Random(8));
            checkSquare(12, generateSquareInput_Random(12));
            checkSquare(16, generateSquareInput_Random(16));
        }
    }

    public void testNat192Square_CarryBug()
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(6, generateSquareInput_CarryBug(6));
        }
    }

    public void testNat224Square_CarryBug()
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(7, generateSquareInput_CarryBug(7));
        }
    }

    public void testNat256Square_CarryBug()
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(8, generateSquareInput_CarryBug(8));
        }
    }

    public void testNat384Square_CarryBug()
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(12, generateSquareInput_CarryBug(12));
        }
    }

    public void testNat512Square_CarryBug()
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(16, generateSquareInput_CarryBug(16));
        }
    }

    /*
     * Example input demonstrating the carry propagation bug in Nat192.square, as reported by Joseph
     * Friel on dev-crypto (reached via the difference term squared in Nat384.square).
     */
    public void testNat384Square_CarryBug_Reported()
    {
        BigInteger X = new BigInteger("2fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd", 16);

        checkSquare(12, fromBigInteger(12, X));
    }

    private static void checkSquare(int len, int[] x)
    {
        BigInteger X = Nat.toBigInteger(len, x);
        BigInteger R = X.multiply(X);

        int[] zz = Nat.create(len * 2);
        square(len, x, zz);
        assertEquals(R, Nat.toBigInteger(len * 2, zz));

        if (len <= 8)
        {
            int xOff = 3, zzOff = 5;

            int[] xx = new int[xOff + len];
            System.arraycopy(x, 0, xx, xOff, len);
            int[] zzz = new int[zzOff + len * 2];
            square(len, xx, xOff, zzz, zzOff);

            int[] t = Nat.create(len * 2);
            System.arraycopy(zzz, zzOff, t, 0, len * 2);
            assertEquals(R, Nat.toBigInteger(len * 2, t));
        }
    }

    private static void square(int len, int[] x, int[] zz)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, zz);
            break;
        case 7:
            Nat224.square(x, zz);
            break;
        case 8:
            Nat256.square(x, zz);
            break;
        case 12:
            Nat384.square(x, zz);
            break;
        case 16:
            Nat512.square(x, zz);
            break;
        default:
            throw new IllegalArgumentException("len");
        }
    }

    private static void square(int len, int[] x, int xOff, int[] zz, int zzOff)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, xOff, zz, zzOff);
            break;
        case 7:
            Nat224.square(x, xOff, zz, zzOff);
            break;
        case 8:
            Nat256.square(x, xOff, zz, zzOff);
            break;
        default:
            throw new IllegalArgumentException("len");
        }
    }

    private static int[] fromBigInteger(int len, BigInteger x)
    {
        int[] z = Nat.create(len);
        for (int i = 0; i < len; ++i)
        {
            z[i] = x.intValue();
            x = x.shiftRight(32);
        }
        return z;
    }

    private static int[] generateSquareInput_Random(int len)
    {
        int[] x = Nat.create(len);
        for (int i = 0; i < len; ++i)
        {
            x[i] = RANDOM.nextInt();
        }
        return x;
    }

    private static int[] generateSquareInput_CarryBug(int len)
    {
        int[] x = Nat.create(len);
        x[0] = RANDOM.nextInt() >>> 1;
        x[1] = -1;
        x[2] = -1;
        x[3] = -1 << 16;
        x[4] = -1;
        return x;
    }
}
