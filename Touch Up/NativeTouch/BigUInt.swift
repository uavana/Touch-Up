import Foundation

/// Compact high-performance unsigned big integer tailored for Apple Screen Sharing
/// SRP-6a / DH (up to 4096-bit RFC 5054) modular exponentiation.
/// Stored as little-endian `[UInt64]` limbs (`limbs[0]` is least significant) with no trailing zeros.
public struct BigUInt: Equatable, Sendable {
    public private(set) var limbs: [UInt64]

    public static let zero = BigUInt(limbs: [])
    public static let one = BigUInt(limbs: [1])

    public var isZero: Bool { limbs.isEmpty }
    public var isOdd: Bool { (limbs.first ?? 0) & 1 == 1 }

    public init(_ value: UInt64) {
        self.limbs = value == 0 ? [] : [value]
    }

    public init(limbs: [UInt64]) {
        var trimmed = limbs
        while trimmed.last == 0 {
            trimmed.removeLast()
        }
        self.limbs = trimmed
    }

    public init(bigEndianData data: Data) {
        let bytes = Array(data)
        var start = 0
        while start < bytes.count && bytes[start] == 0 {
            start += 1
        }
        let significant = bytes[start...]
        if significant.isEmpty {
            self.init(limbs: [])
            return
        }
        let limbCount = (significant.count + 7) / 8
        var result = [UInt64](repeating: 0, count: limbCount)
        var byteIdx = bytes.count - 1
        for i in 0..<limbCount {
            var limb: UInt64 = 0
            for shift in stride(from: 0, to: 64, by: 8) {
                if byteIdx < start { break }
                limb |= UInt64(bytes[byteIdx]) << shift
                byteIdx -= 1
            }
            result[i] = limb
        }
        self.init(limbs: result)
    }

    /// Exports big-endian bytes; if `paddedTo` is specified, left-pads with zeros (RFC 5054 `PAD(x)`).
    public func toBigEndianData(paddedTo length: Int? = nil) -> Data {
        var raw: [UInt8] = []
        raw.reserveCapacity(limbs.count * 8)
        for limb in limbs.reversed() {
            for shift in stride(from: 56, through: 0, by: -8) {
                raw.append(UInt8((limb >> shift) & 0xFF))
            }
        }
        var firstNonZero = 0
        while firstNonZero < raw.count && raw[firstNonZero] == 0 {
            firstNonZero += 1
        }
        let trimmed = Array(raw[firstNonZero...])
        if let length {
            if trimmed.count >= length {
                return Data(trimmed.suffix(length))
            }
            return Data(repeating: 0, count: length - trimmed.count) + Data(trimmed)
        }
        return Data(trimmed)
    }

    public var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 64 + (64 - top.leadingZeroBitCount)
    }

    public func bit(at index: Int) -> Bool {
        let limbIdx = index >> 6
        guard limbIdx < limbs.count else { return false }
        return ((limbs[limbIdx] >> (index & 63)) & 1) != 0
    }

    public static func compare(_ a: BigUInt, _ b: BigUInt) -> Int {
        if a.limbs.count != b.limbs.count {
            return a.limbs.count < b.limbs.count ? -1 : 1
        }
        for i in stride(from: a.limbs.count - 1, through: 0, by: -1) {
            if a.limbs[i] != b.limbs[i] {
                return a.limbs[i] < b.limbs[i] ? -1 : 1
            }
        }
        return 0
    }

    public static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        compare(lhs, rhs) < 0
    }

    public static func >= (lhs: BigUInt, rhs: BigUInt) -> Bool {
        compare(lhs, rhs) >= 0
    }

    public static func + (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        let n = max(lhs.limbs.count, rhs.limbs.count)
        var out = [UInt64](repeating: 0, count: n + 1)
        var carry: UInt64 = 0
        for i in 0..<n {
            let a = i < lhs.limbs.count ? lhs.limbs[i] : 0
            let b = i < rhs.limbs.count ? rhs.limbs[i] : 0
            let (s1, o1) = a.addingReportingOverflow(b)
            let (s2, o2) = s1.addingReportingOverflow(carry)
            out[i] = s2
            carry = (o1 ? 1 : 0) + (o2 ? 1 : 0)
        }
        out[n] = carry
        return BigUInt(limbs: out)
    }

    /// Requires `lhs >= rhs`; otherwise returns `.zero`.
    public static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        guard compare(lhs, rhs) >= 0 else { return .zero }
        var out = [UInt64](repeating: 0, count: lhs.limbs.count)
        var borrow: UInt64 = 0
        for i in 0..<lhs.limbs.count {
            let a = lhs.limbs[i]
            let b = i < rhs.limbs.count ? rhs.limbs[i] : 0
            let (d1, o1) = a.subtractingReportingOverflow(b)
            let (d2, o2) = d1.subtractingReportingOverflow(borrow)
            out[i] = d2
            borrow = (o1 ? 1 : 0) + (o2 ? 1 : 0)
        }
        return BigUInt(limbs: out)
    }

    public static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        if lhs.isZero || rhs.isZero { return .zero }
        let m = lhs.limbs.count
        let n = rhs.limbs.count
        var out = [UInt64](repeating: 0, count: m + n)
        for i in 0..<m {
            let a = lhs.limbs[i]
            var carry: UInt64 = 0
            for j in 0..<n {
                let (hi, lo) = a.multipliedFullWidth(by: rhs.limbs[j])
                let (s1, o1) = out[i + j].addingReportingOverflow(lo)
                let (s2, o2) = s1.addingReportingOverflow(carry)
                out[i + j] = s2
                carry = hi &+ (o1 ? 1 : 0) &+ (o2 ? 1 : 0)
            }
            out[i + n] = out[i + n] &+ carry
        }
        return BigUInt(limbs: out)
    }

    public func shiftedLeft(by bits: Int) -> BigUInt {
        guard !isZero, bits > 0 else { return self }
        let limbShift = bits >> 6
        let bitShift = bits & 63
        var out = [UInt64](repeating: 0, count: limbs.count + limbShift + (bitShift == 0 ? 0 : 1))
        if bitShift == 0 {
            for i in 0..<limbs.count {
                out[i + limbShift] = limbs[i]
            }
        } else {
            var carry: UInt64 = 0
            for i in 0..<limbs.count {
                out[i + limbShift] = (limbs[i] << bitShift) | carry
                carry = limbs[i] >> (64 - bitShift)
            }
            out[limbs.count + limbShift] = carry
        }
        return BigUInt(limbs: out)
    }

    public func shiftedRight(by bits: Int) -> BigUInt {
        guard !isZero, bits > 0 else { return self }
        let limbShift = bits >> 6
        if limbShift >= limbs.count { return .zero }
        let bitShift = bits & 63
        let newCount = limbs.count - limbShift
        var out = [UInt64](repeating: 0, count: newCount)
        if bitShift == 0 {
            for i in 0..<newCount {
                out[i] = limbs[i + limbShift]
            }
        } else {
            for i in 0..<newCount {
                let low = limbs[i + limbShift] >> bitShift
                let high = (i + limbShift + 1 < limbs.count) ? (limbs[i + limbShift + 1] << (64 - bitShift)) : 0
                out[i] = low | high
            }
        }
        return BigUInt(limbs: out)
    }

    public static func % (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(!rhs.isZero, "Division by zero")
        if compare(lhs, rhs) < 0 { return lhs }
        if compare(lhs, rhs) == 0 { return .zero }

        var rem = lhs
        let rhsBits = rhs.bitWidth
        var shift = rem.bitWidth - rhsBits
        var shiftedDivisor = rhs.shiftedLeft(by: shift)

        while shift >= 0 {
            if compare(rem, shiftedDivisor) >= 0 {
                rem = rem - shiftedDivisor
            }
            if shift == 0 { break }
            shift -= 1
            shiftedDivisor = shiftedDivisor.shiftedRight(by: 1)
        }
        return rem
    }

    /// Computes `(self ^ exponent) mod modulus`.
    /// Uses CIOS Montgomery multiplication for odd moduli (e.g. RFC 5054 primes).
    public func modPow(_ exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        precondition(!modulus.isZero, "Modulus must be non-zero")
        if modulus == .one { return .zero }
        if exponent.isZero { return .one }

        let base = self % modulus
        if base.isZero { return .zero }

        if modulus.isOdd {
            return Self.montgomeryModPow(base: base, exponent: exponent, modulus: modulus)
        }

        var result = BigUInt.one
        var power = base
        let bits = exponent.bitWidth
        for i in 0..<bits {
            if exponent.bit(at: i) {
                result = (result * power) % modulus
            }
            power = (power * power) % modulus
        }
        return result
    }

    // MARK: - CIOS Montgomery Multiplication

    private static func montgomeryModPow(base: BigUInt, exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        let k = modulus.limbs.count
        let n = modulus.limbs

        // n0Prime = -n[0]^(-1) mod 2^64 (Newton-Raphson)
        let n0 = n[0]
        var inv = n0
        for _ in 0..<6 {
            inv = inv &* (2 &- n0 &* inv)
        }
        let n0Prime = 0 &- inv

        // Compute R^2 mod N (R = 2^(64*k)) via in-place doubling to avoid heap allocations
        let rModNInitial = BigUInt.one.shiftedLeft(by: 64 * k) % modulus
        var r2 = padLimbs(rModNInitial.limbs, to: k)
        for _ in 0..<(64 * k) {
            var carry: UInt64 = 0
            for i in 0..<k {
                let nextCarry = r2[i] >> 63
                r2[i] = (r2[i] << 1) | carry
                carry = nextCarry
            }
            var ge = carry != 0
            if !ge {
                ge = true
                for i in stride(from: k - 1, through: 0, by: -1) {
                    if r2[i] != n[i] {
                        ge = r2[i] > n[i]
                        break
                    }
                }
            }
            if ge {
                var borrow: UInt64 = 0
                for i in 0..<k {
                    let (d1, o1) = r2[i].subtractingReportingOverflow(n[i])
                    let (d2, o2) = d1.subtractingReportingOverflow(borrow)
                    r2[i] = d2
                    borrow = (o1 ? 1 : 0) + (o2 ? 1 : 0)
                }
            }
        }
        let basePadded = padLimbs(base.limbs, to: k)
        let onePadded = padLimbs([1], to: k)
        var scratch = [UInt64](repeating: 0, count: k + 2)

        var acc = montMul(onePadded, r2, n: n, n0Prime: n0Prime, k: k, scratch: &scratch)
        var cur = montMul(basePadded, r2, n: n, n0Prime: n0Prime, k: k, scratch: &scratch)

        let expBits = exponent.bitWidth
        for i in 0..<expBits {
            if exponent.bit(at: i) {
                acc = montMul(acc, cur, n: n, n0Prime: n0Prime, k: k, scratch: &scratch)
            }
            if i + 1 < expBits {
                cur = montMul(cur, cur, n: n, n0Prime: n0Prime, k: k, scratch: &scratch)
            }
        }

        let finalLimbs = montMul(acc, onePadded, n: n, n0Prime: n0Prime, k: k, scratch: &scratch)
        return BigUInt(limbs: finalLimbs)
    }

    private static func padLimbs(_ limbs: [UInt64], to k: Int) -> [UInt64] {
        if limbs.count >= k {
            return Array(limbs.prefix(k))
        }
        return limbs + [UInt64](repeating: 0, count: k - limbs.count)
    }

    private static func montMul(
        _ a: [UInt64],
        _ b: [UInt64],
        n: [UInt64],
        n0Prime: UInt64,
        k: Int,
        scratch t: inout [UInt64]
    ) -> [UInt64] {
        for idx in 0..<(k + 2) {
            t[idx] = 0
        }

        for i in 0..<k {
            let ai = a[i]
            var carry: UInt64 = 0
            for j in 0..<k {
                let (hi, lo) = ai.multipliedFullWidth(by: b[j])
                let (s1, o1) = t[j].addingReportingOverflow(lo)
                let (s2, o2) = s1.addingReportingOverflow(carry)
                t[j] = s2
                carry = hi &+ (o1 ? 1 : 0) &+ (o2 ? 1 : 0)
            }
            let (sTop, oTop) = t[k].addingReportingOverflow(carry)
            t[k] = sTop
            t[k + 1] = oTop ? 1 : 0

            let m = t[0] &* n0Prime

            let (hi0, lo0) = m.multipliedFullWidth(by: n[0])
            let (_, o0) = t[0].addingReportingOverflow(lo0)
            var carry2 = hi0 &+ (o0 ? 1 : 0)

            for j in 1..<k {
                let (hi, lo) = m.multipliedFullWidth(by: n[j])
                let (s1, o1) = t[j].addingReportingOverflow(lo)
                let (s2, o2) = s1.addingReportingOverflow(carry2)
                t[j - 1] = s2
                carry2 = hi &+ (o1 ? 1 : 0) &+ (o2 ? 1 : 0)
            }
            let (sk, ok) = t[k].addingReportingOverflow(carry2)
            t[k - 1] = sk
            t[k] = t[k + 1] &+ (ok ? 1 : 0)
            t[k + 1] = 0
        }

        var ge = t[k] > 0
        if !ge {
            ge = true
            for i in stride(from: k - 1, through: 0, by: -1) {
                if t[i] != n[i] {
                    ge = t[i] > n[i]
                    break
                }
            }
        }
        if ge {
            var borrow: UInt64 = 0
            for i in 0..<k {
                let (d1, o1) = t[i].subtractingReportingOverflow(n[i])
                let (d2, o2) = d1.subtractingReportingOverflow(borrow)
                t[i] = d2
                borrow = (o1 ? 1 : 0) + (o2 ? 1 : 0)
            }
        }

        return Array(t[0..<k])
    }
}
