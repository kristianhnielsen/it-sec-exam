"""
Number Theory Functions for Cryptography
Contains functions for primitive roots and Linear Congruential Generator (LCG)
"""

import math
from typing import List, Optional


def gcd(a: int, b: int) -> int:
    """Calculate the Greatest Common Divisor using Euclidean algorithm"""
    while b:
        a, b = b, a % b
    return a


def euler_totient(n: int) -> int:
    """
    Calculate Euler's totient function φ(n)
    φ(n) counts the positive integers up to n that are relatively prime to n
    """
    result = n
    p = 2
    while p * p <= n:
        if n % p == 0:
            while n % p == 0:
                n //= p
            result -= result // p
        p += 1
    if n > 1:
        result -= result // n
    return result


def prime_factors(n: int) -> List[int]:
    """Find all unique prime factors of n"""
    factors = []
    d = 2
    while d * d <= n:
        while n % d == 0:
            if not factors or factors[-1] != d:
                factors.append(d)
            n //= d
        d += 1
    if n > 1:
        factors.append(n)
    return factors


def power_mod(base: int, exp: int, mod: int) -> int:
    """
    Compute (base^exp) % mod efficiently using modular exponentiation
    """
    result = 1
    base = base % mod
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        exp = exp >> 1
        base = (base * base) % mod
    return result


def is_primitive_root(g: int, n: int) -> bool:
    """
    Check if g is a primitive root modulo n
    A number g is a primitive root modulo n if every number coprime to n
    is congruent to a power of g modulo n
    """
    if gcd(g, n) != 1:
        return False

    phi = euler_totient(n)
    prime_factors_phi = prime_factors(phi)

    # Check if g^(phi/p) ≠ 1 (mod n) for all prime factors p of phi
    for p in prime_factors_phi:
        if power_mod(g, phi // p, n) == 1:
            return False

    return True


def find_primitive_root(n: int) -> Optional[int]:
    """
    Find the smallest primitive root modulo n
    Returns None if no primitive root exists

    Primitive roots exist for n = 1, 2, 4, p^k, or 2*p^k where p is an odd prime
    """
    if n == 1:
        return 0
    if n == 2:
        return 1

    # Check if primitive root exists for n
    # Primitive roots exist only for n = 1, 2, 4, p^k, 2*p^k (p odd prime)

    for g in range(1, n):
        if is_primitive_root(g, n):
            return g

    return None


def find_all_primitive_roots(n: int, limit: Optional[int] = None) -> List[int]:
    """
    Find all primitive roots modulo n up to a limit
    If limit is None, finds all primitive roots less than n
    """
    if limit is None:
        limit = n

    roots = []
    for g in range(1, min(limit, n)):
        if is_primitive_root(g, n):
            roots.append(g)

    return roots


class LinearCongruentialGenerator:
    """
    Linear Congruential Generator (LCG) - a simple pseudorandom number generator

    Formula: X_{n+1} = (a * X_n + c) mod m

    Parameters:
        m: modulus (m > 0)
        a: multiplier (0 < a < m)
        c: increment (0 <= c < m)
        seed: initial value X_0 (0 <= seed < m)

    Common parameter sets:
    - Numerical Recipes: m=2^32, a=1664525, c=1013904223
    - Borland C/C++: m=2^32, a=22695477, c=1
    - glibc: m=2^31, a=1103515245, c=12345
    - MINSTD: m=2^31-1, a=48271, c=0 (c=0 makes it a Multiplicative LCG)
    """

    def __init__(self, m: int, a: int, c: int, seed: int = 0):
        """
        Initialize the Linear Congruential Generator

        Args:
            m: modulus (m > 0)
            a: multiplier (0 < a < m)
            c: increment (0 <= c < m)
            seed: initial value (0 <= seed < m)
        """
        if m <= 0:
            raise ValueError("Modulus m must be positive")
        if not (0 < a < m):
            raise ValueError("Multiplier a must be in range (0, m)")
        if not (0 <= c < m):
            raise ValueError("Increment c must be in range [0, m)")
        if not (0 <= seed < m):
            raise ValueError("Seed must be in range [0, m)")

        self.m = m
        self.a = a
        self.c = c
        self.current = seed
        self.initial_seed = seed

    def next(self) -> int:
        """Generate the next random number in the sequence"""
        self.current = (self.a * self.current + self.c) % self.m
        return self.current

    def next_float(self) -> float:
        """Generate the next random number as a float in [0, 1)"""
        return self.next() / self.m

    def generate_sequence(self, n: int) -> List[int]:
        """Generate a sequence of n random numbers"""
        return [self.next() for _ in range(n)]

    def reset(self, new_seed: Optional[int] = None):
        """Reset the generator to initial seed or a new seed"""
        if new_seed is not None:
            if not (0 <= new_seed < self.m):
                raise ValueError("Seed must be in range [0, m)")
            self.current = new_seed
            self.initial_seed = new_seed
        else:
            self.current = self.initial_seed

    @classmethod
    def numerical_recipes(cls, seed: int = 0):
        """Create LCG with Numerical Recipes parameters"""
        return cls(m=2**32, a=1664525, c=1013904223, seed=seed)

    @classmethod
    def borland(cls, seed: int = 0):
        """Create LCG with Borland C/C++ parameters"""
        return cls(m=2**32, a=22695477, c=1, seed=seed)

    @classmethod
    def glibc(cls, seed: int = 0):
        """Create LCG with glibc parameters"""
        return cls(m=2**31, a=1103515245, c=12345, seed=seed)

    @classmethod
    def minstd(cls, seed: int = 1):
        """Create MINSTD (Multiplicative LCG) - Park & Miller's 'Minimal Standard'"""
        if seed == 0:
            seed = 1  # MINSTD requires non-zero seed
        return cls(m=2**31 - 1, a=48271, c=0, seed=seed)


def lcg_next(x: int, a: int, c: int, m: int) -> int:
    """
    Simple function to compute next value in LCG sequence
    X_{n+1} = (a * X_n + c) mod m
    """
    return (a * x + c) % m


def lcg_sequence(seed: int, a: int, c: int, m: int, n: int) -> List[int]:
    """
    Generate a sequence of n values using LCG

    Args:
        seed: initial value X_0
        a: multiplier
        c: increment
        m: modulus
        n: number of values to generate

    Returns:
        List of n generated values
    """
    sequence = []
    x = seed
    for _ in range(n):
        x = lcg_next(x, a, c, m)
        sequence.append(x)
    return sequence


# Example usage and demonstrations
if __name__ == "__main__":
    print("=== Primitive Root Examples ===\n")

    # Find primitive roots for various moduli
    test_values = [7, 11, 13, 17, 19, 23]

    for n in test_values:
        root = find_primitive_root(n)
        print(f"Smallest primitive root modulo {n}: {root}")

        # Show powers of the primitive root
        if root:
            powers = [power_mod(root, i, n) for i in range(1, n)]
            print(f"  Powers of {root} mod {n}: {powers}")

    print("\n" + "=" * 50 + "\n")

    # Show all primitive roots for a prime
    n = 11
    all_roots = find_all_primitive_roots(n)
    print(f"All primitive roots modulo {n}: {all_roots}")

    print("\n" + "=" * 50)
    print("=== Linear Congruential Generator Examples ===\n")

    # Example 1: Simple LCG
    print("Example 1: Simple LCG")
    lcg = LinearCongruentialGenerator(m=16, a=5, c=3, seed=0)
    sequence = lcg.generate_sequence(20)
    print(f"Sequence: {sequence}")
    print(f"Period: {len(set(sequence))} unique values before repeating\n")

    # Example 2: Numerical Recipes LCG
    print("Example 2: Numerical Recipes LCG")
    nr_lcg = LinearCongruentialGenerator.numerical_recipes(seed=12345)
    nr_sequence = [nr_lcg.next() for _ in range(10)]
    print(f"First 10 values: {nr_sequence[:10]}")
    print(f"As floats [0,1): {[nr_lcg.next_float() for _ in range(5)]}\n")

    # Example 3: MINSTD (Park & Miller)
    print("Example 3: MINSTD (Multiplicative LCG)")
    minstd = LinearCongruentialGenerator.minstd(seed=1)
    minstd_sequence = minstd.generate_sequence(10)
    print(f"First 10 values: {minstd_sequence}")

    # Example 4: Using simple functions
    print("\nExample 4: Using simple LCG functions")
    seed = 7
    a, c, m = 5, 3, 16
    simple_seq = lcg_sequence(seed, a, c, m, 10)
    print(f"LCG({a}, {c}, {m}) starting from {seed}: {simple_seq}")
