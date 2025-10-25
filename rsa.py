from typing import Generator
# pycryptodome
from Crypto.Util import number
from dataclasses import dataclass


# generate big primes p, q, some exp e and plaintext
# n = p*q
# private key is p, q, n, e
# public key is n, e
# encrypt with C = (plaintext^e) % n
# decrypt with plaintext = (C^d) % n where d is multiplicative modular inv of e mod (p-1 * q-1)
# TODO prove it


@dataclass(frozen=True)
class EncryptedText:
    value : int
    n_bytes : int


def exps(n) -> Generator[int, None, None]:
    # https://stackoverflow.com/questions/8898807/pythonic-way-to-iterate-over-bits-of-integer
    # extract lowest bit length (eg lowest 2^x) using twos complement (basically n & -n), and then iteratively move up to higher bits
    while n:
        b = n & (~n+1)
        yield b.bit_length()-1
        n ^= b



def efficient_mod_exp(val : int, e : int, n : int) -> int:
    # to efficiently perform (val^e)%n , we can use some optimizations
    # first, (a*b) % n = (a % n) * (b % n) % n
    # second, val^e is just val * val.... e times, but can also be written as val^(2^x1+...+2^xn) for some x1-xn
    # third, if we have x^(2^m), this is the same as doing x^2 m times. (eg x^2^2... m times)
    # so, if we have some val^e = val^(2^x1+...+2^xn), this is the same as val^2^x1*val^2^x2...val^2*x3
    # using all of this we can quickly calculate val^e % n

    result = None

    def add_to_result(new_value : int):
        nonlocal result
        if result is None:
            # assume result is already mod n
            result = new_value
        else:
            result = (result * new_value) % n

    for exp in exps(e):
        # so we have val^2^exp * ....
        # find val^2^exp

        # edge case: exp = 0: val^2^0 -> val^1 -> val
        if exp == 0:
            cur_result = val
        else:
            cur_result = val % n
            for _ in range(exp):
                # square m times
                cur_result = (cur_result * cur_result) % n

        add_to_result(cur_result)

    return result if result is not None else 1 # e was zero


        
def encode_str(text : str) -> int:
    text_bytes = text.encode("utf-8")
    n_bytes = len(text_bytes)
    return int.from_bytes(text_bytes, "big"), n_bytes


def encrypt(val : str, e : int, n : int) -> EncryptedText:
    encoded, n_bytes = encode_str(val)
    if encoded >= n:
        raise RuntimeError("Invalid modulus for value, the value must be less than n!")
    encrypted = efficient_mod_exp(encoded, e, n)

    return EncryptedText(encrypted, n_bytes)


def extended_euclidian_alg(a : int, b : int):
    # find values x, y such that ax + by = gcd(a, b)

    rk0 = a
    sk0 = 1
    tk0 = 0
    rk1 = b
    sk1 = 0
    tk1 = 1

    while rk1 != 0:
        q = rk0//rk1
        rkN = rk0 - rk1*q
        skN = sk0 - sk1*q
        tkN = tk0 - tk1*q

        rk0 = rk1
        sk0 = sk1
        tk0 = tk1

        rk1 = rkN
        sk1 = skN
        tk1 = tkN

    return rk0, sk0, tk0


def decrypt(enc : EncryptedText, p : int, q : int, e : int, n : int) -> str:
    # since p and q are both prime and thus coprime aswell, totient(pq) is totient(p) * totient(q) -> (p-1) * (q-1)
    # we need to find d such that it is the multiplicative inverse of e mod (totient(py)), or e mod(p-1*q-1)
    # we can use the extended euclidian algorithm to find values gcd, x, y of e and (p-1*q-1) where gcd(e, (p-1*q-1)) = x*e+y*(p-1*q-1)
    # to find the modular multiplicative inverse, we need to solve for w in the equation ew = 1 (mod (p-1*q-1)). 
    # For there to be a solution, e and (p-1*q-1) must be coprime which they are.

    tot = (p-1) * (q-1)
    _, inv, _ = extended_euclidian_alg(e, tot)

    d = inv % tot
    unencrypted = efficient_mod_exp(enc.value, d, n)


    return unencrypted.to_bytes(enc.n_bytes, "big").decode("utf-8")


# since finding big primes is a whole problem of its own, lets use a library
p = number.getPrime(512)
q = number.getPrime(512)

e = 65537
n = p*q

text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# uses only public key
enc = encrypt(text, e, n)

# knows private key info
dec = decrypt(enc, p, q, e, n)
print(f"{text=}\n{hex(enc.value)=}\n{dec=}")
