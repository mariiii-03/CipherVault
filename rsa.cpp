#include "rsa.h"
#include <cctype>
#include <limits>
#include <vector>
using namespace std;

// B0: (a*b) mod m, using only + - * / %.
// When m is close to 2^64, (x + y) can wrap before the "% m", so reduce the
// sum by conditional subtraction instead of taking it modulo m.
uint64 mul_mod(uint64 a, uint64 b, uint64 m) {
    if (m == 0) {
        throw std::invalid_argument("modulus is zero");
    }
    a = a % m;
    b = b % m;
    uint64 result = 0;
    while (b > 0) {
        if (b % 2 == 1) {
            result = (result >= m - a) ? result - (m - a) : result + a;
        }
        a = (a >= m - a) ? a - (m - a) : a + a;
        b = b / 2;
    }
    return result;
}

// B1: b^n mod m (Rosen Algorithm 5)
uint64 mod_exp(uint64 b, uint64 n, uint64 m) {
    if (m == 0) {
        throw std::invalid_argument("modulus is zero");
    }
    uint64 x = 1 % m;
    uint64 power = b % m;
    while (n > 0) {
        if (n % 2 == 1) x = mul_mod(x, power, m);
        power = mul_mod(power, power, m);
        n = n / 2;
    }
    return x;
}

// B2: Euclidean algorithm.
uint64 gcd(uint64 a, uint64 b) {
    while (b != 0) {
        uint64 r = a % b;
        a = b;
        b = r;
    }
    return a;
}

// B3: divide forward, substitute backward.
long long extended_gcd(long long a, long long b, long long &s, long long &t) {
    std::vector<long long> quotients;
    long long r0 = a, r1 = b;
    while (r1 != 0) {
        quotients.push_back(r0 / r1);
        long long r2 = r0 % r1;
        r0 = r1;
        r1 = r2;
    }

    long long g = r0;
    long long x = 1, y = 0;
    for (int i = (int)quotients.size() - 1; i >= 0; i--) {
        long long q = quotients[i];
        long long newy = x - q * y;
        x = y;
        y = newy;
    }
    s = x;
    t = y;
    return g;
}

// B4: inverse of a mod m in 0.....m-1.
uint64 mod_inverse(uint64 a, uint64 m) {
    if (m == 0) {
        throw std::invalid_argument("modulus is zero");
    }
    if (m > (uint64)std::numeric_limits<long long>::max()) {
        throw std::invalid_argument("modulus too large for the extended Euclidean step");
    }
    a = a % m;

    long long s, t;
    long long g = extended_gcd((long long)a, (long long)m, s, t);
    if (g != 1) {
        throw std::invalid_argument("no inverse");
    }

    long long r = s % (long long)m;

    if (r < 0) {
        r += (long long)m;
    }
    return (uint64)r;
}

// B5: trial division.
bool is_prime(uint64 n) {
    if (n < 2) {
        return false;
    }
    for (uint64 d = 2; d <= n / d; d++) {
        if (n % d == 0) {
            return false;
        }
    }
    return true;
}

// B6
void generate_keys(uint64 p, uint64 q, uint64 e, uint64 &n, uint64 &d) {
    if (!is_prime(p) || !is_prime(q)) {
        throw std::invalid_argument("p and q must both be prime");
    }

    if (p == q) {
        throw std::invalid_argument("p and q must be different");
    }

    const uint64 u64_max = std::numeric_limits<uint64>::max();
    const uint64 ll_max = (uint64)std::numeric_limits<long long>::max();

    // Reject sizes that would wrap n = p*q or phi = (p-1)(q-1).
    if (p > u64_max / q) {
        throw std::invalid_argument("p * q overflows 64 bits");
    }
    if (p - 1 > ll_max / (q - 1)) {
        throw std::invalid_argument("(p - 1) * (q - 1) is too large for the extended Euclidean step");
    }

    uint64 phi = (p - 1) * (q - 1);

    if (e <= 1 || e >= phi || gcd(e, phi) != 1) {
        throw std::invalid_argument("e must satisfy 1 < e < phi and gcd(e, phi) = 1");
    }
    n = p * q;
    d = mod_inverse(e, phi);
}

// B7
uint64 encrypt(uint64 M, uint64 n, uint64 e) {            //c = M ^ e (mod n)
    if (M >= n) {                      
        throw std::invalid_argument("message block must be less than n");
    }
    return mod_exp(M, e, n);
}
uint64 decrypt(uint64 C, uint64 n, uint64 d) {         // M = c ^ d (mod n)
    if (C >= n) {
        throw std::invalid_argument("ciphertext block must be less than n");
    }
    return mod_exp(C, d, n);
}

// B8: largest k such that 2525...25 (k pairs) < n.
// Capped at k = 9 so the comparison value (18 digits) still fits in uint64.
int block_size(uint64 n) {
    uint64 z = 25;
    if (z >= n) {
        throw std::invalid_argument("n is too small (need n > 25)");
    }
    int k = 1;
    while (k < 9) {
        uint64 next = z * 100 + 25;
        if (next >= n) {
            break;
        }
        z = next;
        k++;
    }
    return k;
}

// B8: letters only, upper case.
std::string clean_text(const std::string &text) {
    std::string letters;
    for (size_t i = 0; i < text.size(); i++) {
        unsigned char c = (unsigned char)text[i];
        if (std::isalpha(c)) {
            letters += (char)std::toupper(c);
        }
    }
    return letters;
}

// B8: pad to a multiple of k and return the plaintext block numbers.
std::vector<uint64> text_blocks(const std::string &text, uint64 n) {
    int k = block_size(n);
    std::string letters = clean_text(text);
    while (letters.size() % (size_t)k != 0) letters += 'X';

    std::vector<uint64> blocks;
    for (size_t i = 0; i < letters.size(); i += (size_t)k) {
        uint64 M = 0;
        for (int j = 0; j < k; j++) {
            M = M * 100 + (uint64)(letters[i + j] - 'A');
        }
        blocks.push_back(M);
    }
    return blocks;
}

// B8
std::string encrypt_text(const std::string &text, uint64 n, uint64 e) {
    std::vector<uint64> blocks = text_blocks(text, n);
    size_t width = std::to_string(n).length();
    std::string out;
    for (size_t i = 0; i < blocks.size(); i++) {
        uint64 C = encrypt(blocks[i], n, e);
        std::string s = std::to_string(C);
        while (s.length() < width) s = "0" + s;
        if (!out.empty()) out += " ";
        out += s;
    }
    return out;
}

std::string decrypt_text(const std::string &blocks, uint64 n, uint64 d) {
    int k = block_size(n);
    std::string result;
    uint64 num = 0;
    bool have_digits = false;
    const uint64 u64_max = std::numeric_limits<uint64>::max();
    for (size_t i = 0; i <= blocks.size(); i++) {
        bool at_end = (i == blocks.size());
        char c = at_end ? ' ' : blocks[i];
        if (c >= '0' && c <= '9') {
            uint64 digit = (uint64)(c - '0');
            if (num > (u64_max - digit) / 10) {
                throw std::invalid_argument("ciphertext block overflows 64 bits");
            }
            num = num * 10 + digit;
            have_digits = true;
        } 
        else if (std::isspace((unsigned char)c)) {
            if (have_digits) {
                uint64 M = decrypt(num, n, d);
                std::string group(k, 'A');
                for (int j = k - 1; j >= 0; j--) {
                    uint64 v = M % 100;
                    M = M / 100;
                    if (v > 25) {
                        throw std::invalid_argument("invalid block: wrong key?");
                    }
                    group[j] = (char)('A' + v);
                }
                result += group;
            }
            num = 0;
            have_digits = false;
        }
        else {
            throw std::invalid_argument("invalid character in ciphertext");
        }
    }
    return result;
}
