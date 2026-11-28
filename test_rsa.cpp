#include "rsa.h"
#include <cassert>
#include <iostream>
using namespace std;

template <class F>
static bool throws(F f) {
    try { f(); } 
    catch (const std::invalid_argument &) { 
        return true; 
    }
    return false;
}

int main() {

    assert(mul_mod(7, 8, 5) == 1);
    assert(mul_mod(0, 99, 7) == 0);
    assert(mul_mod(123456789012ULL, 987654321098ULL, 1000036000099ULL) == 813538246183ULL);

    assert(mod_exp(3, 644, 645) == 36);
    assert(mod_exp(1819, 13, 2537) == 2081);
    assert(mod_exp(5, 0, 7) == 1);
    assert(mod_exp(2, 1000000000ULL, 1000000007ULL) == 140625001ULL);
    
    assert(gcd(252, 198) == 18);
    assert(gcd(13, 2436) == 1);
    assert(gcd(17, 0) == 17);

    long long s, t;
    long long g = extended_gcd(252, 198, s, t);
    assert(g == 18 && s == 4 && t == -5);
    g = extended_gcd(4620, 101, s, t);
    assert(g == 1 && s == -35 && t == 1601);

    assert(mod_inverse(3, 7) == 5);
    assert(mod_inverse(101, 4620) == 1601);
    assert(mod_inverse(13, 2436) == 937);
    assert(mod_inverse(43, 600) == 307);
    assert(throws([] { mod_inverse(2, 6); }));

    assert(is_prime(2) && is_prime(2539) && is_prime(1000003));
    assert(!is_prime(0) && !is_prime(1) && !is_prime(2537) && !is_prime(561));

    uint64 n, d;
    generate_keys(43, 59, 13, n, d);
    assert(n == 2537 && d == 937);
    assert(throws([&] { generate_keys(42, 59, 13, n, d); }));
    assert(throws([&] { generate_keys(43, 43, 13, n, d); }));
    assert(throws([&] { generate_keys(43, 59, 2, n, d); }));

    assert(encrypt(1819, 2537, 13) == 2081);
    assert(encrypt(1415, 2537, 13) == 2182);
    assert(decrypt(981, 2537, 937) == 704);
    assert(decrypt(461, 2537, 937) == 1115);
    assert(throws([] { encrypt(2537, 2537, 13); }));
    assert(throws([] { decrypt(2600, 2537, 937); }));

    assert(block_size(2537) == 2);
    assert(encrypt_text("STOP", 2537, 13) == "2081 2182");
    assert(encrypt_text("Stop!", 2537, 13) == "2081 2182");
    assert(encrypt_text("abc", 2537, 13) == "0001 0027");
    assert(decrypt_text("0981 0461", 2537, 937) == "HELP");
    assert(decrypt_text(encrypt_text("DISCRETE", 2537, 13), 2537, 937) == "DISCRETE");

    cout << "All tests passed" << std::endl;
    return 0;
}
