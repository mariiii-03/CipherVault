#include "rsa.h"
#include <cctype>
#include <iostream>
#include <string>
using namespace std;

int main() {
    uint64 p, q, e, n = 0, d = 0;
    while (true) {
        cout << "Enter p q e: ";
        if (!(std::cin >> p >> q >> e)) {
            return 1;
        }

        try {
            generate_keys(p, q, e, n, d);
            break;
        } 
        catch (const std::invalid_argument &ex) {
            cout << "Error: " << ex.what() << "\n";
        }
    }
    int k;
    try {
        k = block_size(n);
    } 
    catch (const std::invalid_argument &ex) {
        cout << "Error: " << ex.what() << "\n";
        return 1;
    }

    cout << "Public key: n = " << n << ", e = " << e << "\n";
    cout << "Private key: d = " << d << "\n";
    cout << "Block size: " << k << " letters\n";

    std::string line;
    std::getline(std::cin, line);          // baaki line ko khatam krdo
    std::cout << "Message: ";
    std::getline(std::cin, line);

    // cleaned message (letters only, upper case, padded with X)
    std::string cleaned;
    for (size_t i = 0; i < line.size(); i++) {
        unsigned char c = (unsigned char)line[i];
        if (std::isalpha(c)) {
            cleaned += (char)std::toupper(c);
        }
    }
    cout << "Cleaned: " << cleaned << endl;

    std::string padded = cleaned;

    while (padded.size() % (size_t)k != 0) {
        padded += 'X';
    }

    cout << "Plaintext blocks:";

    for (size_t i = 0; i < padded.size(); i += (size_t)k) {
        uint64 M = 0;
        for (int j = 0; j < k; j++) {
            M = M * 100 + (uint64)(padded[i + j] - 'A');
        }
        cout << " " << M;
    }
    cout << endl;

    std::string cipher = encrypt_text(line, n, e);

    cout << "Ciphertext: " << cipher << "\n";
    cout << "Decrypted: " << decrypt_text(cipher, n, d) << endl;
    
    return 0;
}
