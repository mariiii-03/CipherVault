#include "rsa.h"
#include <iostream>
#include <string>
#include <vector>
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
    std::getline(std::cin, line);          // discard the rest of the input line
    std::cout << "Message: ";
    std::getline(std::cin, line);

    // cleaned message (letters only, upper case)
    std::string cleaned = clean_text(line);
    cout << "Cleaned: " << cleaned << endl;

    std::vector<uint64> blocks = text_blocks(line, n);
    cout << "Plaintext blocks:";
    for (size_t i = 0; i < blocks.size(); i++) {
        cout << " " << blocks[i];
    }
    cout << endl;

    std::string cipher = encrypt_text(line, n, e);

    cout << "Ciphertext: " << cipher << "\n";

    // decrypt_text returns the padded blocks, so drop the padding added above.
    std::string decrypted = decrypt_text(cipher, n, d);
    size_t pad = (cleaned.size() % (size_t)k == 0)
                     ? 0
                     : (size_t)k - (cleaned.size() % (size_t)k);
    if (pad <= decrypted.size()) {
        decrypted.resize(decrypted.size() - pad);
    }
    cout << "Decrypted: " << decrypted << endl;
    
    return 0;
}
