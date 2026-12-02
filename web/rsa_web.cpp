// rsa_web.cpp — JSON bridge that lets the browser call the real rsa.cpp.
// Compiled to WebAssembly with Emscripten; see build-wasm.sh.
#include "rsa.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>

#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#define CV_EXPORT EMSCRIPTEN_KEEPALIVE
#else
#define CV_EXPORT
#endif

namespace {

std::string g_out;

std::string escape_json(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (size_t i = 0; i < s.size(); i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

const char *ok(std::string body) {
    g_out = std::move(body);
    return g_out.c_str();
}

const char *fail(const std::string &message) {
    return ok("{\"error\":\"" + escape_json(message) + "\"}");
}

// Strict decimal parse: digits only, no sign, no overflow.
enum class ParseResult { Ok, Invalid, TooBig };

ParseResult parse_u64(const char *text, uint64 &value) {
    if (!text) return ParseResult::Invalid;
    const char *p = text;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return ParseResult::Invalid;

    errno = 0;
    char *end = NULL;
    unsigned long long v = std::strtoull(p, &end, 10);
    if (end == p) return ParseResult::Invalid;
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0') return ParseResult::Invalid;
    if (errno == ERANGE) return ParseResult::TooBig;

    value = (uint64)v;
    return ParseResult::Ok;
}

const char *number_error(const char *fields, bool too_big) {
    if (too_big) {
        return fail(std::string(fields) + " must be below 2^64");
    }
    return fail(std::string(fields) + " must be whole numbers");
}

std::string padded_letters(const std::string &text, int k) {
    std::string letters = clean_text(text);
    while (letters.size() % (size_t)k != 0) letters += 'X';
    return letters;
}

} // namespace

// p, q, e -> { n, phi, d, k }
extern "C" CV_EXPORT const char *cv_keygen(const char *pText, const char *qText, const char *eText) {
    try {
        uint64 p, q, e, n, d;
        ParseResult rp = parse_u64(pText, p);
        ParseResult rq = parse_u64(qText, q);
        ParseResult re = parse_u64(eText, e);
        if (rp != ParseResult::Ok || rq != ParseResult::Ok || re != ParseResult::Ok) {
            const bool too_big = rp == ParseResult::TooBig || rq == ParseResult::TooBig ||
                                 re == ParseResult::TooBig;
            return number_error("p, q and e", too_big);
        }

        generate_keys(p, q, e, n, d); // validates primes, sizes and e
        const uint64 phi = (p - 1) * (q - 1); // safe: generate_keys checked it
        const int k = block_size(n);

        std::ostringstream out;
        out << "{\"n\":\"" << n << "\",\"phi\":\"" << phi << "\",\"d\":\"" << d
            << "\",\"k\":" << k << "}";
        return ok(out.str());
    } catch (const std::exception &ex) {
        return fail(ex.what());
    }
}

// text, n, e -> { k, letters, blocks, cipher }
extern "C" CV_EXPORT const char *cv_encrypt(const char *text, const char *nText, const char *eText) {
    try {
        uint64 n, e;
        ParseResult rn = parse_u64(nText, n);
        ParseResult re = parse_u64(eText, e);
        if (rn != ParseResult::Ok || re != ParseResult::Ok) {
            const bool too_big = rn == ParseResult::TooBig || re == ParseResult::TooBig;
            return number_error("n and e", too_big);
        }

        const std::string input = text ? text : "";
        const int k = block_size(n);
        const std::string letters = padded_letters(input, k);
        const std::vector<uint64> blocks = text_blocks(input, n);
        const std::string cipher = encrypt_text(input, n, e);

        std::ostringstream out;
        out << "{\"k\":" << k << ",\"letters\":\"" << escape_json(letters)
            << "\",\"blocks\":[";
        for (size_t i = 0; i < blocks.size(); i++) {
            if (i) out << ',';
            out << '"' << blocks[i] << '"';
        }
        out << "],\"cipher\":\"" << escape_json(cipher) << "\"}";
        return ok(out.str());
    } catch (const std::exception &ex) {
        return fail(ex.what());
    }
}

// ciphertext, n, d -> { text }
extern "C" CV_EXPORT const char *cv_decrypt(const char *blocksText, const char *nText, const char *dText) {
    try {
        uint64 n, d;
        ParseResult rn = parse_u64(nText, n);
        ParseResult rd = parse_u64(dText, d);
        if (rn != ParseResult::Ok || rd != ParseResult::Ok) {
            const bool too_big = rn == ParseResult::TooBig || rd == ParseResult::TooBig;
            return number_error("n and d", too_big);
        }

        const std::string text = decrypt_text(blocksText ? blocksText : "", n, d);
        return ok("{\"text\":\"" + escape_json(text) + "\"}");
    } catch (const std::exception &ex) {
        return fail(ex.what());
    }
}
