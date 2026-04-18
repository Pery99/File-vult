#include "crypto_utils.h"

#include <sodium.h>

namespace {

bool ensureSodiumInit() {
    static const bool initialized = sodium_init() >= 0;
    return initialized;
}

} // namespace

namespace sv::crypto {

QByteArray randomBytes(int size) {
    if (!ensureSodiumInit() || size <= 0) {
        return {};
    }

    QByteArray out(size, '\0');
    randombytes_buf(out.data(), static_cast<size_t>(size));
    return out;
}

QByteArray deriveKeyArgon2id(const QString& secret, const QByteArray& salt, int outLen) {
    if (!ensureSodiumInit() || salt.size() != crypto_pwhash_SALTBYTES || outLen <= 0) {
        return {};
    }

    QByteArray key(outLen, '\0');
    const QByteArray secretBytes = secret.toUtf8();

    if (crypto_pwhash(
            reinterpret_cast<unsigned char*>(key.data()),
            static_cast<unsigned long long>(key.size()),
            secretBytes.constData(),
            static_cast<unsigned long long>(secretBytes.size()),
            reinterpret_cast<const unsigned char*>(salt.constData()),
            KdfOpsLimit,
            KdfMemLimit,
            crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return {};
    }

    return key;
}

QByteArray hashForVerification(const QString& value, const QByteArray& salt) {
    return deriveKeyArgon2id(value, salt, 32);
}

bool constantTimeEqual(const QByteArray& a, const QByteArray& b) {
    if (a.size() != b.size()) {
        return false;
    }
    return sodium_memcmp(a.constData(), b.constData(), static_cast<size_t>(a.size())) == 0;
}

std::optional<AeadBlob> encryptAead(const QByteArray& plaintext, const QByteArray& key) {
    if (!ensureSodiumInit() || key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
        return std::nullopt;
    }

    AeadBlob blob;
    blob.nonce = randomBytes(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    if (blob.nonce.isEmpty()) {
        return std::nullopt;
    }

    blob.cipher.resize(
        plaintext.size() + static_cast<int>(crypto_aead_xchacha20poly1305_ietf_ABYTES));

    unsigned long long cipherLen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            reinterpret_cast<unsigned char*>(blob.cipher.data()),
            &cipherLen,
            reinterpret_cast<const unsigned char*>(plaintext.constData()),
            static_cast<unsigned long long>(plaintext.size()),
            nullptr,
            0,
            nullptr,
            reinterpret_cast<const unsigned char*>(blob.nonce.constData()),
            reinterpret_cast<const unsigned char*>(key.constData())) != 0) {
        return std::nullopt;
    }

    blob.cipher.resize(static_cast<int>(cipherLen));
    return blob;
}

std::optional<QByteArray> decryptAead(const AeadBlob& blob, const QByteArray& key) {
    if (!ensureSodiumInit() ||
        key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES ||
        blob.nonce.size() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES ||
        blob.cipher.size() < static_cast<int>(crypto_aead_xchacha20poly1305_ietf_ABYTES)) {
        return std::nullopt;
    }

    QByteArray plain(blob.cipher.size(), '\0');
    unsigned long long plainLen = 0;

    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            reinterpret_cast<unsigned char*>(plain.data()),
            &plainLen,
            nullptr,
            reinterpret_cast<const unsigned char*>(blob.cipher.constData()),
            static_cast<unsigned long long>(blob.cipher.size()),
            nullptr,
            0,
            reinterpret_cast<const unsigned char*>(blob.nonce.constData()),
            reinterpret_cast<const unsigned char*>(key.constData())) != 0) {
        return std::nullopt;
    }

    plain.resize(static_cast<int>(plainLen));
    return plain;
}

void secureZero(QByteArray& data) {
    if (!data.isEmpty()) {
        sodium_memzero(data.data(), static_cast<size_t>(data.size()));
    }
    data.clear();
}

} // namespace sv::crypto
