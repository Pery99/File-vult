#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

namespace sv::crypto {

constexpr int KdfOpsLimit = 4;
constexpr int KdfMemLimit = 134217728;

QByteArray randomBytes(int size);
QByteArray deriveKeyArgon2id(const QString& secret, const QByteArray& salt, int outLen = 32);
QByteArray hashForVerification(const QString& value, const QByteArray& salt);
bool constantTimeEqual(const QByteArray& a, const QByteArray& b);

struct AeadBlob {
    QByteArray nonce;
    QByteArray cipher;
};

std::optional<AeadBlob> encryptAead(const QByteArray& plaintext, const QByteArray& key);
std::optional<QByteArray> decryptAead(const AeadBlob& blob, const QByteArray& key);

void secureZero(QByteArray& data);

} // namespace sv::crypto
