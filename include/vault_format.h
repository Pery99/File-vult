#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <QtGlobal>

#include <optional>

namespace sv {

struct VaultEntry {
    QString id;
    QString originalName;
    QString originalPath;
    QString vaultPath;
    qint64 size = 0;
    QDateTime addedAt;
    quint64 blobOffset = 0;
    quint64 blobSize = 0;
    QByteArray streamHeader;
};

struct VaultSecrets {
    QByteArray vaultKey;
    QByteArray passwordKey;
    QByteArray recoveryKey;
};

struct VaultFile {
    QString question;
    QByteArray passwordSalt;
    QByteArray recoverySalt;
    QByteArray passwordVerifierHash;
    QByteArray recoveryVerifierHash;

    QByteArray encVaultKeyByPasswordNonce;
    QByteArray encVaultKeyByPasswordCipher;

    QByteArray encVaultKeyByRecoveryNonce;
    QByteArray encVaultKeyByRecoveryCipher;

    QByteArray payloadNonce;
    QByteArray payloadCipher;
};

struct VaultPayload {
    QVector<VaultEntry> entries;
};

std::optional<QByteArray> serializeVault(const VaultFile& file);
std::optional<VaultFile> deserializeVault(const QByteArray& raw);

QJsonObject payloadToJson(const VaultPayload& payload);
std::optional<VaultPayload> payloadFromJson(const QJsonObject& obj);

} // namespace sv
