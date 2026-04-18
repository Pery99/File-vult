#include "vault_format.h"

#include <QJsonArray>
#include <QJsonDocument>

#include <cstring>

namespace {

const QByteArray kMagic = "SVLT1";

QByteArray toB64(const QByteArray& bytes) {
    return bytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}

QByteArray fromB64(const QString& text) {
    return QByteArray::fromBase64(
        text.toUtf8(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}

} // namespace

namespace sv {

std::optional<QByteArray> serializeVault(const VaultFile& file) {
    QJsonObject header;
    header["version"] = 1;
    header["question"] = file.question;
    header["passwordSalt"] = QString::fromUtf8(toB64(file.passwordSalt));
    header["recoverySalt"] = QString::fromUtf8(toB64(file.recoverySalt));
    header["passwordVerifierHash"] = QString::fromUtf8(toB64(file.passwordVerifierHash));
    header["recoveryVerifierHash"] = QString::fromUtf8(toB64(file.recoveryVerifierHash));
    header["encVaultKeyByPasswordNonce"] =
        QString::fromUtf8(toB64(file.encVaultKeyByPasswordNonce));
    header["encVaultKeyByPasswordCipher"] =
        QString::fromUtf8(toB64(file.encVaultKeyByPasswordCipher));
    header["encVaultKeyByRecoveryNonce"] =
        QString::fromUtf8(toB64(file.encVaultKeyByRecoveryNonce));
    header["encVaultKeyByRecoveryCipher"] =
        QString::fromUtf8(toB64(file.encVaultKeyByRecoveryCipher));
    header["payloadNonce"] = QString::fromUtf8(toB64(file.payloadNonce));
    header["payloadCipher"] = QString::fromUtf8(toB64(file.payloadCipher));

    const QByteArray headerJson = QJsonDocument(header).toJson(QJsonDocument::Compact);
    if (headerJson.isEmpty()) {
        return std::nullopt;
    }

    QByteArray out;
    out.append(kMagic);

    quint32 headerLen = static_cast<quint32>(headerJson.size());
    out.append(reinterpret_cast<const char*>(&headerLen), sizeof(headerLen));
    out.append(headerJson);
    return out;
}

std::optional<VaultFile> deserializeVault(const QByteArray& raw) {
    if (raw.size() < kMagic.size() + static_cast<int>(sizeof(quint32))) {
        return std::nullopt;
    }

    if (raw.first(kMagic.size()) != kMagic) {
        return std::nullopt;
    }

    quint32 headerLen = 0;
    memcpy(&headerLen, raw.constData() + kMagic.size(), sizeof(headerLen));

    const int offset = kMagic.size() + static_cast<int>(sizeof(quint32));
    if (offset + static_cast<int>(headerLen) > raw.size()) {
        return std::nullopt;
    }

    const QByteArray headerBytes = raw.mid(offset, static_cast<int>(headerLen));
    const QJsonDocument doc = QJsonDocument::fromJson(headerBytes);
    if (!doc.isObject()) {
        return std::nullopt;
    }

    const QJsonObject obj = doc.object();
    VaultFile file;
    file.question = obj.value("question").toString();
    file.passwordSalt = fromB64(obj.value("passwordSalt").toString());
    file.recoverySalt = fromB64(obj.value("recoverySalt").toString());
    file.passwordVerifierHash = fromB64(obj.value("passwordVerifierHash").toString());
    file.recoveryVerifierHash = fromB64(obj.value("recoveryVerifierHash").toString());
    file.encVaultKeyByPasswordNonce = fromB64(obj.value("encVaultKeyByPasswordNonce").toString());
    file.encVaultKeyByPasswordCipher = fromB64(obj.value("encVaultKeyByPasswordCipher").toString());
    file.encVaultKeyByRecoveryNonce = fromB64(obj.value("encVaultKeyByRecoveryNonce").toString());
    file.encVaultKeyByRecoveryCipher = fromB64(obj.value("encVaultKeyByRecoveryCipher").toString());
    file.payloadNonce = fromB64(obj.value("payloadNonce").toString());
    file.payloadCipher = fromB64(obj.value("payloadCipher").toString());

    if (file.passwordSalt.isEmpty() || file.recoverySalt.isEmpty() || file.payloadCipher.isEmpty() ||
        file.payloadNonce.isEmpty()) {
        return std::nullopt;
    }

    return file;
}

QJsonObject payloadToJson(const VaultPayload& payload) {
    QJsonArray arr;
    for (const VaultEntry& e : payload.entries) {
        QJsonObject item;
        item["id"] = e.id;
        item["name"] = e.originalName;
        item["originalPath"] = e.originalPath;
        item["vaultPath"] = e.vaultPath;
        item["size"] = static_cast<double>(e.size);
        item["addedAt"] = e.addedAt.toString(Qt::ISODateWithMs);
        item["blobOffset"] = static_cast<double>(e.blobOffset);
        item["blobSize"] = static_cast<double>(e.blobSize);
        item["streamHeader"] = QString::fromUtf8(toB64(e.streamHeader));
        arr.append(item);
    }

    QJsonObject root;
    root["entries"] = arr;
    return root;
}

std::optional<VaultPayload> payloadFromJson(const QJsonObject& obj) {
    if (!obj.contains("entries") || !obj.value("entries").isArray()) {
        return std::nullopt;
    }

    VaultPayload payload;
    const QJsonArray arr = obj.value("entries").toArray();
    for (const QJsonValue& value : arr) {
        if (!value.isObject()) {
            return std::nullopt;
        }

        const QJsonObject item = value.toObject();
        VaultEntry e;
        e.id = item.value("id").toString();
        e.originalName = item.value("name").toString();
        e.originalPath = item.value("originalPath").toString();
        e.vaultPath = item.value("vaultPath").toString();
        e.size = static_cast<qint64>(item.value("size").toDouble());
        e.addedAt = QDateTime::fromString(item.value("addedAt").toString(), Qt::ISODateWithMs);
        e.blobOffset = static_cast<quint64>(item.value("blobOffset").toDouble());
        e.blobSize = static_cast<quint64>(item.value("blobSize").toDouble());
        e.streamHeader = fromB64(item.value("streamHeader").toString());

        if (e.id.isEmpty() || e.originalName.isEmpty() || e.streamHeader.isEmpty()) {
            return std::nullopt;
        }

        if (e.vaultPath.isEmpty()) {
            e.vaultPath = e.originalName;
        }

        payload.entries.push_back(e);
    }

    return payload;
}

} // namespace sv
