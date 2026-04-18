#include "vault_manager.h"

#include "crypto_utils.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>

#include <sodium.h>

#include <algorithm>
#include <cstring>

namespace sv {

namespace {

const QByteArray kMagic = "SVLT2";
constexpr quint64 kHeaderSize = 13; // 5-byte magic + 8-byte toc offset
constexpr int kPlainChunk = 1024 * 1024;
constexpr int kCipherChunk = kPlainChunk + crypto_secretstream_xchacha20poly1305_ABYTES;

QString toB64(const QByteArray& bytes) {
    return QString::fromUtf8(bytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QByteArray fromB64(const QString& text) {
    return QByteArray::fromBase64(
        text.toUtf8(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}

} // namespace

VaultManager::VaultManager(QObject* parent)
    : QObject(parent) {}

VaultManager::~VaultManager() {
    cleanupPreviewFiles();
}

bool VaultManager::hasOpenVault() const {
    return m_isOpen;
}

QString VaultManager::currentVaultPath() const {
    return m_vaultPath;
}

QString VaultManager::currentQuestion() const {
    return m_vaultFile.question;
}

QVector<VaultEntry> VaultManager::currentEntries() const {
    return m_payload.entries;
}

QString VaultManager::readQuestion(const QString& path, QString* error) const {
    auto loaded = readVaultFile(path, error);
    if (!loaded.has_value()) {
        return {};
    }
    return loaded->question;
}

bool VaultManager::createVault(const QString& path,
                               const QString& password,
                               const QString& question,
                               const QString& answer,
                               QString* error) {
    if (path.isEmpty() || password.isEmpty() || question.isEmpty() || answer.isEmpty()) {
        if (error) {
            *error = "All fields are required.";
        }
        return false;
    }

    VaultFile file;
    file.question = question;
    file.passwordSalt = crypto::randomBytes(16);
    file.recoverySalt = crypto::randomBytes(16);

    QByteArray passwordKey = crypto::deriveKeyArgon2id(password, file.passwordSalt);
    QByteArray recoveryKey = crypto::deriveKeyArgon2id(answer, file.recoverySalt);

    if (passwordKey.isEmpty() || recoveryKey.isEmpty()) {
        if (error) {
            *error = "Could not derive cryptographic keys.";
        }
        return false;
    }

    file.passwordVerifierHash = crypto::hashForVerification(password, file.passwordSalt);
    file.recoveryVerifierHash = crypto::hashForVerification(answer, file.recoverySalt);

    QByteArray vaultKey = crypto::randomBytes(32);
    auto encVaultByPassword = crypto::encryptAead(vaultKey, passwordKey);
    auto encVaultByRecovery = crypto::encryptAead(vaultKey, recoveryKey);

    if (!encVaultByPassword.has_value() || !encVaultByRecovery.has_value()) {
        if (error) {
            *error = "Could not encrypt vault key.";
        }
        return false;
    }

    file.encVaultKeyByPasswordNonce = encVaultByPassword->nonce;
    file.encVaultKeyByPasswordCipher = encVaultByPassword->cipher;
    file.encVaultKeyByRecoveryNonce = encVaultByRecovery->nonce;
    file.encVaultKeyByRecoveryCipher = encVaultByRecovery->cipher;

    m_payload.entries.clear();
    m_vaultPath = path;
    m_vaultFile = file;
    m_vaultKey = vaultKey;
    m_isOpen = true;

    if (!persistPayload(error)) {
        forceLock();
        return false;
    }

    emit vaultStateChanged();
    return true;
}

bool VaultManager::unlockWithPassword(const QString& path, const QString& password, QString* error) {
    auto loaded = readVaultFile(path, error);
    if (!loaded.has_value()) {
        return false;
    }

    VaultFile file = loaded.value();
    const QByteArray key = crypto::deriveKeyArgon2id(password, file.passwordSalt);
    if (key.isEmpty()) {
        if (error) {
            *error = "Invalid password key derivation.";
        }
        return false;
    }

    const QByteArray verify = crypto::hashForVerification(password, file.passwordSalt);
    if (!crypto::constantTimeEqual(verify, file.passwordVerifierHash)) {
        if (error) {
            *error = "Wrong password.";
        }
        return false;
    }

    crypto::AeadBlob wrapped{file.encVaultKeyByPasswordNonce, file.encVaultKeyByPasswordCipher};
    auto vaultKey = crypto::decryptAead(wrapped, key);
    if (!vaultKey.has_value()) {
        if (error) {
            *error = "Could not decrypt vault key.";
        }
        return false;
    }

    if (!loadPayload(file, vaultKey.value(), error)) {
        return false;
    }

    m_vaultPath = path;
    m_vaultFile = file;
    m_vaultKey = vaultKey.value();
    m_isOpen = true;

    emit vaultStateChanged();
    return true;
}

bool VaultManager::unlockWithRecovery(const QString& path,
                                      const QString& answer,
                                      const QString& newPassword,
                                      QString* error) {
    if (answer.isEmpty() || newPassword.isEmpty()) {
        if (error) {
            *error = "Recovery answer and new password are required.";
        }
        return false;
    }

    auto loaded = readVaultFile(path, error);
    if (!loaded.has_value()) {
        return false;
    }

    VaultFile file = loaded.value();

    const QByteArray recoveryKey = crypto::deriveKeyArgon2id(answer, file.recoverySalt);
    if (recoveryKey.isEmpty()) {
        if (error) {
            *error = "Invalid recovery key derivation.";
        }
        return false;
    }

    const QByteArray verify = crypto::hashForVerification(answer, file.recoverySalt);
    if (!crypto::constantTimeEqual(verify, file.recoveryVerifierHash)) {
        if (error) {
            *error = "Wrong recovery answer.";
        }
        return false;
    }

    crypto::AeadBlob wrapped{file.encVaultKeyByRecoveryNonce, file.encVaultKeyByRecoveryCipher};
    auto vaultKey = crypto::decryptAead(wrapped, recoveryKey);
    if (!vaultKey.has_value()) {
        if (error) {
            *error = "Could not decrypt vault key with recovery key.";
        }
        return false;
    }

    if (!loadPayload(file, vaultKey.value(), error)) {
        return false;
    }

    // Rotate password wrapper and verifier after successful recovery.
    const QByteArray newPasswordKey = crypto::deriveKeyArgon2id(newPassword, file.passwordSalt);
    auto rewrapped = crypto::encryptAead(vaultKey.value(), newPasswordKey);
    if (newPasswordKey.isEmpty() || !rewrapped.has_value()) {
        if (error) {
            *error = "Could not rotate password keys.";
        }
        return false;
    }

    file.passwordVerifierHash = crypto::hashForVerification(newPassword, file.passwordSalt);
    file.encVaultKeyByPasswordNonce = rewrapped->nonce;
    file.encVaultKeyByPasswordCipher = rewrapped->cipher;

    m_vaultPath = path;
    m_vaultFile = file;
    m_vaultKey = vaultKey.value();
    m_isOpen = true;

    if (!persistPayload(error)) {
        forceLock();
        return false;
    }

    emit vaultStateChanged();
    return true;
}

bool VaultManager::addFileFromDisk(const QString& filePath,
                                   QString* error,
                                   bool removeSource,
                                   std::function<void(qint64, qint64)> progress,
                                   const QString& vaultDisplayPath) {
    if (!m_isOpen) {
        if (error) {
            *error = "No vault is unlocked.";
        }
        return false;
    }

    QFile in(filePath);
    if (!in.open(QIODevice::ReadOnly)) {
        if (error) {
            *error = "Could not read input file.";
        }
        return false;
    }

    const qint64 sourceSize = in.size();

    QFile vaultIo(m_vaultPath);
    if (!vaultIo.open(QIODevice::ReadWrite)) {
        if (error) {
            *error = "Could not open vault for file import.";
        }
        in.close();
        return false;
    }

    quint64 oldTocOffset = 0;
    VaultFile currentFile;
    if (!readContainerFile(m_vaultPath, &currentFile, &oldTocOffset, error)) {
        in.close();
        return false;
    }

    if (!vaultIo.resize(static_cast<qint64>(oldTocOffset))) {
        if (error) {
            *error = "Could not prepare vault append area.";
        }
        in.close();
        return false;
    }

    if (!vaultIo.seek(static_cast<qint64>(oldTocOffset))) {
        if (error) {
            *error = "Could not seek vault append position.";
        }
        in.close();
        return false;
    }

    VaultEntry entry;
    entry.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    entry.originalName = QFileInfo(filePath).fileName();
    entry.originalPath = QFileInfo(filePath).absoluteFilePath();
    entry.vaultPath = vaultDisplayPath.isEmpty() ? entry.originalName : vaultDisplayPath;
    entry.size = sourceSize;
    entry.addedAt = QDateTime::currentDateTimeUtc();
    entry.blobOffset = oldTocOffset;

    if (m_vaultKey.size() != crypto_secretstream_xchacha20poly1305_KEYBYTES) {
        if (error) {
            *error = "Invalid vault key size for streaming encryption.";
        }
        in.close();
        return false;
    }

    crypto_secretstream_xchacha20poly1305_state st;
    unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    if (crypto_secretstream_xchacha20poly1305_init_push(
            &st,
            header,
            reinterpret_cast<const unsigned char*>(m_vaultKey.constData())) != 0) {
        if (error) {
            *error = "Could not initialize file stream encryption.";
        }
        in.close();
        return false;
    }
    entry.streamHeader = QByteArray(reinterpret_cast<const char*>(header),
                                    crypto_secretstream_xchacha20poly1305_HEADERBYTES);

    qint64 processed = 0;
    while (true) {
        const QByteArray plain = in.read(kPlainChunk);
        if (plain.isNull()) {
            if (error) {
                *error = "Error while reading source file.";
            }
            in.close();
            return false;
        }

        const bool isFinal = in.atEnd();
        QByteArray cipher(plain.size() + crypto_secretstream_xchacha20poly1305_ABYTES, '\0');
        unsigned long long outLen = 0;

        if (crypto_secretstream_xchacha20poly1305_push(
                &st,
                reinterpret_cast<unsigned char*>(cipher.data()),
                &outLen,
                reinterpret_cast<const unsigned char*>(plain.constData()),
                static_cast<unsigned long long>(plain.size()),
                nullptr,
                0,
                isFinal ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
                        : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE) != 0) {
            if (error) {
                *error = "Error while encrypting file stream.";
            }
            in.close();
            return false;
        }

        cipher.resize(static_cast<int>(outLen));
        if (vaultIo.write(cipher) != cipher.size()) {
            if (error) {
                *error = "Could not append encrypted file data to vault.";
            }
            in.close();
            return false;
        }

        processed += plain.size();
        if (progress) {
            progress(processed, sourceSize);
        }

        if (isFinal) {
            break;
        }
    }

    entry.blobSize = static_cast<quint64>(vaultIo.pos()) - entry.blobOffset;

    m_payload.entries.push_back(entry);

    const QJsonObject payloadObj = payloadToJson(m_payload);
    const QByteArray payloadJson = QJsonDocument(payloadObj).toJson(QJsonDocument::Compact);
    auto encryptedPayload = crypto::encryptAead(payloadJson, m_vaultKey);
    if (!encryptedPayload.has_value()) {
        m_payload.entries.removeLast();
        if (error) {
            *error = "Could not encrypt updated metadata payload.";
        }
        in.close();
        return false;
    }
    m_vaultFile.payloadNonce = encryptedPayload->nonce;
    m_vaultFile.payloadCipher = encryptedPayload->cipher;

    const quint64 newTocOffset = static_cast<quint64>(vaultIo.pos());
    if (!writeTocAtOffset(vaultIo, newTocOffset, m_vaultFile, error)) {
        m_payload.entries.removeLast();
        in.close();
        return false;
    }

    vaultIo.flush();
    vaultIo.close();

    // Must close source handle before attempting secure delete on Windows.
    in.close();

    if (removeSource && !bestEffortSecureDelete(filePath, error)) {
        // Vault write already succeeded; do not rollback encrypted state.
        emit vaultStateChanged();
        return false;
    }

    emit vaultStateChanged();
    return true;
}

bool VaultManager::removeFileById(const QString& id, QString* error) {
    if (!m_isOpen) {
        if (error) {
            *error = "No vault is unlocked.";
        }
        return false;
    }

    const auto it = std::find_if(m_payload.entries.begin(), m_payload.entries.end(), [&](const VaultEntry& e) {
        return e.id == id;
    });

    if (it == m_payload.entries.end()) {
        if (error) {
            *error = "Entry not found.";
        }
        return false;
    }

    VaultEntry removedEntry = *it;
    m_payload.entries.erase(it);

    if (!persistPayload(error)) {
        m_payload.entries.push_back(removedEntry);
        return false;
    }

    emit vaultStateChanged();
    return true;
}

bool VaultManager::extractFileById(const QString& id, const QString& outputPath, QString* error) {
    if (!m_isOpen) {
        if (error) {
            *error = "No vault is unlocked.";
        }
        return false;
    }

    const auto it = std::find_if(m_payload.entries.begin(), m_payload.entries.end(), [&](const VaultEntry& e) {
        return e.id == id;
    });

    if (it == m_payload.entries.end()) {
        if (error) {
            *error = "Entry not found.";
        }
        return false;
    }

    QFile vaultIn(m_vaultPath);
    if (!vaultIn.open(QIODevice::ReadOnly)) {
        if (error) {
            *error = "Could not open vault for extraction.";
        }
        return false;
    }

    if (!vaultIn.seek(static_cast<qint64>(it->blobOffset))) {
        if (error) {
            *error = "Could not seek encrypted file blob.";
        }
        return false;
    }

    QSaveFile out(outputPath);
    if (!out.open(QIODevice::WriteOnly)) {
        if (error) {
            *error = "Could not open output file.";
        }
        return false;
    }

    if (it->streamHeader.size() != crypto_secretstream_xchacha20poly1305_HEADERBYTES) {
        if (error) {
            *error = "Corrupted stream header in vault.";
        }
        return false;
    }

    if (m_vaultKey.size() != crypto_secretstream_xchacha20poly1305_KEYBYTES) {
        if (error) {
            *error = "Invalid vault key size for extraction.";
        }
        return false;
    }

    crypto_secretstream_xchacha20poly1305_state st;
    if (crypto_secretstream_xchacha20poly1305_init_pull(
            &st,
            reinterpret_cast<const unsigned char*>(it->streamHeader.constData()),
            reinterpret_cast<const unsigned char*>(m_vaultKey.constData())) != 0) {
        if (error) {
            *error = "Could not initialize stream decryption.";
        }
        return false;
    }

    quint64 remaining = it->blobSize;
    bool sawFinal = false;
    while (remaining > 0) {
        const qint64 toRead = static_cast<qint64>(std::min<quint64>(remaining, kCipherChunk));
        const QByteArray cipher = vaultIn.read(toRead);
        if (cipher.size() != toRead) {
            if (error) {
                *error = "Unexpected EOF while reading encrypted blob.";
            }
            return false;
        }

        QByteArray plain(cipher.size(), '\0');
        unsigned long long plainLen = 0;
        unsigned char tag = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(
                &st,
                reinterpret_cast<unsigned char*>(plain.data()),
                &plainLen,
                &tag,
                reinterpret_cast<const unsigned char*>(cipher.constData()),
                static_cast<unsigned long long>(cipher.size()),
                nullptr,
                0) != 0) {
            if (error) {
                *error = "Authentication failed while decrypting file blob.";
            }
            return false;
        }

        plain.resize(static_cast<int>(plainLen));
        if (!plain.isEmpty() && out.write(plain) != plain.size()) {
            if (error) {
                *error = "Could not write decrypted bytes to output file.";
            }
            return false;
        }

        remaining -= static_cast<quint64>(toRead);
        if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
            sawFinal = true;
            if (remaining != 0) {
                if (error) {
                    *error = "Corrupted encrypted blob framing.";
                }
                return false;
            }
            break;
        }
    }

    if (!sawFinal) {
        if (error) {
            *error = "Encrypted blob ended without final authentication tag.";
        }
        return false;
    }

    if (!out.commit()) {
        if (error) {
            *error = "Failed to commit extracted file.";
        }
        return false;
    }

    return true;
}

bool VaultManager::restoreFileByIdToOriginal(const QString& id, QString* error) {
    const VaultEntry* entry = findEntryById(id);
    if (!entry) {
        if (error) {
            *error = "Entry not found.";
        }
        return false;
    }

    if (entry->originalPath.isEmpty()) {
        if (error) {
            *error = "Original path not available for this entry.";
        }
        return false;
    }

    QDir dir;
    const QFileInfo outInfo(entry->originalPath);
    if (!dir.mkpath(outInfo.absolutePath())) {
        if (error) {
            *error = "Could not create original parent directory.";
        }
        return false;
    }

    return extractFileById(id, entry->originalPath, error);
}

QString VaultManager::openFileByIdForViewing(const QString& id, QString* error) {
    const VaultEntry* entry = findEntryById(id);
    if (!entry) {
        if (error) {
            *error = "Entry not found.";
        }
        return {};
    }

    const QString baseTemp = QStandardPaths::writableLocation(QStandardPaths::TempLocation);
    QDir tempDir(baseTemp);
    if (!tempDir.exists("SecureVaultPreview")) {
        tempDir.mkpath("SecureVaultPreview");
    }

    const QString previewDir = tempDir.filePath("SecureVaultPreview");
    const QString outPath = QDir(previewDir).filePath(
        QString("%1_%2").arg(QUuid::createUuid().toString(QUuid::WithoutBraces), entry->originalName));

    if (!extractFileById(id, outPath, error)) {
        return {};
    }

    m_previewPaths.push_back(outPath);
    return outPath;
}

bool VaultManager::lockAndSave(QString* error) {
    if (!m_isOpen) {
        return true;
    }

    if (!persistPayload(error)) {
        return false;
    }

    forceLock();
    emit vaultStateChanged();
    return true;
}

void VaultManager::forceLock() {
    cleanupPreviewFiles();

    m_payload.entries.clear();
    crypto::secureZero(m_vaultKey);

    m_isOpen = false;
    m_vaultPath.clear();
    m_vaultFile = VaultFile{};
}

std::optional<VaultFile> VaultManager::readVaultFile(const QString& path, QString* error) const {
    VaultFile file;
    quint64 tocOffset = 0;
    if (!readContainerFile(path, &file, &tocOffset, error)) {
        return std::nullopt;
    }
    return file;
}

bool VaultManager::writeVaultFile(const VaultFile& vaultFile, const QString& path, QString* error) const {
    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly)) {
        if (error) {
            *error = "Could not open vault for writing.";
        }
        return false;
    }

    quint64 tocOffset = kHeaderSize;
    if (out.write(kMagic) != kMagic.size()) {
        if (error) {
            *error = "Could not write vault magic.";
        }
        return false;
    }

    if (out.write(reinterpret_cast<const char*>(&tocOffset), sizeof(tocOffset)) != sizeof(tocOffset)) {
        if (error) {
            *error = "Could not write vault header.";
        }
        return false;
    }

    QJsonObject obj;
    obj["version"] = 2;
    obj["question"] = vaultFile.question;
    obj["passwordSalt"] = toB64(vaultFile.passwordSalt);
    obj["recoverySalt"] = toB64(vaultFile.recoverySalt);
    obj["passwordVerifierHash"] = toB64(vaultFile.passwordVerifierHash);
    obj["recoveryVerifierHash"] = toB64(vaultFile.recoveryVerifierHash);
    obj["encVaultKeyByPasswordNonce"] = toB64(vaultFile.encVaultKeyByPasswordNonce);
    obj["encVaultKeyByPasswordCipher"] = toB64(vaultFile.encVaultKeyByPasswordCipher);
    obj["encVaultKeyByRecoveryNonce"] = toB64(vaultFile.encVaultKeyByRecoveryNonce);
    obj["encVaultKeyByRecoveryCipher"] = toB64(vaultFile.encVaultKeyByRecoveryCipher);
    obj["payloadNonce"] = toB64(vaultFile.payloadNonce);
    obj["payloadCipher"] = toB64(vaultFile.payloadCipher);

    const QByteArray tocJson = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    if (out.write(tocJson) != tocJson.size()) {
        if (error) {
            *error = "Could not write initial vault table.";
        }
        return false;
    }

    if (!out.commit()) {
        if (error) {
            *error = "Could not commit vault file.";
        }
        return false;
    }

    return true;
}

bool VaultManager::loadPayload(const VaultFile& file, const QByteArray& vaultKey, QString* error) {
    crypto::AeadBlob payloadBlob{file.payloadNonce, file.payloadCipher};
    auto plainPayload = crypto::decryptAead(payloadBlob, vaultKey);
    if (!plainPayload.has_value()) {
        if (error) {
            *error = "Could not decrypt vault payload.";
        }
        return false;
    }

    const QJsonDocument doc = QJsonDocument::fromJson(plainPayload.value());
    if (!doc.isObject()) {
        if (error) {
            *error = "Corrupted decrypted payload.";
        }
        return false;
    }

    auto payload = payloadFromJson(doc.object());
    if (!payload.has_value()) {
        if (error) {
            *error = "Invalid payload structure.";
        }
        return false;
    }

    m_payload = payload.value();
    return true;
}

bool VaultManager::persistPayload(QString* error) {
    if (!m_isOpen || m_vaultKey.isEmpty()) {
        if (error) {
            *error = "No active vault context.";
        }
        return false;
    }

    const QJsonObject payloadObj = payloadToJson(m_payload);
    const QByteArray payloadJson = QJsonDocument(payloadObj).toJson(QJsonDocument::Compact);

    auto encryptedPayload = crypto::encryptAead(payloadJson, m_vaultKey);
    if (!encryptedPayload.has_value()) {
        if (error) {
            *error = "Could not encrypt payload.";
        }
        return false;
    }

    m_vaultFile.payloadNonce = encryptedPayload->nonce;
    m_vaultFile.payloadCipher = encryptedPayload->cipher;

    if (!QFile::exists(m_vaultPath)) {
        return writeVaultFile(m_vaultFile, m_vaultPath, error);
    }
    return rewriteToc(error);
}

const VaultEntry* VaultManager::findEntryById(const QString& id) const {
    if (!m_isOpen) {
        return nullptr;
    }

    const auto it = std::find_if(m_payload.entries.begin(), m_payload.entries.end(), [&](const VaultEntry& e) {
        return e.id == id;
    });
    if (it == m_payload.entries.end()) {
        return nullptr;
    }
    return &(*it);
}

bool VaultManager::bestEffortSecureDelete(const QString& filePath, QString* error) const {
    QFile file(filePath);
    if (!file.exists()) {
        return true;
    }

    if (!file.open(QIODevice::ReadWrite)) {
        if (error) {
            *error = "File encrypted in vault, but source file could not be opened for secure removal.";
        }
        return false;
    }

    const qint64 fileSize = file.size();
    const qint64 chunkSize = 65536;
    qint64 remaining = fileSize;
    while (remaining > 0) {
        const qint64 toWrite = std::min(remaining, chunkSize);
        QByteArray wipe = crypto::randomBytes(static_cast<int>(toWrite));
        if (wipe.isEmpty()) {
            if (error) {
                *error = "Random wipe failed during secure source removal.";
            }
            return false;
        }
        if (file.write(wipe) != toWrite) {
            if (error) {
                *error = "File encrypted in vault, but source wipe write failed.";
            }
            return false;
        }
        remaining -= toWrite;
    }

    file.flush();
    file.close();

    if (!QFile::remove(filePath)) {
        if (error) {
            *error = "File encrypted in vault, but source file removal failed.";
        }
        return false;
    }

    return true;
}

void VaultManager::cleanupPreviewFiles() {
    for (const QString& path : m_previewPaths) {
        QFile::remove(path);
    }
    m_previewPaths.clear();
}

bool VaultManager::readContainerFile(const QString& path,
                                     VaultFile* outFile,
                                     quint64* outTocOffset,
                                     QString* error) const {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error) {
            *error = "Could not open vault file.";
        }
        return false;
    }

    if (file.size() < static_cast<qint64>(kHeaderSize)) {
        if (error) {
            *error = "Vault file is too small.";
        }
        return false;
    }

    const QByteArray magic = file.read(kMagic.size());
    if (magic != kMagic) {
        if (error) {
            *error = "Unsupported vault format.";
        }
        return false;
    }

    quint64 tocOffset = 0;
    const QByteArray offsetBytes = file.read(sizeof(tocOffset));
    if (offsetBytes.size() != static_cast<int>(sizeof(tocOffset))) {
        if (error) {
            *error = "Invalid vault header offset.";
        }
        return false;
    }
    memcpy(&tocOffset, offsetBytes.constData(), sizeof(tocOffset));

    if (tocOffset < kHeaderSize || tocOffset >= static_cast<quint64>(file.size())) {
        if (error) {
            *error = "Invalid vault table offset.";
        }
        return false;
    }

    if (!file.seek(static_cast<qint64>(tocOffset))) {
        if (error) {
            *error = "Could not seek table offset in vault.";
        }
        return false;
    }

    const QByteArray tocJson = file.readAll();
    const QJsonDocument doc = QJsonDocument::fromJson(tocJson);
    if (!doc.isObject()) {
        if (error) {
            *error = "Corrupted vault table data.";
        }
        return false;
    }

    const QJsonObject obj = doc.object();
    VaultFile vf;
    vf.question = obj.value("question").toString();
    vf.passwordSalt = fromB64(obj.value("passwordSalt").toString());
    vf.recoverySalt = fromB64(obj.value("recoverySalt").toString());
    vf.passwordVerifierHash = fromB64(obj.value("passwordVerifierHash").toString());
    vf.recoveryVerifierHash = fromB64(obj.value("recoveryVerifierHash").toString());
    vf.encVaultKeyByPasswordNonce = fromB64(obj.value("encVaultKeyByPasswordNonce").toString());
    vf.encVaultKeyByPasswordCipher = fromB64(obj.value("encVaultKeyByPasswordCipher").toString());
    vf.encVaultKeyByRecoveryNonce = fromB64(obj.value("encVaultKeyByRecoveryNonce").toString());
    vf.encVaultKeyByRecoveryCipher = fromB64(obj.value("encVaultKeyByRecoveryCipher").toString());
    vf.payloadNonce = fromB64(obj.value("payloadNonce").toString());
    vf.payloadCipher = fromB64(obj.value("payloadCipher").toString());

    if (vf.passwordSalt.isEmpty() || vf.recoverySalt.isEmpty() || vf.payloadNonce.isEmpty() ||
        vf.payloadCipher.isEmpty()) {
        if (error) {
            *error = "Vault table is missing required fields.";
        }
        return false;
    }

    if (outFile) {
        *outFile = vf;
    }
    if (outTocOffset) {
        *outTocOffset = tocOffset;
    }
    return true;
}

bool VaultManager::writeTocAtOffset(QFile& ioFile,
                                    quint64 tocOffset,
                                    const VaultFile& file,
                                    QString* error) const {
    QJsonObject obj;
    obj["version"] = 2;
    obj["question"] = file.question;
    obj["passwordSalt"] = toB64(file.passwordSalt);
    obj["recoverySalt"] = toB64(file.recoverySalt);
    obj["passwordVerifierHash"] = toB64(file.passwordVerifierHash);
    obj["recoveryVerifierHash"] = toB64(file.recoveryVerifierHash);
    obj["encVaultKeyByPasswordNonce"] = toB64(file.encVaultKeyByPasswordNonce);
    obj["encVaultKeyByPasswordCipher"] = toB64(file.encVaultKeyByPasswordCipher);
    obj["encVaultKeyByRecoveryNonce"] = toB64(file.encVaultKeyByRecoveryNonce);
    obj["encVaultKeyByRecoveryCipher"] = toB64(file.encVaultKeyByRecoveryCipher);
    obj["payloadNonce"] = toB64(file.payloadNonce);
    obj["payloadCipher"] = toB64(file.payloadCipher);

    const QByteArray tocJson = QJsonDocument(obj).toJson(QJsonDocument::Compact);

    if (!ioFile.seek(static_cast<qint64>(tocOffset))) {
        if (error) {
            *error = "Could not seek vault table write offset.";
        }
        return false;
    }

    if (ioFile.write(tocJson) != tocJson.size()) {
        if (error) {
            *error = "Could not write vault table.";
        }
        return false;
    }

    const qint64 newSize = static_cast<qint64>(tocOffset) + tocJson.size();
    if (!ioFile.resize(newSize)) {
        if (error) {
            *error = "Could not resize vault after table write.";
        }
        return false;
    }

    if (!ioFile.seek(static_cast<qint64>(kMagic.size()))) {
        if (error) {
            *error = "Could not seek header offset field.";
        }
        return false;
    }

    if (ioFile.write(reinterpret_cast<const char*>(&tocOffset), sizeof(tocOffset)) != sizeof(tocOffset)) {
        if (error) {
            *error = "Could not update table offset in header.";
        }
        return false;
    }

    return true;
}

bool VaultManager::rewriteToc(QString* error) {
    QFile ioFile(m_vaultPath);
    if (!ioFile.open(QIODevice::ReadWrite)) {
        if (error) {
            *error = "Could not open vault for metadata update.";
        }
        return false;
    }

    quint64 oldTocOffset = 0;
    VaultFile loaded;
    if (!readContainerFile(m_vaultPath, &loaded, &oldTocOffset, error)) {
        return false;
    }

    const quint64 newTocOffset = oldTocOffset;
    if (!writeTocAtOffset(ioFile, newTocOffset, m_vaultFile, error)) {
        return false;
    }

    ioFile.flush();
    return true;
}

} // namespace sv
