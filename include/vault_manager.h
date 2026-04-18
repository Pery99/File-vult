#pragma once

#include "vault_format.h"

#include <QFile>
#include <QObject>
#include <QString>

#include <functional>
#include <optional>

namespace sv {

class VaultManager : public QObject {
    Q_OBJECT
public:
    explicit VaultManager(QObject* parent = nullptr);
    ~VaultManager() override;

    bool hasOpenVault() const;
    QString currentVaultPath() const;
    QString currentQuestion() const;
    QVector<VaultEntry> currentEntries() const;
    QString readQuestion(const QString& path, QString* error) const;

    bool createVault(const QString& path,
                     const QString& password,
                     const QString& question,
                     const QString& answer,
                     QString* error);

    bool unlockWithPassword(const QString& path, const QString& password, QString* error);
    bool unlockWithRecovery(const QString& path,
                            const QString& answer,
                            const QString& newPassword,
                            QString* error);

    bool addFileFromDisk(const QString& filePath,
                         QString* error,
                         bool removeSource = true,
                         std::function<void(qint64, qint64)> progress = {},
                         const QString& vaultDisplayPath = {});
    bool removeFileById(const QString& id, QString* error);
    bool extractFileById(const QString& id, const QString& outputPath, QString* error);
    bool restoreFileByIdToOriginal(const QString& id, QString* error);
    QString openFileByIdForViewing(const QString& id, QString* error);

    bool lockAndSave(QString* error);
    void forceLock();

signals:
    void vaultStateChanged();

private:
    const VaultEntry* findEntryById(const QString& id) const;
    bool bestEffortSecureDelete(const QString& filePath, QString* error) const;
    void cleanupPreviewFiles();
    bool readContainerFile(const QString& path, VaultFile* outFile, quint64* outTocOffset, QString* error) const;
    bool writeTocAtOffset(QFile& ioFile, quint64 tocOffset, const VaultFile& file, QString* error) const;
    bool rewriteToc(QString* error);

    std::optional<VaultFile> readVaultFile(const QString& path, QString* error) const;
    bool writeVaultFile(const VaultFile& vaultFile, const QString& path, QString* error) const;
    bool loadPayload(const VaultFile& file, const QByteArray& vaultKey, QString* error);
    bool persistPayload(QString* error);

    QString m_vaultPath;
    VaultFile m_vaultFile;
    VaultPayload m_payload;
    QByteArray m_vaultKey;
    QVector<QString> m_previewPaths;
    bool m_isOpen = false;
};

} // namespace sv
