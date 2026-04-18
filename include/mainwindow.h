#pragma once

#include "vault_manager.h"

#include <QMainWindow>

class QLineEdit;
class QLabel;
class QPushButton;
class QStackedWidget;
class QTimer;
class QDragEnterEvent;
class QDropEvent;
class QTreeWidget;
class QTreeWidgetItem;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);

    struct ImportItem {
        QString sourcePath;
        QString vaultPath;
    };

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;

private slots:
    void createVault();
    void unlockWithPassword();
    void unlockWithRecovery();
    void chooseCreateVaultPath();
    void chooseUnlockVaultPath();
    void quickOpenVaultFromHome();
    void lockVault();
    void addFile();
    void addFolder();
    void removeSelectedFile();
    void extractSelectedFile();
    void openSelectedFile();
    void restoreSelectedFile();
    void onExplorerSelectionChanged();
    void filterExplorer(const QString& text);
    void refreshExplorer();

private:
    QList<ImportItem> collectImportItems(const QString& path) const;
    int importFilesWithProgress(const QList<ImportItem>& files, const QString& title, QString* firstError);

    void setupUi();
    QWidget* buildVaultListScreen();
    QWidget* buildCreateScreen();
    QWidget* buildUnlockScreen();
    QWidget* buildExplorerScreen();

    void showLockedState();
    void showUnlockedState();
    void resetAutoLockTimer();

    sv::VaultManager m_manager;

    QStackedWidget* m_stack = nullptr;

    QWidget* m_vaultListScreen = nullptr;
    QWidget* m_createScreen = nullptr;
    QWidget* m_unlockScreen = nullptr;
    QWidget* m_explorerScreen = nullptr;

    QLineEdit* m_createPath = nullptr;
    QLineEdit* m_createPassword = nullptr;
    QLineEdit* m_createQuestion = nullptr;
    QLineEdit* m_createAnswer = nullptr;

    QLineEdit* m_unlockPath = nullptr;
    QLineEdit* m_unlockPassword = nullptr;
    QLineEdit* m_unlockAnswer = nullptr;
    QLineEdit* m_unlockNewPassword = nullptr;
    QLabel* m_unlockQuestionLabel = nullptr;

    QLineEdit* m_searchInput = nullptr;
    QTreeWidget* m_fileList = nullptr;
    QLabel* m_detailsName = nullptr;
    QLabel* m_detailsPath = nullptr;
    QLabel* m_detailsSize = nullptr;
    QLabel* m_detailsAdded = nullptr;

    QPushButton* m_openBtn = nullptr;
    QPushButton* m_restoreBtn = nullptr;
    QPushButton* m_removeBtn = nullptr;
    QPushButton* m_extractBtn = nullptr;

    QTimer* m_autoLockTimer = nullptr;
};
