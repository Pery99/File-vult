#include "mainwindow.h"

#include <QApplication>
#include <QBoxLayout>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMimeData>
#include <QPalette>
#include <QPainter>
#include <QPixmap>
#include <QProgressDialog>
#include <QPushButton>
#include <QSplitter>
#include <QStackedWidget>
#include <QStyle>
#include <QStatusBar>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrl>

#include <algorithm>
#include <functional>
#include <QSet>

namespace {

constexpr int AutoLockMs = 120000;

QString selectedEntryId(QTreeWidget* list) {
    if (!list || !list->currentItem()) {
        return {};
    }
    return list->currentItem()->data(0, Qt::UserRole).toString();
}

bool isFolderItem(const QTreeWidgetItem* item) {
    return item && item->data(0, Qt::UserRole + 1).toBool();
}

void collectEntryIdsFromTreeItem(QTreeWidgetItem* item, QSet<QString>* outIds) {
    if (!item || !outIds) {
        return;
    }

    const QString id = item->data(0, Qt::UserRole).toString();
    if (!id.isEmpty()) {
        outIds->insert(id);
    }

    for (int i = 0; i < item->childCount(); ++i) {
        collectEntryIdsFromTreeItem(item->child(i), outIds);
    }
}

QSet<QString> selectedEntryIds(QTreeWidget* list) {
    QSet<QString> ids;
    if (!list) {
        return ids;
    }

    const QList<QTreeWidgetItem*> selected = list->selectedItems();
    for (QTreeWidgetItem* item : selected) {
        if (isFolderItem(item)) {
            collectEntryIdsFromTreeItem(item, &ids);
            continue;
        }

        const QString id = item->data(0, Qt::UserRole).toString();
        if (!id.isEmpty()) {
            ids.insert(id);
        }
    }
    return ids;
}

QString humanSize(qint64 bytes) {
    static const QStringList units = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < units.size() - 1) {
        value /= 1024.0;
        ++unit;
    }
    return QString("%1 %2").arg(QString::number(value, 'f', unit == 0 ? 0 : 2), units[unit]);
}

void applyPatternBackground(QWidget* page,
                            const QColor& base,
                            const QColor& dotA,
                            const QColor& dotB) {
    if (!page) {
        return;
    }

    QPixmap px(72, 72);
    px.fill(base);

    QPainter painter(&px);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.setPen(Qt::NoPen);
    painter.setBrush(dotA);
    painter.drawEllipse(QPointF(14.0, 14.0), 2.2, 2.2);
    painter.drawEllipse(QPointF(52.0, 28.0), 2.0, 2.0);
    painter.setBrush(dotB);
    painter.drawEllipse(QPointF(28.0, 50.0), 1.8, 1.8);
    painter.drawEllipse(QPointF(60.0, 60.0), 1.6, 1.6);
    painter.end();

    QPalette pal = page->palette();
    pal.setBrush(QPalette::Window, QBrush(px));
    page->setAutoFillBackground(true);
    page->setPalette(pal);
}

void applyCardShadow(QFrame* frame) {
    if (!frame) {
        return;
    }

    auto* shadow = new QGraphicsDropShadowEffect(frame);
    shadow->setBlurRadius(28);
    shadow->setOffset(0, 10);
    shadow->setColor(QColor(15, 23, 42, 40));
    frame->setGraphicsEffect(shadow);
}

void configureActionButton(QPushButton* btn, bool primary = true) {
    if (!btn) {
        return;
    }
    if (!primary) {
        btn->setObjectName("secondaryButton");
    }
    btn->setMinimumHeight(42);
    btn->setIconSize(QSize(18, 18));
}

QIcon appIcon(const QString& name) {
    return QIcon(QString(":/icons/%1.svg").arg(name));
}

QIcon appIconLight(const QString& name) {
    return QIcon(QString(":/icons/%1_light.svg").arg(name));
}

} // namespace

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent) {
    setupUi();

    connect(&m_manager, &sv::VaultManager::vaultStateChanged, this, [this]() {
        refreshExplorer();
        if (m_manager.hasOpenVault()) {
            showUnlockedState();
        } else {
            showLockedState();
        }
    });

    showLockedState();
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
    if (m_manager.hasOpenVault()) {
        if (event->type() == QEvent::MouseMove || event->type() == QEvent::KeyPress ||
            event->type() == QEvent::MouseButtonPress) {
            resetAutoLockTimer();
        }
    }

    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
    if (m_manager.hasOpenVault() && event->mimeData()->hasUrls()) {
        event->acceptProposedAction();
        return;
    }

    QMainWindow::dragEnterEvent(event);
}

void MainWindow::dropEvent(QDropEvent* event) {
    if (!m_manager.hasOpenVault() || !event->mimeData()->hasUrls()) {
        QMainWindow::dropEvent(event);
        return;
    }

    QList<ImportItem> files;

    for (const QUrl& url : event->mimeData()->urls()) {
        if (!url.isLocalFile()) {
            continue;
        }
        files.append(collectImportItems(url.toLocalFile()));
    }

    QString firstError;
    const int importedCount = importFilesWithProgress(files, "Moving files into vault", &firstError);

    refreshExplorer();
    event->acceptProposedAction();

    if (!firstError.isEmpty()) {
        QMessageBox::warning(this, "Drag and Drop", firstError);
    } else if (importedCount > 0) {
        QMessageBox::information(this, "Vault Import", "Files moved into vault and removed from source.");
    }
}

void MainWindow::createVault() {
    if (m_createPath->text().trimmed().isEmpty()) {
        QMessageBox::information(this, "Create Vault", "Choose where to save your vault file first.");
        return;
    }

    QString error;
    if (!m_manager.createVault(
            m_createPath->text().trimmed(),
            m_createPassword->text(),
            m_createQuestion->text().trimmed(),
            m_createAnswer->text(),
            &error)) {
        QMessageBox::warning(this, "Create Vault", error);
        return;
    }

    m_createPassword->clear();
    m_createAnswer->clear();
    showUnlockedState();
}

void MainWindow::unlockWithPassword() {
    if (m_unlockPath->text().trimmed().isEmpty()) {
        QMessageBox::information(this, "Unlock Vault", "Choose a vault file first.");
        return;
    }

    QString error;
    if (!m_manager.unlockWithPassword(m_unlockPath->text().trimmed(), m_unlockPassword->text(), &error)) {
        QMessageBox::warning(this, "Unlock Vault", error);
        return;
    }

    m_unlockPassword->clear();
    showUnlockedState();
}

void MainWindow::unlockWithRecovery() {
    if (m_unlockPath->text().trimmed().isEmpty()) {
        QMessageBox::information(this, "Recovery Unlock", "Choose a vault file first.");
        return;
    }

    QString error;
    if (!m_manager.unlockWithRecovery(
            m_unlockPath->text().trimmed(),
            m_unlockAnswer->text(),
            m_unlockNewPassword->text(),
            &error)) {
        QMessageBox::warning(this, "Recovery Unlock", error);
        return;
    }

    m_unlockAnswer->clear();
    m_unlockNewPassword->clear();
    showUnlockedState();
}

void MainWindow::chooseCreateVaultPath() {
    const QString path = QFileDialog::getSaveFileName(this, "Create Vault", "vault.vault", "Vault (*.vault)");
    if (!path.isEmpty()) {
        m_createPath->setText(path);
    }
}

void MainWindow::chooseUnlockVaultPath() {
    const QString path = QFileDialog::getOpenFileName(this, "Open Vault", {}, "Vault (*.vault)");
    if (!path.isEmpty()) {
        m_unlockPath->setText(path);

        QString err;
        const QString question = m_manager.readQuestion(path, &err);
        if (!question.isEmpty()) {
            m_unlockQuestionLabel->setText(QString("Security Question: %1").arg(question));
        } else {
            m_unlockQuestionLabel->setText("Security Question: (unable to load)");
        }
    }
}

void MainWindow::quickOpenVaultFromHome() {
    chooseUnlockVaultPath();
    if (!m_unlockPath->text().trimmed().isEmpty()) {
        m_stack->setCurrentWidget(m_unlockScreen);
    }
}

void MainWindow::lockVault() {
    QString error;
    if (!m_manager.lockAndSave(&error)) {
        QMessageBox::warning(this, "Lock Vault", error);
        return;
    }

    showLockedState();
}

void MainWindow::addFile() {
    const QStringList paths = QFileDialog::getOpenFileNames(this, "Move Files into Vault");
    if (paths.isEmpty()) {
        return;
    }

    QList<ImportItem> items;
    for (const QString& p : paths) {
        ImportItem item;
        item.sourcePath = p;
        item.vaultPath = QFileInfo(p).fileName();
        items.push_back(item);
    }

    QString firstError;
    const int imported = importFilesWithProgress(items, "Moving files into vault", &firstError);

    refreshExplorer();

    if (!firstError.isEmpty()) {
        QMessageBox::warning(this, "Import", firstError);
    } else if (imported > 0) {
        QMessageBox::information(this, "Import", "Files moved into vault and removed from source.");
    }
}

void MainWindow::addFolder() {
    const QString root = QFileDialog::getExistingDirectory(this, "Move Folder Into Vault");
    if (root.isEmpty()) {
        return;
    }

    const QList<ImportItem> files = collectImportItems(root);
    QString firstError;
    const int imported = importFilesWithProgress(files, "Moving folder into vault", &firstError);

    refreshExplorer();

    if (!firstError.isEmpty()) {
        QMessageBox::warning(this, "Folder Import", firstError);
    }

    if (imported > 0) {
        QMessageBox::information(this, "Folder Import", QString("Moved %1 files into vault.").arg(imported));
    }

    // Try removing now-empty directories from deepest to shallowest.
    QDirIterator cleanup(root, QDir::Dirs | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
    QStringList dirs;
    while (cleanup.hasNext()) {
        dirs.push_back(cleanup.next());
    }
    std::sort(dirs.begin(), dirs.end(), [](const QString& a, const QString& b) {
        return a.size() > b.size();
    });
    for (const QString& dirPath : dirs) {
        QDir d(dirPath);
        d.rmdir(".");
    }
    QDir(root).rmdir(".");
}

void MainWindow::removeSelectedFile() {
    const QSet<QString> ids = selectedEntryIds(m_fileList);
    if (ids.isEmpty()) {
        return;
    }

    const auto answer = QMessageBox::question(this,
                                              "Remove",
                                              QString("Remove %1 item(s) from vault?").arg(ids.size()),
                                              QMessageBox::Yes | QMessageBox::No,
                                              QMessageBox::No);
    if (answer != QMessageBox::Yes) {
        return;
    }

    int removed = 0;
    QString error;
    for (const QString& id : ids) {
        if (m_manager.removeFileById(id, &error)) {
            ++removed;
        }
    }

    refreshExplorer();

    if (!error.isEmpty()) {
        QMessageBox::warning(this, "Remove", error);
    } else {
        QMessageBox::information(this, "Remove", QString("Removed %1 item(s).").arg(removed));
    }
}

void MainWindow::extractSelectedFile() {
    const QSet<QString> ids = selectedEntryIds(m_fileList);
    if (ids.isEmpty()) {
        return;
    }

    const auto entries = m_manager.currentEntries();
    QMap<QString, sv::VaultEntry> byId;
    for (const auto& e : entries) {
        byId.insert(e.id, e);
    }

    if (ids.size() == 1) {
        const QString id = *ids.begin();
        if (!byId.contains(id)) {
            return;
        }

        const QString out = QFileDialog::getSaveFileName(this, "Extract File", byId.value(id).originalName);
        if (out.isEmpty()) {
            return;
        }

        QString error;
        if (!m_manager.extractFileById(id, out, &error)) {
            QMessageBox::warning(this, "Extract File", error);
        }
        return;
    }

    const QString outDir = QFileDialog::getExistingDirectory(this, "Extract Items To Folder");
    if (outDir.isEmpty()) {
        return;
    }

    int extracted = 0;
    QString error;
    for (const QString& id : ids) {
        if (!byId.contains(id)) {
            continue;
        }

        const sv::VaultEntry& e = byId.value(id);
        QString rel = e.vaultPath.isEmpty() ? e.originalName : e.vaultPath;
        rel.replace('\\', '/');
        const QString target = QDir(outDir).filePath(rel);
        const QFileInfo tfi(target);
        QDir().mkpath(tfi.path());
        if (m_manager.extractFileById(id, target, &error)) {
            ++extracted;
        }
    }

    if (!error.isEmpty()) {
        QMessageBox::warning(this, "Extract", error);
    } else {
        QMessageBox::information(this, "Extract", QString("Extracted %1 item(s).").arg(extracted));
    }
}

void MainWindow::openSelectedFile() {
    const QSet<QString> ids = selectedEntryIds(m_fileList);
    if (ids.isEmpty()) {
        return;
    }

    int opened = 0;
    QString error;
    for (const QString& id : ids) {
        const QString tempFile = m_manager.openFileByIdForViewing(id, &error);
        if (tempFile.isEmpty()) {
            continue;
        }

        if (QDesktopServices::openUrl(QUrl::fromLocalFile(tempFile))) {
            ++opened;
        }
    }

    if (opened == 0) {
        QMessageBox::warning(this, "Open File", error.isEmpty() ? "Could not open selected item(s)." : error);
    }
}

void MainWindow::restoreSelectedFile() {
    const QSet<QString> ids = selectedEntryIds(m_fileList);
    if (ids.isEmpty()) {
        return;
    }

    int restored = 0;
    QString error;
    for (const QString& id : ids) {
        if (m_manager.restoreFileByIdToOriginal(id, &error)) {
            ++restored;
        }
    }

    if (!error.isEmpty()) {
        QMessageBox::warning(this, "Restore", error);
    } else {
        QMessageBox::information(this, "Restore", QString("Restored %1 item(s) to original paths.").arg(restored));
    }
}

void MainWindow::onExplorerSelectionChanged() {
    const QSet<QString> ids = selectedEntryIds(m_fileList);
    const QString id = selectedEntryId(m_fileList);
    if (m_fileList && m_fileList->currentItem()) {
        const bool isFolder = isFolderItem(m_fileList->currentItem());
        if (isFolder) {
            const bool folderHasFiles = !ids.isEmpty();
            if (m_openBtn) {
                m_openBtn->setEnabled(folderHasFiles);
            }
            if (m_restoreBtn) {
                m_restoreBtn->setEnabled(folderHasFiles);
            }
            if (m_removeBtn) {
                m_removeBtn->setEnabled(folderHasFiles);
            }
            if (m_extractBtn) {
                m_extractBtn->setEnabled(folderHasFiles);
            }
            m_detailsName->setText(m_fileList->currentItem()->text(0));
            m_detailsPath->setText(m_fileList->currentItem()->text(3));
            m_detailsSize->setText(folderHasFiles ? QString("Folder (%1 file(s))").arg(ids.size()) : "Folder");
            m_detailsAdded->setText("-");
            return;
        }
    }

    if (ids.size() > 1) {
        if (m_openBtn) {
            m_openBtn->setEnabled(true);
        }
        if (m_restoreBtn) {
            m_restoreBtn->setEnabled(true);
        }
        if (m_removeBtn) {
            m_removeBtn->setEnabled(true);
        }
        if (m_extractBtn) {
            m_extractBtn->setEnabled(true);
        }
        m_detailsName->setText(QString("%1 items selected").arg(ids.size()));
        m_detailsPath->setText("Multiple locations");
        m_detailsSize->setText("-");
        m_detailsAdded->setText("-");
        return;
    }

    const bool hasSelection = !id.isEmpty() || !ids.isEmpty();
    if (m_openBtn) {
        m_openBtn->setEnabled(hasSelection);
    }
    if (m_restoreBtn) {
        m_restoreBtn->setEnabled(hasSelection);
    }
    if (m_removeBtn) {
        m_removeBtn->setEnabled(hasSelection);
    }
    if (m_extractBtn) {
        m_extractBtn->setEnabled(hasSelection);
    }

    if (id.isEmpty()) {
        m_detailsName->setText("-");
        m_detailsPath->setText("-");
        m_detailsSize->setText("-");
        m_detailsAdded->setText("-");
        return;
    }

    const auto entries = m_manager.currentEntries();
    const auto it = std::find_if(entries.begin(), entries.end(), [&](const sv::VaultEntry& e) {
        return e.id == id;
    });
    if (it == entries.end()) {
        return;
    }

    m_detailsName->setText(it->originalName);
    m_detailsPath->setText(it->originalPath.isEmpty() ? "(unknown)" : it->originalPath);
    m_detailsSize->setText(humanSize(it->size));
    m_detailsAdded->setText(it->addedAt.toLocalTime().toString(Qt::ISODate));
}

void MainWindow::filterExplorer(const QString& text) {
    if (!m_fileList) {
        return;
    }

    const QString query = text.trimmed();

    std::function<bool(QTreeWidgetItem*)> apply = [&](QTreeWidgetItem* item) -> bool {
        bool childVisible = false;
        for (int i = 0; i < item->childCount(); ++i) {
            childVisible = apply(item->child(i)) || childVisible;
        }

        const bool selfMatch = query.isEmpty() ||
                               item->text(0).contains(query, Qt::CaseInsensitive) ||
                               item->text(3).contains(query, Qt::CaseInsensitive);
        const bool visible = selfMatch || childVisible;
        item->setHidden(!visible);
        return visible;
    };

    for (int i = 0; i < m_fileList->topLevelItemCount(); ++i) {
        apply(m_fileList->topLevelItem(i));
    }
}

void MainWindow::refreshExplorer() {
    if (!m_fileList) {
        return;
    }

    const QIcon folderIcon = appIcon("folder");
    const QIcon fileIcon = appIcon("file");

    m_fileList->setUpdatesEnabled(false);
    m_fileList->blockSignals(true);
    m_fileList->clear();

    QMap<QString, QTreeWidgetItem*> folderNodes;

    auto ensureFolderNode = [&](const QStringList& segments) -> QTreeWidgetItem* {
        QString running;
        QTreeWidgetItem* parent = nullptr;
        for (const QString& part : segments) {
            running = running.isEmpty() ? part : running + "/" + part;
            if (folderNodes.contains(running)) {
                parent = folderNodes.value(running);
                continue;
            }

            auto* folderItem = new QTreeWidgetItem();
            folderItem->setText(0, part);
            folderItem->setText(1, "Folder");
            folderItem->setText(3, running);
            folderItem->setIcon(0, folderIcon);
            folderItem->setData(0, Qt::UserRole, QString());
            folderItem->setData(0, Qt::UserRole + 1, true);

            if (parent) {
                parent->addChild(folderItem);
            } else {
                m_fileList->addTopLevelItem(folderItem);
            }

            folderNodes.insert(running, folderItem);
            parent = folderItem;
        }
        return parent;
    };

    int folderCount = 0;
    const auto entries = m_manager.currentEntries();
    for (const sv::VaultEntry& entry : entries) {
        const QString fullVaultPath = entry.vaultPath.isEmpty() ? entry.originalName : entry.vaultPath;
        const QStringList parts = fullVaultPath.split('/', Qt::SkipEmptyParts);
        const QString fileName = parts.isEmpty() ? entry.originalName : parts.last();
        const QStringList folderParts = parts.isEmpty() ? QStringList{} : parts.first(parts.size() - 1);

        QTreeWidgetItem* parent = nullptr;
        if (!folderParts.isEmpty()) {
            parent = ensureFolderNode(folderParts);
        }

        auto* item = new QTreeWidgetItem();
        item->setText(0, fileName);
        item->setText(1, humanSize(entry.size));
        item->setText(2, entry.addedAt.toLocalTime().toString("yyyy-MM-dd HH:mm:ss"));
        item->setText(3, fullVaultPath);
        item->setIcon(0, fileIcon);
        item->setData(0, Qt::UserRole, entry.id);
        item->setData(0, Qt::UserRole + 1, false);

        if (parent) {
            parent->addChild(item);
        } else {
            m_fileList->addTopLevelItem(item);
        }
    }

    folderCount = folderNodes.size();

    m_fileList->expandToDepth(1);
    filterExplorer(m_searchInput ? m_searchInput->text() : QString{});
    m_fileList->blockSignals(false);
    m_fileList->setUpdatesEnabled(true);
    statusBar()->showMessage(
        QString("%1 files • %2 folders").arg(entries.size()).arg(folderCount));
    onExplorerSelectionChanged();
}

void MainWindow::setupUi() {
    setWindowTitle("SecureVault");
    resize(1400, 860);
    setAcceptDrops(true);

    QApplication::setStyle("Fusion");

    QPalette p = qApp->palette();
    p.setColor(QPalette::Window, QColor("#f4f6f8"));
    p.setColor(QPalette::WindowText, QColor("#1f2328"));
    p.setColor(QPalette::Base, QColor("#ffffff"));
    p.setColor(QPalette::AlternateBase, QColor("#f8f9fb"));
    p.setColor(QPalette::Text, QColor("#1f2328"));
    p.setColor(QPalette::Button, QColor("#0969da"));
    p.setColor(QPalette::ButtonText, QColor("#ffffff"));
    p.setColor(QPalette::Highlight, QColor("#dbeafe"));
    p.setColor(QPalette::HighlightedText, QColor("#1f2328"));
    qApp->setPalette(p);

    setStyleSheet(
        "QWidget#rootBackground { background: #eef3f9; }"
        "QLabel { color: #17212b; }"
        "QLabel#heroTitle { font-size: 36px; font-weight: 800; color: #0f172a; letter-spacing: 0.2px; }"
        "QLabel#heroSubtitle { font-size: 14px; color: #4b5b6b; }"
        "QFrame#card { background: rgba(255,255,255,0.98); border: 1px solid #d8e1ec; border-radius: 18px; }"
        "QLabel#sectionTitle { font-size: 22px; font-weight: 750; color: #0f172a; }"
        "QLabel#sectionSubtitle { font-size: 13px; color: #556476; }"
        "QLineEdit { color: #17212b; border: 1px solid #cfd9e7; border-radius: 14px; padding: 10px 12px; background: #ffffff; }"
        "QLineEdit:hover { border: 1px solid #b6c8dd; }"
        "QLineEdit:focus { border: 1px solid #1f8ceb; }"
        "QPushButton { background: #1f8ceb; color: white; border: 0; border-radius: 21px; padding: 9px 16px; font-weight: 700; }"
        "QPushButton:hover { background: #177fd8; }"
        "QPushButton:pressed { background: #126bb8; }"
        "QPushButton:disabled { background: #b7c7d9; color: #eef4fa; }"
        "QPushButton#secondaryButton { background: #ffffff; color: #1f8ceb; border: 1px solid #bfd9f1; }"
        "QPushButton#secondaryButton:hover { background: #f3f9ff; }"
        "QPushButton#secondaryButton:pressed { background: #e8f3ff; }"
        "QTreeWidget { color: #17212b; background: #ffffff; border: 1px solid #d5deea; border-radius: 14px; alternate-background-color: #f8fbff; }"
        "QTreeWidget::item { height: 30px; }"
        "QTreeWidget::item:hover { background: #edf5ff; }"
        "QTreeWidget::item:selected { background: #dcecff; color: #17212b; }"
        "QHeaderView::section { background: #f4f8fc; border: none; border-bottom: 1px solid #d5deea; padding: 9px; font-weight: 700; color: #4b5b6b; }"
        "QSplitter::handle { background: #e2ebf5; width: 4px; }"
        "QStatusBar { background: #ffffff; border-top: 1px solid #d5deea; color: #4b5b6b; }"
    );

    QFont appFont("Segoe UI Variable Text", 10);
    if (appFont.family() != "Segoe UI Variable Text") {
        appFont = QFont("Segoe UI", 10);
    }
    appFont.setStyleStrategy(QFont::PreferAntialias);
    QApplication::setFont(appFont);

    auto* root = new QWidget(this);
    root->setObjectName("rootBackground");
    auto* rootLayout = new QVBoxLayout(root);
    rootLayout->setContentsMargins(20, 18, 20, 18);
    rootLayout->setSpacing(14);

    m_stack = new QStackedWidget(root);
    m_stack->setContentsMargins(0, 0, 0, 0);

    m_vaultListScreen = buildVaultListScreen();
    m_createScreen = buildCreateScreen();
    m_unlockScreen = buildUnlockScreen();
    m_explorerScreen = buildExplorerScreen();

    m_stack->addWidget(m_vaultListScreen);
    m_stack->addWidget(m_createScreen);
    m_stack->addWidget(m_unlockScreen);
    m_stack->addWidget(m_explorerScreen);

    rootLayout->addWidget(m_stack);

    setCentralWidget(root);
    statusBar()->showMessage("Ready");
    qApp->installEventFilter(this);

    m_autoLockTimer = new QTimer(this);
    m_autoLockTimer->setInterval(AutoLockMs);
    connect(m_autoLockTimer, &QTimer::timeout, this, [this]() {
        if (m_manager.hasOpenVault()) {
            lockVault();
            QMessageBox::information(this, "Auto Lock", "Vault locked due to inactivity.");
        }
    });
}

QWidget* MainWindow::buildVaultListScreen() {
    auto* page = new QWidget(this);
    applyPatternBackground(page, QColor("#f4f8fc"), QColor(220, 233, 247, 180), QColor(204, 225, 245, 170));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(28, 24, 28, 24);
    layout->setSpacing(16);
    layout->addStretch(1);

    auto* card = new QFrame(page);
    card->setObjectName("card");
    card->setMaximumWidth(920);
    applyCardShadow(card);
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(34, 30, 34, 30);
    cardLayout->setSpacing(14);

    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(12);

    auto* mark = new QLabel(card);
    mark->setFixedSize(52, 52);
    mark->setPixmap(appIcon("lock").pixmap(28, 28));
    mark->setAlignment(Qt::AlignCenter);
    mark->setStyleSheet("background:#eaf4ff; border:1px solid #cfe4f8; border-radius:26px;");

    auto* heading = new QVBoxLayout();
    heading->setSpacing(3);

    auto* title = new QLabel("SecureVault", card);
    title->setObjectName("heroTitle");
    auto* subtitle = new QLabel("Private local vault for files and folders.", card);
    subtitle->setObjectName("heroSubtitle");
    subtitle->setWordWrap(true);

    auto* points = new QLabel("Offline by default  |  Strong encryption  |  Recovery support", card);
    points->setObjectName("heroSubtitle");
    points->setWordWrap(true);

    auto* createBtn = new QPushButton(" Create New Vault", card);
    auto* unlockBtn = new QPushButton(" Open Existing Vault", card);
    auto* quickOpenBtn = new QPushButton(" Choose Vault File...", card);
    configureActionButton(createBtn, true);
    configureActionButton(unlockBtn, true);
    configureActionButton(quickOpenBtn, false);
    createBtn->setIcon(appIconLight("add_vault"));
    unlockBtn->setIcon(appIconLight("open_vault"));
    quickOpenBtn->setIcon(appIcon("folder_open"));

    createBtn->setMinimumWidth(300);
    unlockBtn->setMinimumWidth(300);
    quickOpenBtn->setMinimumWidth(300);

    heading->addWidget(title);
    heading->addWidget(subtitle);

    headerRow->addWidget(mark, 0, Qt::AlignTop);
    headerRow->addLayout(heading, 1);

    cardLayout->addLayout(headerRow);
    cardLayout->addWidget(points);
    cardLayout->addSpacing(4);
    cardLayout->addWidget(createBtn, 0, Qt::AlignCenter);
    cardLayout->addWidget(unlockBtn, 0, Qt::AlignCenter);
    cardLayout->addWidget(quickOpenBtn, 0, Qt::AlignCenter);

    auto* center = new QHBoxLayout();
    center->setContentsMargins(0, 0, 0, 0);
    center->addStretch();
    center->addWidget(card);
    center->addStretch();
    layout->addLayout(center);
    layout->addStretch(2);

    connect(createBtn, &QPushButton::clicked, this, [this]() { m_stack->setCurrentWidget(m_createScreen); });
    connect(unlockBtn, &QPushButton::clicked, this, [this]() { m_stack->setCurrentWidget(m_unlockScreen); });
    connect(quickOpenBtn, &QPushButton::clicked, this, &MainWindow::quickOpenVaultFromHome);

    return page;
}

QWidget* MainWindow::buildCreateScreen() {
    auto* page = new QWidget(this);
    applyPatternBackground(page, QColor("#f3f9f7"), QColor(211, 238, 229, 170), QColor(191, 231, 216, 160));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(12);
    layout->addStretch(1);

    auto* card = new QFrame(page);
    card->setObjectName("card");
    card->setMaximumWidth(980);
    applyCardShadow(card);
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(22, 20, 22, 20);
    cardLayout->setSpacing(10);

    auto* title = new QLabel("Create Vault", card);
    title->setObjectName("sectionTitle");
    auto* subtitle = new QLabel("Create a vault with a password and recovery question.", card);
    subtitle->setObjectName("sectionSubtitle");
    subtitle->setWordWrap(true);

    m_createPath = new QLineEdit(card);
    m_createPassword = new QLineEdit(card);
    m_createQuestion = new QLineEdit(card);
    m_createAnswer = new QLineEdit(card);

    m_createPassword->setEchoMode(QLineEdit::Password);
    m_createAnswer->setEchoMode(QLineEdit::Password);
    m_createPath->setReadOnly(true);
    m_createPath->setPlaceholderText("C:/Users/.../myvault.vault");
    m_createPassword->setPlaceholderText("Enter strong master password");
    m_createQuestion->setPlaceholderText("Example: First school name?");
    m_createAnswer->setPlaceholderText("Enter recovery answer");

    auto* browse = new QPushButton(" Choose Vault File", card);
    auto* submit = new QPushButton(" Create Vault", card);
    auto* back = new QPushButton(" Back", card);
    configureActionButton(browse, false);
    configureActionButton(submit, true);
    configureActionButton(back, false);
    browse->setIcon(appIcon("folder_open"));
    submit->setIcon(appIconLight("add_vault"));
    back->setIcon(appIcon("back"));

    auto* form = new QFormLayout();
    form->setLabelAlignment(Qt::AlignLeft);
    form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
    form->setHorizontalSpacing(16);
    form->setVerticalSpacing(10);
    form->addRow("Vault File", m_createPath);
    form->addRow("Master Password", m_createPassword);
    form->addRow("Security Question", m_createQuestion);
    form->addRow("Security Answer", m_createAnswer);

    auto* actions = new QHBoxLayout();
    actions->addWidget(browse);
    actions->addStretch();
    actions->addWidget(back);
    actions->addWidget(submit);

    cardLayout->addWidget(title);
    cardLayout->addWidget(subtitle);
    cardLayout->addLayout(form);
    cardLayout->addLayout(actions);

    auto* center = new QHBoxLayout();
    center->setContentsMargins(0, 0, 0, 0);
    center->addStretch();
    center->addWidget(card);
    center->addStretch();
    layout->addLayout(center);
    layout->addStretch(1);

    connect(browse, &QPushButton::clicked, this, &MainWindow::chooseCreateVaultPath);

    connect(submit, &QPushButton::clicked, this, &MainWindow::createVault);
    connect(back, &QPushButton::clicked, this, [this]() { m_stack->setCurrentWidget(m_vaultListScreen); });

    return page;
}

QWidget* MainWindow::buildUnlockScreen() {
    auto* page = new QWidget(this);
    applyPatternBackground(page, QColor("#f3f9f7"), QColor(211, 238, 229, 170), QColor(191, 231, 216, 160));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(12);
    layout->addStretch(1);

    auto* card = new QFrame(page);
    card->setObjectName("card");
    card->setMaximumWidth(1040);
    applyCardShadow(card);
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(22, 20, 22, 20);
    cardLayout->setSpacing(10);

    auto* title = new QLabel("Unlock Vault", card);
    title->setObjectName("sectionTitle");
    auto* subtitle = new QLabel("Unlock with password or recover access.", card);
    subtitle->setObjectName("sectionSubtitle");
    subtitle->setWordWrap(true);

    m_unlockPath = new QLineEdit(card);
    m_unlockPassword = new QLineEdit(card);
    m_unlockAnswer = new QLineEdit(card);
    m_unlockNewPassword = new QLineEdit(card);

    m_unlockPassword->setEchoMode(QLineEdit::Password);
    m_unlockAnswer->setEchoMode(QLineEdit::Password);
    m_unlockNewPassword->setEchoMode(QLineEdit::Password);
    m_unlockPath->setReadOnly(true);
    m_unlockPath->setPlaceholderText("Select your .vault file");
    m_unlockPassword->setPlaceholderText("Enter master password");
    m_unlockAnswer->setPlaceholderText("Enter recovery answer");
    m_unlockNewPassword->setPlaceholderText("Set a new password");

    auto* browse = new QPushButton(" Choose Vault", card);
    auto* unlockBtn = new QPushButton(" Unlock", card);
    auto* recoverBtn = new QPushButton(" Recover and Reset Password", card);
    auto* back = new QPushButton(" Back", card);
    configureActionButton(browse, false);
    configureActionButton(unlockBtn, true);
    configureActionButton(recoverBtn, true);
    configureActionButton(back, false);
    browse->setIcon(appIcon("folder_open"));
    unlockBtn->setIcon(appIconLight("open_vault"));
    recoverBtn->setIcon(appIconLight("restore"));
    back->setIcon(appIcon("back"));
    m_unlockQuestionLabel = new QLabel("Security Question: (select a vault first)", card);
    m_unlockQuestionLabel->setStyleSheet("font-weight: 700; color: #0b75d0;");

    auto* passwordForm = new QFormLayout();
    passwordForm->setHorizontalSpacing(16);
    passwordForm->setVerticalSpacing(10);
    passwordForm->addRow("Vault File", m_unlockPath);
    passwordForm->addRow("Password", m_unlockPassword);

    auto* recoverForm = new QFormLayout();
    recoverForm->setHorizontalSpacing(16);
    recoverForm->setVerticalSpacing(10);
    recoverForm->addRow("Recovery Answer", m_unlockAnswer);
    recoverForm->addRow("New Password", m_unlockNewPassword);

    auto* row1 = new QHBoxLayout();
    row1->setSpacing(10);
    row1->addWidget(browse);
    row1->addWidget(unlockBtn);
    row1->addStretch();

    auto* row2 = new QHBoxLayout();
    row2->addWidget(back);
    row2->addStretch();
    row2->addWidget(recoverBtn);

    cardLayout->addWidget(title);
    cardLayout->addWidget(subtitle);
    cardLayout->addLayout(passwordForm);
    cardLayout->addLayout(row1);
    cardLayout->addSpacing(8);
    cardLayout->addWidget(m_unlockQuestionLabel);
    cardLayout->addLayout(recoverForm);
    cardLayout->addLayout(row2);

    auto* center = new QHBoxLayout();
    center->setContentsMargins(0, 0, 0, 0);
    center->addStretch();
    center->addWidget(card);
    center->addStretch();
    layout->addLayout(center);
    layout->addStretch(1);

    connect(browse, &QPushButton::clicked, this, &MainWindow::chooseUnlockVaultPath);

    connect(unlockBtn, &QPushButton::clicked, this, &MainWindow::unlockWithPassword);
    connect(recoverBtn, &QPushButton::clicked, this, &MainWindow::unlockWithRecovery);
    connect(back, &QPushButton::clicked, this, [this]() { m_stack->setCurrentWidget(m_vaultListScreen); });

    return page;
}

QWidget* MainWindow::buildExplorerScreen() {
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setSpacing(10);

    auto* topCard = new QFrame(page);
    topCard->setObjectName("card");
    auto* topLayout = new QHBoxLayout(topCard);
    topLayout->setContentsMargins(12, 10, 12, 10);

    auto* titleWrap = new QVBoxLayout();
    auto* title = new QLabel("Vault Explorer", topCard);
    title->setObjectName("sectionTitle");
    auto* subtitle = new QLabel("Manage files and folders in your vault.", topCard);
    subtitle->setObjectName("sectionSubtitle");
    subtitle->setWordWrap(true);
    titleWrap->addWidget(title);
    titleWrap->addWidget(subtitle);
    topLayout->addLayout(titleWrap);
    topLayout->addStretch();

    m_searchInput = new QLineEdit(topCard);
    m_searchInput->setPlaceholderText("Search");
    m_searchInput->setMinimumWidth(280);
    m_searchInput->setClearButtonEnabled(true);
    m_searchInput->addAction(appIcon("search"), QLineEdit::LeadingPosition);
    topLayout->addWidget(m_searchInput);

    auto* actionBar = new QFrame(page);
    actionBar->setObjectName("card");
    applyCardShadow(actionBar);
    auto* actionLayout = new QHBoxLayout(actionBar);
    actionLayout->setContentsMargins(10, 8, 10, 8);
    actionLayout->setSpacing(8);

    auto* contentSplit = new QSplitter(Qt::Horizontal, page);

    auto* leftPane = new QFrame(contentSplit);
    leftPane->setObjectName("card");
    applyCardShadow(leftPane);
    auto* leftLayout = new QVBoxLayout(leftPane);
    leftLayout->setContentsMargins(8, 8, 8, 8);

    m_fileList = new QTreeWidget(leftPane);
    m_fileList->setColumnCount(4);
    m_fileList->setHeaderLabels({"Name", "Size", "Added", "Original Location"});
    m_fileList->setRootIsDecorated(true);
    m_fileList->setAlternatingRowColors(true);
    m_fileList->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_fileList->setUniformRowHeights(true);
    m_fileList->setAnimated(true);
    m_fileList->setIndentation(18);
    m_fileList->setSortingEnabled(true);
    m_fileList->sortByColumn(0, Qt::AscendingOrder);
    m_fileList->header()->setStretchLastSection(true);
    m_fileList->header()->setSectionResizeMode(0, QHeaderView::Interactive);
    m_fileList->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_fileList->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_fileList->header()->resizeSection(0, 280);
    m_fileList->header()->resizeSection(3, 500);
    leftLayout->addWidget(m_fileList);

    auto* rightPane = new QFrame(contentSplit);
    rightPane->setObjectName("card");
    applyCardShadow(rightPane);
    auto* rightLayout = new QVBoxLayout(rightPane);
    rightLayout->setContentsMargins(12, 10, 12, 10);

    auto* detailsTitle = new QLabel("Details", rightPane);
    detailsTitle->setObjectName("sectionSubtitle");
    detailsTitle->setStyleSheet("font-size: 14px; font-weight: 700; color: #1f2328;");
    m_detailsName = new QLabel("-", rightPane);
    m_detailsPath = new QLabel("-", rightPane);
    m_detailsSize = new QLabel("-", rightPane);
    m_detailsAdded = new QLabel("-", rightPane);
    m_detailsPath->setWordWrap(true);

    auto* detailsGrid = new QFormLayout();
    detailsGrid->setHorizontalSpacing(12);
    detailsGrid->setVerticalSpacing(8);
    detailsGrid->addRow("Name", m_detailsName);
    detailsGrid->addRow("Original Path", m_detailsPath);
    detailsGrid->addRow("Size", m_detailsSize);
    detailsGrid->addRow("Added", m_detailsAdded);

    auto* addBtn = new QPushButton(" Add Files", actionBar);
    auto* addFolderBtn = new QPushButton(" Add Folder", actionBar);
    m_openBtn = new QPushButton(" Open", actionBar);
    m_restoreBtn = new QPushButton(" Restore", actionBar);
    m_removeBtn = new QPushButton(" Remove", actionBar);
    m_extractBtn = new QPushButton(" Extract", actionBar);
    auto* lockBtn = new QPushButton(" Lock Vault", rightPane);

    configureActionButton(addBtn, true);
    configureActionButton(addFolderBtn, true);
    configureActionButton(m_openBtn, false);
    configureActionButton(m_restoreBtn, false);
    configureActionButton(m_removeBtn, false);
    configureActionButton(m_extractBtn, false);
    configureActionButton(lockBtn, false);

    addBtn->setIcon(appIconLight("add_file"));
    addFolderBtn->setIcon(appIconLight("add_folder"));
    m_openBtn->setIcon(appIcon("open"));
    m_restoreBtn->setIcon(appIcon("restore"));
    m_removeBtn->setIcon(appIcon("delete"));
    m_extractBtn->setIcon(appIcon("extract"));
    lockBtn->setIcon(appIcon("lock"));

    lockBtn->setObjectName("secondaryButton");

    m_openBtn->setEnabled(false);
    m_restoreBtn->setEnabled(false);
    m_removeBtn->setEnabled(false);
    m_extractBtn->setEnabled(false);

    actionLayout->addWidget(addBtn);
    actionLayout->addWidget(addFolderBtn);
    actionLayout->addSpacing(6);
    actionLayout->addWidget(m_openBtn);
    actionLayout->addWidget(m_restoreBtn);
    actionLayout->addWidget(m_extractBtn);
    actionLayout->addWidget(m_removeBtn);
    actionLayout->addStretch();

    rightLayout->addWidget(detailsTitle);
    rightLayout->addLayout(detailsGrid);
    rightLayout->addStretch();
    rightLayout->addWidget(lockBtn);

    contentSplit->setStretchFactor(0, 5);
    contentSplit->setStretchFactor(1, 2);

    layout->addWidget(topCard);
    layout->addWidget(actionBar);
    layout->addWidget(contentSplit, 1);

    connect(addBtn, &QPushButton::clicked, this, &MainWindow::addFile);
    connect(addFolderBtn, &QPushButton::clicked, this, &MainWindow::addFolder);
    connect(m_openBtn, &QPushButton::clicked, this, &MainWindow::openSelectedFile);
    connect(m_restoreBtn, &QPushButton::clicked, this, &MainWindow::restoreSelectedFile);
    connect(m_removeBtn, &QPushButton::clicked, this, &MainWindow::removeSelectedFile);
    connect(m_extractBtn, &QPushButton::clicked, this, &MainWindow::extractSelectedFile);
    connect(lockBtn, &QPushButton::clicked, this, &MainWindow::lockVault);
    connect(m_fileList, &QTreeWidget::itemSelectionChanged, this, &MainWindow::onExplorerSelectionChanged);
    connect(m_fileList, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) {
            return;
        }
        if (isFolderItem(item)) {
            item->setExpanded(!item->isExpanded());
            return;
        }
        openSelectedFile();
    });
    connect(m_searchInput, &QLineEdit::textChanged, this, &MainWindow::filterExplorer);

    return page;
}

void MainWindow::showLockedState() {
    m_stack->setCurrentWidget(m_vaultListScreen);
    m_autoLockTimer->stop();
}

void MainWindow::showUnlockedState() {
    refreshExplorer();
    m_stack->setCurrentWidget(m_explorerScreen);
    resetAutoLockTimer();
}

void MainWindow::resetAutoLockTimer() {
    if (m_autoLockTimer) {
        m_autoLockTimer->start();
    }
}

QList<MainWindow::ImportItem> MainWindow::collectImportItems(const QString& path) const {
    QList<ImportItem> files;
    const QFileInfo info(path);
    if (!info.exists()) {
        return files;
    }

    if (info.isFile()) {
        ImportItem item;
        item.sourcePath = info.absoluteFilePath();
        item.vaultPath = info.fileName();
        files.push_back(item);
        return files;
    }

    const QString rootName = info.fileName();
    QDirIterator it(path, QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString source = it.next();
        const QString rel = QDir(path).relativeFilePath(source).replace('\\', '/');
        ImportItem item;
        item.sourcePath = source;
        item.vaultPath = rootName + "/" + rel;
        files.push_back(item);
    }
    return files;
}

int MainWindow::importFilesWithProgress(const QList<ImportItem>& files,
                                        const QString& title,
                                        QString* firstError) {
    if (files.isEmpty()) {
        return 0;
    }

    QProgressDialog progress(title, "Cancel", 0, files.size(), this);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    progress.setAutoClose(true);
    progress.setAutoReset(true);

    int imported = 0;
    for (int i = 0; i < files.size(); ++i) {
        if (progress.wasCanceled()) {
            break;
        }

        const ImportItem& item = files[i];
        progress.setValue(i);
        progress.setLabelText(QString("Moving: %1").arg(QFileInfo(item.sourcePath).fileName()));
        qApp->processEvents();

        QString error;
        auto perFileProgress = [&](qint64 done, qint64 total) {
            const int pct = total > 0 ? static_cast<int>((done * 100) / total) : 100;
            progress.setLabelText(
                QString("Moving: %1 (%2%)").arg(QFileInfo(item.sourcePath).fileName()).arg(pct));
            qApp->processEvents();
        };

        if (m_manager.addFileFromDisk(item.sourcePath, &error, true, perFileProgress, item.vaultPath)) {
            ++imported;
        } else if (firstError && firstError->isEmpty()) {
            *firstError = error;
        }
    }

    progress.setValue(files.size());
    return imported;
}
