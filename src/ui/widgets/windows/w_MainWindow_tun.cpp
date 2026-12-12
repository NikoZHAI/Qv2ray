#include "w_MainWindow.hpp"

#include "ui/widgets/Qv2rayWidgetApplication.hpp"
#include "utils/QvHelpers.hpp"

#include <QClipboard>
#include <QMessageBox>
#include <QScopedValueRollback>
#include <QScrollBar>
#include <QSignalBlocker>

using Client = Qv2ray::platforms::macos::QvTunClient;
using State = Client::State;
using Action = Qv2ray::platforms::macos::ConnectionAction;

namespace
{
    QString nodeName(const ConnectionGroupPair &id)
    {
        return ConnectionManager->IsValidId(id) ? GetDisplayName(id.connectionId, 32) : QObject::tr("当前节点");
    }

    QString actionText(Action action, bool tunnel)
    {
        switch (action)
        {
            case Action::Connect: return tunnel ? QObject::tr("连接 TUN") : QObject::tr("连接");
            case Action::Disconnect: return QObject::tr("断开");
            case Action::SwitchNode: return QObject::tr("切换节点");
            case Action::SwitchToTun: return QObject::tr("切换到 TUN");
            case Action::Release: return QObject::tr("解除保护");
            case Action::Resume: return QObject::tr("恢复 TUN");
            case Action::Retry: return QObject::tr("立即重试");
            case Action::Refresh: return QObject::tr("重新查询");
            case Action::Unavailable: return QObject::tr("连接");
            case Action::Busy: return QObject::tr("连接中…");
        }
        Q_UNREACHABLE();
    }
}

void MainWindow::SetupAioControls()
{
    auto &client = ConnectionManager->TunClient();
    tunModeCheck = new QCheckBox(tr("TUN 模式"), infoWidget);
    tunModeCheck->setObjectName("tunModeCheck");
    infoWidget->InstallModeSelector(tunModeCheck);
    tunModeAction = tray_RootMenu->addAction(tr("TUN 模式"));
    tunModeAction->setCheckable(true);
    connect(tunModeCheck, &QCheckBox::toggled, tunModeAction, &QAction::setChecked);
    connect(tunModeAction, &QAction::toggled, this, [this](bool selected) {
        tunError.clear();
        justDisabled = false;
        deferredAutoConnection = false;
        ConnectionManager->SetTunModeSelected(selected);
    });
    connect(infoWidget, &ConnectionInfoWidget::PrimaryActionRequested, this, &MainWindow::ConnectSelectedNode);
    connect(connectionTreeView->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex &index) {
        if (index.isValid())
            on_connectionTreeView_clicked(index);
        else
            RefreshAioControls();
    });

    tunBanner = new QFrame(this);
    tunBanner->setObjectName("tunBanner");
    auto layout = new QHBoxLayout(tunBanner);
    layout->setContentsMargins(12, 8, 12, 8);
    auto summary = new QVBoxLayout;
    summary->setSpacing(2);
    tunTitle = new QLabel(tunBanner);
    tunTitle->setObjectName("tunTitle");
    tunDetail = new QLabel(tunBanner);
    tunDetail->setObjectName("tunDetail");
    for (auto label : { tunTitle, tunDetail })
    {
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        summary->addWidget(label);
    }
    auto font = tunTitle->font();
    font.setBold(true);
    tunTitle->setFont(font);
    layout->addLayout(summary, 1);
    tunSecondary = new QPushButton(tunBanner);
    tunSecondary->setObjectName("tunSecondary");
    layout->addWidget(tunSecondary);
    verticalLayout_4->insertWidget(1, tunBanner);
    // Keep the controls and recent log visible on a 13-inch display.
    speedChartHolderWidget->setMinimumHeight(138);
    masterLogBrowser->setMinimumHeight(122);
    speedChartWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    speedChartHolderWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    masterLogBrowser->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    verticalLayout_3->setStretchFactor(speedChartHolderWidget, 1);
    verticalLayout_3->setStretchFactor(gridLayout, 1);
    connect(tunSecondary, &QPushButton::clicked, ConnectionManager, &QvConfigHandler::StopConnection);
    tunProbe = new QPushButton(tr("检查连通性"), this);
    tunProbe->setObjectName("tunProbe");
    tunProbe->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    horizontalLayout_5->insertWidget(1, tunProbe);
    horizontalLayout_5->setStretch(0, 1);
    tunMetrics = new QLabel(this);
    tunMetrics->setObjectName("tunMetrics");
    tunMetrics->setTextFormat(Qt::PlainText);
    tunMetrics->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    tunMetrics->setContentsMargins(10, 0, 0, 0);
    tunMetrics->setWordWrap(true);
    verticalLayout_3->insertWidget(1, tunMetrics);
    connect(&client, &Client::HistoricalPoint, this, [this](long up, long down) {
        if (displayingTunConnection)
            speedChartWidget->AddPointData({ { SpeedWidget::INBOUND_UP, up }, { SpeedWidget::INBOUND_DOWN, down } });
    });
    connect(tunProbe, &QPushButton::clicked, ConnectionManager, &QvConfigHandler::CheckTunnelLatency);

    tunLogDocument = new QTextDocument(this);
    tunLogDocument->setMaximumBlockCount(500);
    tunDebug = new QCheckBox(tr("调试日志"), this);
    tunDebug->setObjectName("tunDebug");
    horizontalLayout_4->insertWidget(1, tunDebug);
    copyDiagnostics = new QPushButton(tr("复制诊断"), this);
    copyDiagnostics->setObjectName("copyDiagnostics");
    copyDiagnostics->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    horizontalLayout_4->insertWidget(2, copyDiagnostics);
    horizontalLayout_4->setStretch(0, 1);
    auto fixed = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    fixed.setPointSize(10);
    tunLogDocument->setDefaultFont(fixed);
    tunLogDocument->setDocumentMargin(7);
    switchTunLog = new QAction(tr("TUN 连接日志"), this);
    connect(switchTunLog, &QAction::triggered, this, &MainWindow::ShowTunnelLogs);
    connect(tunDebug, &QCheckBox::toggled, this, &MainWindow::ShowTunnelLogs);
    connect(copyDiagnostics, &QPushButton::clicked, this, &MainWindow::CopyDiagnostics);
    connect(&client, &Client::LogsChanged, this, [this] {
        if (masterLogBrowser->document() == tunLogDocument)
            ShowTunnelLogs();
    });
    connect(&client, &Client::RequestFailed, this, [this](const QString &reason) {
        tunError = reason;
        ConnectionManager->TunClient().Record(tr("操作未完成，请查看连接状态。"), "warning");
        ShowTunnelLogs();
        RefreshAioControls();
    });
    connect(&client, &Client::TrafficUnavailable, this, [this] {
        netspeedLabel->setText("—\n—");
        dataamountLabel->setText("—\n—");
        tunSpeed.clear();
        tunMetrics->setText(tr("暂时无法获取隧道流量"));
        qvAppTrayIcon->setToolTip(tunTitle->text());
    });
    qApp->installEventFilter(this);
}

ConnectionGroupPair MainWindow::SelectedNode() const
{
    const auto *item = qobject_cast<ConnectionItemWidget *>(connectionTreeView->indexWidget(connectionTreeView->currentIndex()));
    if (item && item->IsConnection() && ConnectionManager->IsValidId(item->Identifier()))
        return item->Identifier();
    return {};
}

void MainWindow::ConnectSelectedNode()
{
    deferredAutoConnection = false;
    tunError.clear();
    ConnectionManager->TriggerConnectionAction(SelectedNode());
}

void MainWindow::ShowTunnelLogs()
{
    auto bar = masterLogBrowser->verticalScrollBar();
    const bool tail = masterLogBrowser->document() != tunLogDocument || bar->value() >= bar->maximum() - 2 || qvLogAutoScoll;
    const auto previous = bar->value();
    const auto lines = ConnectionManager->TunClient().Logs(tunDebug->isChecked());
    const auto text = lines.join(QLatin1Char('\n'));
    if (tunLogDocument->toPlainText() != text)
        tunLogDocument->setPlainText(text);
    if (masterLogBrowser->document() != tunLogDocument)
        masterLogBrowser->setDocument(tunLogDocument);
    bar->setValue(tail ? bar->maximum() : previous);
    if (tail)
        QTimer::singleShot(0, masterLogBrowser, [this] {
            if (masterLogBrowser->document() == tunLogDocument)
                masterLogBrowser->moveCursor(QTextCursor::End);
        });
}

void MainWindow::CopyDiagnostics()
{
    // Only copy the dedicated event stream. The general Qt log may contain
    // user-provided addresses, paths, subscription links and node names.
    const auto &client = ConnectionManager->TunClient();
    QFile build(QCoreApplication::applicationDirPath() + "/../Resources/aio-build");
    const auto release = build.open(QIODevice::ReadOnly) ? QString::fromLatin1(build.read(24)).trimmed() : QString{};
    QStringList lines{ "Qv2ray AIO " QV2RAY_VERSION_STRING " · " + release, QSysInfo::prettyProductName(),
                       tr("网络保护会话：%1").arg(client.HasSession() ? tr("存在") : tr("无")) };
    if (!client.Stage().isEmpty())
        lines << client.Stage();
    if (!client.HttpsDetail().isEmpty())
        lines << client.HttpsDetail();
    if (client.RetrySeconds() > 0)
        lines << tr("下次重试还需 %1 秒").arg(client.RetrySeconds());
    lines.append(client.Logs(true));
    qApp->clipboard()->setText(lines.join(QLatin1Char('\n')));
    copyDiagnostics->setText(tr("已复制"));
    QTimer::singleShot(1600, copyDiagnostics, [this] { copyDiagnostics->setText(tr("复制诊断")); });
}

void MainWindow::RefreshAioControls()
{
    const auto &tun = ConnectionManager->TunClient();
    const auto view = ConnectionManager->ConnectionState();
    const auto selected = SelectedNode();
    const auto action = view.action(selected);
    const bool active = view.hasSession;
    const bool useTun = view.selected || active;
    const bool busy = action == Action::Busy;
    const bool stop = action == Action::Disconnect || action == Action::Release;
    const bool online = view.state == State::Connected;
    const bool stopped = hadTunnelSession && view.state == State::Disabled && !active;
    if (stopped)
    {
        justDisabled = true;
        tunError.clear();
    }
    if (active || busy || !view.ordinary.isEmpty())
        justDisabled = false;
    hadTunnelSession = active || (hadTunnelSession && view.state == State::Unavailable);
    const auto targetName = nodeName(selected);
    const auto currentName = nodeName(view.tunnel);
    const bool switching = action == Action::SwitchNode || action == Action::SwitchToTun;
    const auto primary = busy && view.restoring ? tr("断开中…") : actionText(action, useTun);
    if (busy)
        tunError.clear();

    const QSignalBlocker blockAction(tunModeAction);
    const QSignalBlocker blockCheck(tunModeCheck);
    tunModeAction->setChecked(useTun);
    tunModeCheck->setChecked(useTun);
    tunModeAction->setEnabled(!active && !busy);
    tunModeCheck->setEnabled(tunModeAction->isEnabled());
    tunModeCheck->setToolTip(active ? tr("先断开 TUN，再切换连接模式。") : tr("点击连接时使用所选模式。"));
    infoWidget->SetPrimaryAction(primary, stop, !busy && action != Action::Unavailable, busy);
    tunSecondary->setVisible((active && !stop && !busy && view.state != State::Unavailable) || (!active && switching));
    tunSecondary->setText(active && !online ? tr("断开并解除保护") : tr("断开当前连接"));
    tray_action_Tun->setVisible(false);
    tray_action_TunResume->setVisible(false);
    tray_action_Start->setText(switching ? tr("切换到 %1").arg(targetName) : primary);
    tray_action_Start->setVisible(!stop);
    tray_action_Start->setEnabled(!busy && action != Action::Unavailable);
    tray_action_Stop->setVisible(active || !view.ordinary.isEmpty());
    tray_action_Stop->setText(active && !online ? tr("断开并解除保护") : tr("Disconnect"));
    tray_action_Stop->setEnabled(!busy && (!active || view.state != State::Unavailable));
    tray_action_Restart->setEnabled(!busy && (online || !view.ordinary.isEmpty()) && (!active || online));
    tray_RecentConnectionsMenu->setEnabled(!busy && view.state != State::AwaitingHandover);
    tray_SystemProxyMenu->setEnabled(!active && !busy && !view.ordinary.isEmpty());
    tray_BypassCNMenu->setEnabled(tray_SystemProxyMenu->isEnabled());
    locateBtn->setEnabled(!ConnectionManager->CurrentConnection().isEmpty());

    const auto session = tun.SessionId();
    tunMetrics->setVisible(online && speedChartHolderWidget->isVisibleTo(this));
    chartVisibilityBtn->setText(online ? tr("  隧道流量 · 最近 60 秒") : tr("  Speed Graph"));
    label_6->setText(online ? tr("本次流量") : tr("Data"));
    if (chartSession != session)
    {
        tunError.clear();
        chartSession = session;
        tunSpeed.clear();
        tunMetrics->setText(tr("正在读取隧道流量…"));
        speedChartWidget->SetTunnelMode(online);
        speedChartWidget->Clear();
        netspeedLabel->setText("—\n—");
        dataamountLabel->setText("—\n—");
    }
    const bool diagnostics = useTun || !tunError.isEmpty() || masterLogBrowser->document() == tunLogDocument;
    logVisibilityBtn->setText(diagnostics ? tr("  连接日志") : tr("  Log"));
    tunProbe->setVisible(online);
    tunProbe->setEnabled(online && !busy && !tun.CheckingHttps());
    tunProbe->setText(tun.CheckingHttps() ? tr("检测中…") : tr("检查连通性"));
    tunDebug->setVisible(diagnostics);
    copyDiagnostics->setVisible(diagnostics);
    if ((active || busy) && masterLogBrowser->document() == vCoreLogDocument)
        ShowTunnelLogs();

    QString title, detail;
    QColor tone = palette().color(QPalette::Highlight);
    const bool dark = palette().color(QPalette::Window).lightness() < 128;
    const auto good = dark ? QColor("#62d5a3") : QColor("#10744d");
    const auto warning = dark ? QColor("#ffba69") : QColor("#9a5004");
    if (view.restoring)
    {
        if (!busy && !tun.Message().isEmpty())
        {
            title = tr("网络恢复未完成");
            detail = tun.Message();
            tone = warning;
        }
        else
        {
            title = tr("正在断开 TUN");
            detail = tr("正在恢复 DNS、路由和网络保护设置。");
        }
    }
    else if (view.state == State::Unavailable && (active || useTun))
    {
        title = active ? tr("TUN 状态未知") : tr("TUN 服务暂不可用");
        detail = tun.Message().isEmpty() ? tr("正在向后台查询连接状态。") : tun.Message();
        tone = warning;
    }
    else if (view.state == State::Unverified)
    {
        title = tr("网络保护尚未核验");
        detail = tun.Message();
        tone = warning;
    }
    else if (view.state == State::Offline && !busy)
    {
        title = tr("TUN 离线 · 网络保护仍在运行");
        detail = tun.Message();
        if (tun.RetrySeconds() > 0)
            detail += tr(" · %1 秒后重试").arg(tun.RetrySeconds());
        tone = warning;
    }
    else if (busy)
    {
        title = view.state == State::Enabling ? tr("正在开启网络保护") : tr("正在连接 TUN");
        detail = tun.Stage().isEmpty() ? tr("正在核验节点和网络设置。") : tun.Stage();
    }
    else if (view.state == State::AwaitingHandover)
    {
        title = tr("网络已受保护 · 等待代理交接");
        detail = tr("点击「恢复 TUN」继续连接 %1。").arg(currentName);
        tone = warning;
    }
    else if (online)
    {
        title = tr("TUN 已连接 · %1").arg(currentName);
        detail = tr("网络保护已开启");
        if (switching)
            detail += tr(" · 点击切换到 %1").arg(targetName);
        else if (tun.CheckingHttps() || tun.HttpsDetail().isEmpty())
            detail += tr(" · 正在检查 HTTPS");
        else
            detail += " · " + tun.HttpsDetail();
        tone = !tun.CheckingHttps() && tun.HttpsMillis() < 0 && !tun.HttpsDetail().isEmpty() ? warning : good;
    }
    else if (!view.ordinary.isEmpty())
    {
        title = tr("普通代理已连接 · %1").arg(nodeName(view.ordinary));
        detail = useTun ? tr("已选择 TUN，点击「切换到 TUN」后生效。") : tr("当前使用普通代理。");
        tone = good;
    }
    else
    {
        title = tr("未连接");
        detail = useTun ? tr("已选择 TUN，点击「连接 TUN」后生效。") : tr("已选择普通代理。");
        if (selected.isEmpty())
            detail = tr("请先选择一个节点。");
        if (justDisabled)
        {
            title = tr("TUN 已断开");
            detail = useTun ? tr("网络已恢复，下次连接仍使用 TUN。") : tr("网络已恢复。");
        }
        tone = palette().color(QPalette::Text);
    }
    if (useTun && !tun.Message().isEmpty() && (view.state == State::Disabled || online))
    {
        detail = tun.Message();
        tone = warning;
    }
    if (view.state == State::Disabled && !view.ordinary.isEmpty() && !useTun)
        tunError.clear();
    if (!tunError.isEmpty() && !busy && view.state != State::Offline)
    {
        detail = tunError.size() > 240 ? tunError.left(239) + "…" : tunError;
        if (view.restoring)
            title = tr("恢复网络未完成");
        tone = warning;
    }
    tunTitle->setText(title);
    if (stopped && !GlobalConfig.uiConfig.quietMode)
        QvWidgetApplication->ShowTrayMessage(tr("TUN 已关闭，网络设置已恢复。"));
    tunDetail->setText(detail);
    const auto style = QStringLiteral("QFrame#tunBanner { background:rgba(%1,%2,%3,22); border-radius:7px; }"
                                      "QLabel#tunTitle { color:%4; }")
        .arg(tone.red()).arg(tone.green()).arg(tone.blue()).arg(tone.name());
    if (tunBanner->styleSheet() != style)
        tunBanner->setStyleSheet(style);
    const auto summary = connetionStatusLabel->fontMetrics().elidedText(title, Qt::ElideRight, 290);
    connetionStatusLabel->setTextFormat(Qt::PlainText);
    connetionStatusLabel->setText(summary);
    connetionStatusLabel->setToolTip(title + NEWLINE + detail);
    qvAppTrayIcon->setToolTip(title + NEWLINE + (tunSpeed.isEmpty() ? detail : tunSpeed));
    if (exitAfterDisable && !busy)
    {
        exitAfterDisable = false;
        if (view.state == State::Disabled)
        {
            allowQuit = true;
            QTimer::singleShot(0, qApp, &QCoreApplication::quit);
        }
    }
}

bool MainWindow::ConfirmTunnelExit()
{
    if (allowQuit)
        return true;
    const auto &tun = ConnectionManager->TunClient();
    if (!tun.HasSession() && !tun.IsBusy())
        return true;
    if (askingQuit || exitAfterDisable)
        return false;
    QScopedValueRollback<bool> guard(askingQuit, true);
    QMessageBox dialog(QMessageBox::Question, tr("退出 Qv2ray AIO"),
                       tr("仅退出界面后，TUN 后台会继续运行，并可能继续接管网络。"), QMessageBox::Cancel, this);
    auto *keep = dialog.addButton(tr("保留 TUN 并退出"), QMessageBox::AcceptRole);
    auto *stop = dialog.addButton(tr("断开 TUN 并退出"), QMessageBox::DestructiveRole);
    stop->setEnabled(!tun.IsBusy() && tun.GetState() != State::Unavailable);
    dialog.exec();
    if (dialog.clickedButton() == keep)
    {
        allowQuit = true;
        return true;
    }
    if (dialog.clickedButton() == stop)
    {
        exitAfterDisable = true;
        if (!ConnectionManager->TunClient().Disable())
            exitAfterDisable = false;
    }
    return false;
}

bool MainWindow::eventFilter(QObject *object, QEvent *event)
{
    if (object == qApp && event->type() == QEvent::Quit && !ConfirmTunnelExit())
        return true;
    return QMainWindow::eventFilter(object, event);
}
