#include "StreamSettingsWidget.hpp"

#include "ui/widgets/common/WidgetUIBase.hpp"
#include "ui/widgets/editors/w_ChainSha256Editor.hpp"
#include "ui/widgets/editors/w_JsonEditor.hpp"
#include "utils/QvHelpers.hpp"

#include <QSignalBlocker>
#include <QStandardItemModel>

#define QV_MODULE_NAME "StreamSettingsWidget"

using namespace Qv2ray::core::kernel;

StreamSettingsWidget::StreamSettingsWidget(QWidget *parent, bool outbound)
    : QWidget(parent), outbound(outbound), support(ConfiguredStreamSupport(GlobalConfig.kernelConfig.KernelPath()))
{
    setupUi(this);
    QvMessageBusConnect(StreamSettingsWidget);
    const auto bindText = [this](QLineEdit *field, QJsonObject &object, const QString &key) {
        connect(field, &QLineEdit::textEdited, this, [&object, key](const QString &value) { object[key] = value; });
    };
    bindText(xhttpHost, stream.xhttpSettings, "host");
    bindText(xhttpPath, stream.xhttpSettings, "path");
    bindText(upgradeHost, stream.httpupgradeSettings, "host");
    bindText(upgradePath, stream.httpupgradeSettings, "path");
    bindText(realityShortId, stream.realitySettings, "shortId");
    bindText(realitySpider, stream.realitySettings, "spiderX");
    connect(realityKey, &QLineEdit::textEdited, this, [this](const QString &key) {
        stream.realitySettings[stream.realitySettings.contains("password") ? "password" : "publicKey"] = key.trimmed();
    });
    connect(fingerprintTxt, &QLineEdit::textEdited, this, [this](const QString &fp) {
        if (stream.security == "reality")
            stream.realitySettings["fingerprint"] = fp.trimmed();
        else
            stream.tlsSettings.fingerprint = fp.trimmed();
    });
    connect(xhttpMode, &QComboBox::currentTextChanged, this, [this](const QString &mode) { stream.xhttpSettings["mode"] = mode; });
    connect(extraButton, &QPushButton::clicked, this, [this]() {
        JsonEditor editor(stream.xhttpSettings.value("extra").toObject(), this);
        const auto extra = editor.OpenEditor();
        if (editor.result() == QDialog::Accepted)
            stream.xhttpSettings["extra"] = extra;
    });
    SetStreamObject({});
}

QvMessageBusSlotImpl(StreamSettingsWidget)
{
    switch (msg)
    {
        case RETRANSLATE:
            retranslateUi(this);
            updateCompatibility();
            break;
        case UPDATE_COLORSCHEME:
        case HIDE_WINDOWS:
        case SHOW_WINDOWS: break;
    }
}

void StreamSettingsWidget::updateCompatibility()
{
    const auto setOption = [](QComboBox *combo, int index, const QString &issue) {
        auto model = qobject_cast<QStandardItemModel *>(combo->model());
        if (model && model->item(index))
        {
            model->item(index)->setEnabled(issue.isEmpty());
            model->item(index)->setToolTip(issue);
        }
    };
    // Keep the designer's item indices aligned with the stacked editor pages.
    for (int i = 0; i < v2rayStackView->count(); ++i)
        setOption(transportCombo, i, StreamSettingsError(support, transportCombo->itemText(i)));
    setOption(securityTypeCB, 2, StreamSettingsError(support, {}, "xtls"));
    setOption(securityTypeCB, 3, outbound ? StreamSettingsError(support, {}, "reality") : tr("Edit server-side REALITY in JSON."));
    const bool knownNetwork = transportCombo->currentIndex() < v2rayStackView->count();
    v2rayStackView->setVisible(knownNetwork);
    advancedHint->setVisible(!knownNetwork || securityTypeCB->currentIndex() > 3 || (!outbound && stream.security == "reality"));
    // A legacy node may need to turn this off. Never offer to turn it on.
    allowInsecureCB->setEnabled(allowInsecureCB->isChecked());
    auto issue = StreamSettingsError(support, stream.network, stream.security, stream.tlsSettings.allowInsecure);
    if (issue.isEmpty() && IsWebSocket(stream.network))
        issue = wsHeaderError;
    compatibilityLabel->setText(issue);
    compatibilityLabel->setVisible(!issue.isEmpty());
}

bool StreamSettingsWidget::ValidateForSave()
{
    updateCompatibility();
    if (compatibilityLabel->text().isEmpty())
        return true;
    QvMessageBoxWarn(this, tr("Incompatible stream settings"), compatibilityLabel->text());
    return false;
}

StreamSettingsObject StreamSettingsWidget::GetStreamSettings() const
{
    return stream;
}

void StreamSettingsWidget::SetStreamObject(const StreamSettingsObject &sso)
{
    stream = sso;
    const static QMap<QString, QString> aliases{ { "raw", "tcp" }, { "h2", "http" }, { "h3", "http" }, { "ds", "domainsocket" },
                                               { "mkcp", "kcp" }, { "websocket", "ws" }, { "splithttp", "xhttp" } };
    const auto selectValue = [](QComboBox *combo, int standardCount, const QString &value) {
        const QSignalBlocker block(combo);
        while (combo->count() > standardCount)
            combo->removeItem(combo->count() - 1);
        int index = combo->findText(value, Qt::MatchFixedString);
        if (index == -1)
        {
            // Show previously unknown values instead of displaying TCP or None.
            index = combo->count();
            combo->addItem(value);
            if (auto model = qobject_cast<QStandardItemModel *>(combo->model()))
                model->item(index)->setEnabled(false);
        }
        combo->setCurrentIndex(index);
    };
    const auto network = stream.network.isEmpty() ? QStringLiteral("tcp") : stream.network.toLower();
    selectValue(transportCombo, v2rayStackView->count(), aliases.value(network, network));
    v2rayStackView->setCurrentIndex(transportCombo->currentIndex());
    selectValue(securityTypeCB, 4, stream.security.isEmpty() ? QStringLiteral("none") : stream.security);
    showSecurityFields();
    xhttpHost->setText(stream.xhttpSettings.value("host").toString());
    xhttpPath->setText(stream.xhttpSettings.value("path").toString());
    {
        const QSignalBlocker block(xhttpMode);
        xhttpMode->setCurrentText(stream.xhttpSettings.value("mode").toString("auto"));
    }
    upgradeHost->setText(stream.httpupgradeSettings.value("host").toString());
    upgradePath->setText(stream.httpupgradeSettings.value("path").toString());
    // TCP
    {
        tcpHeaderTypeCB->setCurrentText(stream.tcpSettings.header.type);
        tcpRequestTxt->setPlainText(JsonToString(stream.tcpSettings.header.request.toJson()));
        tcpRespTxt->setPlainText(JsonToString(stream.tcpSettings.header.response.toJson()));
    }
    // HTTP
    {
        httpHostTxt->setPlainText(stream.httpSettings.host.join(NEWLINE));
        httpPathTxt->setText(stream.httpSettings.path);
        httpMethodCB->setCurrentText(stream.httpSettings.method);
        httpHeadersTxt->setPlainText(JsonToString(stream.httpSettings.toJson()["headers"].toObject()));
    }
    // WS
    {
        const QSignalBlocker block(wsHeadersTxt);
        wsPathTxt->setText(stream.wsSettings.path);
        useStandaloneWsHost = !stream.wsSettings.host.isEmpty();
        const auto host = WebSocketHost::read(stream.wsSettings.toJson());
        wsHeaderError = host.conflict ? WebSocketHost::warning() : QString{};
        QString wsHeaders;
        if (useStandaloneWsHost)
            wsHeaders = "Host|" + stream.wsSettings.host + NEWLINE;
        bool listedHost = useStandaloneWsHost;
        for (const auto &[key, value] : stream.wsSettings.headers.toStdMap())
        {
            if (WebSocketHost::isHeader(key))
            {
                if ((listedHost && !host.conflict) || value.isEmpty())
                    continue;
                listedHost = true;
            }
            wsHeaders = wsHeaders % key % "|" % value % NEWLINE;
        }
        wsHeadersTxt->setPlainText(wsHeaders);
        wsEarlyDataSB->setValue(stream.wsSettings.maxEarlyData);
        wsBrowserForwardCB->setChecked(stream.wsSettings.useBrowserForwarding);
        wsEarlyDataHeaderNameCB->setCurrentText(stream.wsSettings.earlyDataHeaderName);
    }
    // mKCP
    {
        kcpMTU->setValue(stream.kcpSettings.mtu);
        kcpTTI->setValue(stream.kcpSettings.tti);
        kcpHeaderType->setCurrentText(stream.kcpSettings.header.type);
        kcpCongestionCB->setChecked(stream.kcpSettings.congestion);
        kcpReadBufferSB->setValue(stream.kcpSettings.readBufferSize);
        kcpUploadCapacSB->setValue(stream.kcpSettings.uplinkCapacity);
        kcpDownCapacitySB->setValue(stream.kcpSettings.downlinkCapacity);
        kcpWriteBufferSB->setValue(stream.kcpSettings.writeBufferSize);
        kcpSeedTxt->setText(stream.kcpSettings.seed);
    }
    // DS
    {
        dsPathTxt->setText(stream.dsSettings.path);
    }
    // QUIC
    {
        quicKeyTxt->setText(stream.quicSettings.key);
        quicSecurityCB->setCurrentText(stream.quicSettings.security);
        quicHeaderTypeCB->setCurrentText(stream.quicSettings.header.type);
    }
    // gRPC
    {
        grpcServiceNameTxt->setText(stream.grpcSettings.serviceName);
        grpcModeCB->setCurrentText(stream.grpcSettings.multiMode ? "multi" : "gun");
    }
    // SOCKOPT
    {
        tProxyCB->setCurrentText(stream.sockopt.tproxy);
        tcpFastOpenCB->setChecked(stream.sockopt.tcpFastOpen);
        soMarkSpinBox->setValue(stream.sockopt.mark);
        tcpKeepAliveIntervalSpinBox->setValue(stream.sockopt.tcpKeepAliveInterval);
    }
    // Loading a combo or checkbox may emit a change signal. Keep the exact
    // imported value (e.g. raw or h2) until the user actually edits it.
    stream = sso;
    updateCompatibility();
}

void StreamSettingsWidget::on_httpPathTxt_textEdited(const QString &arg1)
{
    stream.httpSettings.path = arg1;
}

void StreamSettingsWidget::on_httpHostTxt_textChanged()
{
    const auto hosts = httpHostTxt->toPlainText().replace("\r", "").split("\n");
    stream.httpSettings.host.clear();
    for (const auto &host : hosts)
    {
        if (!host.trimmed().isEmpty())
            stream.httpSettings.host.push_back(host.trimmed());
    }
}

void StreamSettingsWidget::on_wsHeadersTxt_textChanged()
{
    const auto headers = SplitLines(wsHeadersTxt->toPlainText());
    QMap<QString, QString> parsed;
    WebSocketHost host;
    wsHeaderError.clear();
    for (const auto &header : headers)
    {
        if (header.isEmpty())
            continue;
        const auto index = header.indexOf('|');
        const auto key = header.left(index).trimmed();
        if (index <= 0 || key.isEmpty())
        {
            wsHeaderError = tr("Enter each WebSocket header as Name|Value.");
            break;
        }
        const auto value = header.mid(index + 1);
        if (WebSocketHost::isHeader(key))
            host.add(value);
        else
            parsed.insert(key, value);
    }
    if (host.conflict)
        wsHeaderError = WebSocketHost::warning();
    updateCompatibility();
    if (!wsHeaderError.isEmpty())
    {
        RED(wsHeadersTxt);
        return;
    }
    if (useStandaloneWsHost)
        stream.wsSettings.host = host.value;
    else if (!host.value.isEmpty())
        parsed.insert("Host", host.value);
    stream.wsSettings.headers = parsed;
    BLACK(wsHeadersTxt);
}

void StreamSettingsWidget::on_tcpRequestDefBtn_clicked()
{
    tcpRequestTxt->clear();
    tcpRequestTxt->setPlainText(JsonToString(HTTPRequestObject().toJson()));
    stream.tcpSettings.header.request = HTTPRequestObject();
}

void StreamSettingsWidget::on_tcpRespDefBtn_clicked()
{
    tcpRespTxt->clear();
    tcpRespTxt->setPlainText(JsonToString(HTTPResponseObject().toJson()));
    stream.tcpSettings.header.response = HTTPResponseObject();
}

void StreamSettingsWidget::on_soMarkSpinBox_valueChanged(int arg1)
{
    stream.sockopt.mark = arg1;
}

void StreamSettingsWidget::on_tcpFastOpenCB_stateChanged(int arg1)
{
    stream.sockopt.tcpFastOpen = arg1 == Qt::Checked;
}

void StreamSettingsWidget::on_tProxyCB_currentIndexChanged(int arg1)
{
    stream.sockopt.tproxy = tProxyCB->itemText(arg1);
}

void StreamSettingsWidget::on_quicSecurityCB_currentIndexChanged(int arg1)
{
    stream.quicSettings.security = quicSecurityCB->itemText(arg1);
}

void StreamSettingsWidget::on_quicKeyTxt_textEdited(const QString &arg1)
{
    stream.quicSettings.key = arg1;
}

void StreamSettingsWidget::on_quicHeaderTypeCB_currentIndexChanged(int arg1)
{
    stream.quicSettings.header.type = quicHeaderTypeCB->itemText(arg1);
}

void StreamSettingsWidget::on_tcpHeaderTypeCB_currentIndexChanged(int arg1)
{
    stream.tcpSettings.header.type = tcpHeaderTypeCB->itemText(arg1);
}

void StreamSettingsWidget::on_wsPathTxt_textEdited(const QString &arg1)
{
    stream.wsSettings.path = arg1;
}

void StreamSettingsWidget::on_kcpMTU_valueChanged(int arg1)
{
    stream.kcpSettings.mtu = arg1;
}

void StreamSettingsWidget::on_kcpTTI_valueChanged(int arg1)
{
    stream.kcpSettings.tti = arg1;
}

void StreamSettingsWidget::on_kcpUploadCapacSB_valueChanged(int arg1)
{
    stream.kcpSettings.uplinkCapacity = arg1;
}

void StreamSettingsWidget::on_kcpCongestionCB_stateChanged(int arg1)
{
    stream.kcpSettings.congestion = arg1 == Qt::Checked;
}

void StreamSettingsWidget::on_kcpDownCapacitySB_valueChanged(int arg1)
{
    stream.kcpSettings.downlinkCapacity = arg1;
}

void StreamSettingsWidget::on_kcpReadBufferSB_valueChanged(int arg1)
{
    stream.kcpSettings.readBufferSize = arg1;
}

void StreamSettingsWidget::on_kcpWriteBufferSB_valueChanged(int arg1)
{
    stream.kcpSettings.writeBufferSize = arg1;
}

void StreamSettingsWidget::on_kcpHeaderType_currentIndexChanged(int arg1)
{
    stream.kcpSettings.header.type = kcpHeaderType->itemText(arg1);
}

void StreamSettingsWidget::on_kcpSeedTxt_textEdited(const QString &arg1)
{
    stream.kcpSettings.seed = arg1;
}

void StreamSettingsWidget::on_dsPathTxt_textEdited(const QString &arg1)
{
    stream.dsSettings.path = arg1;
}

void StreamSettingsWidget::on_tcpRequestEditBtn_clicked()
{
    JsonEditor w(JsonFromString(tcpRequestTxt->toPlainText()), this);
    auto rJson = w.OpenEditor();
    tcpRequestTxt->setPlainText(JsonToString(rJson));
    auto tcpReqObject = HTTPRequestObject::fromJson(rJson);
    stream.tcpSettings.header.request = tcpReqObject;
}

void StreamSettingsWidget::on_tcpResponseEditBtn_clicked()
{
    JsonEditor w(JsonFromString(tcpRespTxt->toPlainText()), this);
    auto rJson = w.OpenEditor();
    tcpRespTxt->setPlainText(JsonToString(rJson));
    auto tcpRspObject = HTTPResponseObject::fromJson(rJson);
    stream.tcpSettings.header.response = tcpRspObject;
}

void StreamSettingsWidget::on_transportCombo_currentIndexChanged(int arg1)
{
    stream.network = transportCombo->itemText(arg1);
    v2rayStackView->setCurrentIndex(arg1);
    updateCompatibility();
}

void StreamSettingsWidget::on_securityTypeCB_currentIndexChanged(int arg1)
{
    stream.security = securityTypeCB->itemText(arg1).toLower();
    showSecurityFields();
    updateCompatibility();
}

void StreamSettingsWidget::showSecurityFields()
{
    const bool tls = securityTypeCB->currentIndex() == 1;
    const bool legacy = securityTypeCB->currentIndex() == 2;
    const bool reality = outbound && securityTypeCB->currentIndex() == 3;
    for (auto *field : QList<QWidget *>{ allowInsecureCB, enableSessionResumptionCB, disableSystemRoot, label_14, alpnTxt,
                                        label_9, openCertEditorBtn, pinnedPeerCertificateChainSha256Btn })
        field->setVisible(tls || legacy);
    for (auto *field : QList<QWidget *>{ realityKeyLabel, realityKey, realityShortIdLabel, realityShortId, realitySpiderLabel, realitySpider })
        field->setVisible(reality);
    label_6->setVisible(tls || legacy || reality);
    serverNameTxt->setVisible(tls || legacy || reality);
    fingerprintTxtLabel->setVisible(outbound && (tls || reality));
    fingerprintTxt->setVisible(outbound && (tls || reality));
    const auto &r = stream.realitySettings;
    if (reality)
    {
        serverNameTxt->setText(r.value("serverName").toString());
        fingerprintTxt->setText(r.value("fingerprint").toString());
        realityKey->setText(r.value("password").toString(r.value("publicKey").toString()));
        realityShortId->setText(r.value("shortId").toString());
        realitySpider->setText(r.value("spiderX").toString());
        return;
    }
    const QSignalBlocker blockInsecure(allowInsecureCB), blockSession(enableSessionResumptionCB), blockRoot(disableSystemRoot);
    const auto showTLS = [this](const auto &settings) {
        serverNameTxt->setText(settings.serverName);
        allowInsecureCB->setChecked(settings.allowInsecure);
        enableSessionResumptionCB->setChecked(settings.enableSessionResumption);
        disableSystemRoot->setChecked(settings.disableSystemRoot);
        alpnTxt->setText(settings.alpn.join("|"));
    };
    if (legacy)
        showTLS(stream.xtlsSettings);
    else
        showTLS(stream.tlsSettings);
    fingerprintTxt->setText(stream.tlsSettings.fingerprint);
}

void StreamSettingsWidget::on_serverNameTxt_textEdited(const QString &arg1)
{
    if (stream.security == "reality")
        stream.realitySettings["serverName"] = arg1.trimmed();
    else
        (stream.security == "xtls" ? stream.xtlsSettings.serverName : stream.tlsSettings.serverName) = arg1.trimmed();
}

void StreamSettingsWidget::on_allowInsecureCB_stateChanged(int arg1)
{
    (stream.security == "xtls" ? stream.xtlsSettings.allowInsecure : stream.tlsSettings.allowInsecure) = arg1 == Qt::Checked;
    updateCompatibility();
}

void StreamSettingsWidget::on_enableSessionResumptionCB_stateChanged(int arg1)
{
    (stream.security == "xtls" ? stream.xtlsSettings.enableSessionResumption : stream.tlsSettings.enableSessionResumption) = arg1 == Qt::Checked;
}

void StreamSettingsWidget::on_alpnTxt_textEdited(const QString &arg1)
{
    auto &alpn = stream.security == "xtls" ? stream.xtlsSettings.alpn : stream.tlsSettings.alpn;
#if QT_VERSION >= QT_VERSION_CHECK(5, 14, 0)
    alpn = arg1.split('|', Qt::SkipEmptyParts);
#else
    alpn = arg1.split('|', QString::SkipEmptyParts);
#endif
}

void StreamSettingsWidget::on_disableSystemRoot_stateChanged(int arg1)
{
    (stream.security == "xtls" ? stream.xtlsSettings.disableSystemRoot : stream.tlsSettings.disableSystemRoot) = arg1 == Qt::Checked;
}

void StreamSettingsWidget::on_openCertEditorBtn_clicked()
{
}

void StreamSettingsWidget::on_grpcServiceNameTxt_textEdited(const QString &arg1)
{
    stream.grpcSettings.serviceName = arg1;
}

void StreamSettingsWidget::on_grpcModeCB_currentIndexChanged(int arg1)
{
    stream.grpcSettings.multiMode = grpcModeCB->itemText(arg1).toLower() == "multi";
}

void StreamSettingsWidget::on_wsEarlyDataSB_valueChanged(int arg1)
{
    stream.wsSettings.maxEarlyData = arg1;
}

void StreamSettingsWidget::on_wsBrowserForwardCB_stateChanged(int arg1)
{
    stream.wsSettings.useBrowserForwarding = arg1 == Qt::Checked;
}

void StreamSettingsWidget::on_pinnedPeerCertificateChainSha256Btn_clicked()
{
    ChainSha256Editor ed(this, stream.tlsSettings.pinnedPeerCertificateChainSha256);
    if (ed.exec() == QDialog::Accepted)
    {
        stream.tlsSettings.pinnedPeerCertificateChainSha256 = QList<QString>(ed);
    }
}

void StreamSettingsWidget::on_wsEarlyDataHeaderNameCB_currentIndexChanged(int arg1)
{
    stream.wsSettings.earlyDataHeaderName = wsEarlyDataHeaderNameCB->itemText(arg1);
}

void StreamSettingsWidget::on_httpMethodCB_currentTextChanged(const QString &arg1)
{
    stream.httpSettings.method = arg1;
}

void StreamSettingsWidget::on_tcpKeepAliveIntervalSpinBox_valueChanged(int arg1)
{
    stream.sockopt.tcpKeepAliveInterval = arg1;
}

void StreamSettingsWidget::on_httpHeadersDefBtn_clicked()
{
    httpHeadersTxt->clear();
    httpHeadersTxt->setPlainText(JsonToString(HttpObject().toJson()["headers"].toObject()));
    stream.httpSettings.headers = HttpObject().headers;
}

void StreamSettingsWidget::on_httpHeadersEditBtn_clicked()
{
    JsonEditor w(JsonFromString(httpHeadersTxt->toPlainText()), this);
    auto rJson = w.OpenEditor();
    httpHeadersTxt->setPlainText(JsonToString(rJson));

    auto json = HttpObject().toJson();
    json["headers"] = rJson;
    stream.httpSettings.headers = HttpObject::fromJson(json).headers;
}
