#include "app/MainWindow.h"

#include <QAction>
#include <QCloseEvent>
#include <QComboBox>
#include <QCoreApplication>
#include <QDockWidget>
#include <QFont>
#include <QFontDatabase>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QScrollBar>
#include <QSizePolicy>
#include <QSplitter>
#include <QStatusBar>
#include <QStringList>
#include <QTableView>
#include <QTextCursor>
#include <QThread>
#include <QTimer>
#include <QToolBar>
#include <QTreeWidget>
#include <QTreeWidgetItem>

#include <utility>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <shellapi.h>
#endif

#include "capture/DeviceEnumerator.h"
#include "filter/FilterExpression.h"
#include "model/SamplePackets.h"
#include "ui/FlowTableModel.h"
#include "ui/PacketFilterProxyModel.h"
#include "ui/PacketTableModel.h"

namespace sss::app {
namespace {

// Classic 16-bytes-per-line dump with an ASCII gutter.
QString hexDump(const QByteArray &data)
{
    QString text;
    text.reserve(data.size() * 4);

    for (int offset = 0; offset < data.size(); offset += 16) {
        const QByteArray chunk = data.mid(offset, 16);
        QString hex;
        QString ascii;

        for (int i = 0; i < 16; ++i) {
            if (i < chunk.size()) {
                const uchar byte = static_cast<uchar>(chunk.at(i));
                hex += QString("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper();
                hex += QLatin1Char(' ');
                ascii += (byte >= 0x20 && byte < 0x7F) ? QChar(byte) : QLatin1Char('.');
            } else {
                hex += QStringLiteral("   ");
                ascii += QLatin1Char(' ');
            }
            if (i == 7) {
                hex += QLatin1Char(' ');
            }
        }

        text += QString("%1  %2 |%3|\n")
                    .arg(offset, 8, 16, QLatin1Char('0'))
                    .arg(hex)
                    .arg(ascii);
    }
    return text;
}

void addDetailNodes(QTreeWidgetItem *parent, const QVector<sss::model::DetailNode> &nodes)
{
    for (const sss::model::DetailNode &node : nodes) {
        auto *item = new QTreeWidgetItem(parent);
        item->setText(0, node.name);
        item->setText(1, node.value);
        addDetailNodes(item, node.children);
    }
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("SSS Sniffer - Experiment 1A"));
    resize(1280, 820);

    m_model = new sss::ui::PacketTableModel(this);
    m_proxy = new sss::ui::PacketFilterProxyModel(this);
    m_proxy->setSourceModel(m_model);
    m_flows = new sss::flow::TcpFlowTracker();
    m_flowModel = new sss::ui::FlowTableModel(this);
    m_processClock.start();
    m_capture = new sss::capture::CaptureThread(this);
    m_drainTimer = new QTimer(this);
    m_drainTimer->setInterval(100);
    m_filterDebounce = new QTimer(this);
    m_filterDebounce->setSingleShot(true);
    m_filterDebounce->setInterval(300);
    connect(m_filterDebounce, &QTimer::timeout, this, &MainWindow::onDisplayFilterCommitted);

    createCentralWidget();
    createToolBar();
    createStatusBar();
    createFlowDock();

    connect(m_table->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, &MainWindow::onCurrentRowChanged);
    connect(m_capture, &sss::capture::CaptureThread::captureFailed,
            this, &MainWindow::onCaptureFailed);
    connect(m_capture, &sss::capture::CaptureThread::captureStopped,
            this, &MainWindow::onCaptureStopped);
    connect(m_drainTimer, &QTimer::timeout, this, &MainWindow::pollCapture);


    loadDevicesAsync();
    updateCounters();

    if (sss::capture::CaptureThread::isElevated()) {
        statusBar()->showMessage(QStringLiteral("Ready"));
    } else {
        statusBar()->showMessage(
            QStringLiteral("Not elevated: press Elevate before starting a capture"));
    }
}

MainWindow::~MainWindow()
{
    // A QThread must not be destroyed while it is still running: if the device
    // enumeration is blocked, detach it instead. The QPointer guard in the
    // worker keeps the queued callback from touching a destroyed window.
    if (m_deviceThread != nullptr) {
        if (m_deviceThread->isRunning()) {
            m_deviceThread->setParent(nullptr);
        }
        m_deviceThread = nullptr;
    }

    // The tracker is a plain object, not a QObject child.
    delete m_flows;
}

// Single place that drops the current data set. Every entry point that replaces
// the packet list must go through it, otherwise a stale flow filter can hide
// the new packets.
void MainWindow::resetDataset()
{
    m_model->clear();
    m_details->clear();
    m_hex->clear();
    m_flows->reset();
    m_flowModel->clear();
    m_proxy->clearFlowFilter();
    // Drop the process snapshot and the name cache too: a new capture must not
    // be matched against sockets or PIDs from the previous one.
    m_processResolver.reset();
    m_unresolvedProcesses.clear();
    m_processClock.restart();
    m_flowRefreshTick = 0;
    m_followedFlowIndex = -1;
    updateCounters();
}

void MainWindow::createCentralWidget()
{
    m_table = new QTableView(this);
    m_table->setModel(m_proxy);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setShowGrid(false);
    m_table->verticalHeader()->setVisible(false);
    m_table->verticalHeader()->setDefaultSectionSize(22);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->horizontalHeader()->setHighlightSections(false);
    m_table->setColumnWidth(sss::ui::PacketTableModel::ColumnNo, 60);
    m_table->setColumnWidth(sss::ui::PacketTableModel::ColumnTime, 110);
    m_table->setColumnWidth(sss::ui::PacketTableModel::ColumnSource, 150);
    m_table->setColumnWidth(sss::ui::PacketTableModel::ColumnDestination, 150);
    m_table->setColumnWidth(sss::ui::PacketTableModel::ColumnProtocol, 70);
    m_table->setColumnWidth(sss::ui::PacketTableModel::ColumnLength, 70);

    m_details = new QTreeWidget(this);
    m_details->setColumnCount(2);
    m_details->setHeaderLabels({QStringLiteral("Field"), QStringLiteral("Value")});
    m_details->setAlternatingRowColors(true);
    m_details->setRootIsDecorated(true);
    m_details->header()->setStretchLastSection(true);

    m_hex = new QPlainTextEdit(this);
    m_hex->setReadOnly(true);
    m_hex->setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont monospace = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    monospace.setPointSize(10);
    m_hex->setFont(monospace);
    m_hex->setPlaceholderText(QStringLiteral("Select a packet to inspect its bytes"));

    auto *bottom = new QSplitter(Qt::Horizontal, this);
    bottom->addWidget(m_details);
    bottom->addWidget(m_hex);
    bottom->setStretchFactor(0, 3);
    bottom->setStretchFactor(1, 4);

    auto *root = new QSplitter(Qt::Vertical, this);
    root->addWidget(m_table);
    root->addWidget(bottom);
    root->setStretchFactor(0, 3);
    root->setStretchFactor(1, 2);

    setCentralWidget(root);
}

void MainWindow::createToolBar()
{
    QToolBar *toolBar = addToolBar(QStringLiteral("Main"));
    toolBar->setMovable(false);
    toolBar->setFloatable(false);

    m_startAction = toolBar->addAction(QStringLiteral("Start"));
    connect(m_startAction, &QAction::triggered, this, &MainWindow::onStartTriggered);

    m_stopAction = toolBar->addAction(QStringLiteral("Stop"));
    m_stopAction->setEnabled(false);
    connect(m_stopAction, &QAction::triggered, this, &MainWindow::onStopTriggered);

    QAction *clearAction = toolBar->addAction(QStringLiteral("Clear"));
    connect(clearAction, &QAction::triggered, this, &MainWindow::onClearTriggered);

    QAction *demoAction = toolBar->addAction(QStringLiteral("Demo"));
    connect(demoAction, &QAction::triggered, this, &MainWindow::onDemoTriggered);

    QAction *elevateAction = toolBar->addAction(QStringLiteral("Elevate"));
    elevateAction->setEnabled(!sss::capture::CaptureThread::isElevated());
    elevateAction->setToolTip(QStringLiteral("Restart the application with administrator rights"));
    connect(elevateAction, &QAction::triggered, this, &MainWindow::onElevateTriggered);

    QAction *aboutAction = toolBar->addAction(QStringLiteral("About"));
    connect(aboutAction, &QAction::triggered, this, &MainWindow::onAboutTriggered);

    toolBar->addSeparator();
    toolBar->addWidget(new QLabel(QStringLiteral(" Device: "), this));
    m_deviceSelector = new QComboBox(this);
    m_deviceSelector->setMinimumWidth(380);
    toolBar->addWidget(m_deviceSelector);

    QAction *refreshAction = toolBar->addAction(QStringLiteral("Refresh"));
    refreshAction->setToolTip(QStringLiteral("Re-enumerate capture devices"));
    connect(refreshAction, &QAction::triggered, this, &MainWindow::onRefreshDevices);

    toolBar->addSeparator();
    toolBar->addWidget(new QLabel(QStringLiteral(" Filter: "), this));
    m_filterEdit = new QLineEdit(this);
    m_filterEdit->setPlaceholderText(QStringLiteral("BPF capture filter, e.g. tcp port 80 (empty = all)"));
    m_filterEdit->setMinimumWidth(320);
    m_filterEdit->setClearButtonEnabled(true);
    toolBar->addWidget(m_filterEdit);

    // Second row: display filter, evaluated over captured packets by the proxy.
    addToolBarBreak();
    QToolBar *filterBar = addToolBar(QStringLiteral("Display filter"));
    filterBar->setMovable(false);
    filterBar->setFloatable(false);

    filterBar->addWidget(new QLabel(QStringLiteral(" Display filter: "), this));
    m_displayFilterEdit = new QLineEdit(this);
    m_displayFilterEdit->setPlaceholderText(
        QStringLiteral("e.g. http and ip.src == 127.0.0.1 | tcp or udp | not icmp | len > 100"));
    m_displayFilterEdit->setClearButtonEnabled(true);
    m_displayFilterEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    filterBar->addWidget(m_displayFilterEdit);
    connect(m_displayFilterEdit, &QLineEdit::textEdited, this, &MainWindow::onDisplayFilterEdited);
    connect(m_displayFilterEdit, &QLineEdit::returnPressed, this, &MainWindow::onDisplayFilterCommitted);

    QAction *applyAction = filterBar->addAction(QStringLiteral("Apply"));
    connect(applyAction, &QAction::triggered, this, &MainWindow::onDisplayFilterCommitted);

    QAction *resetAction = filterBar->addAction(QStringLiteral("Reset"));
    connect(resetAction, &QAction::triggered, this, &MainWindow::onDisplayFilterCleared);

    QAction *unfollowAction = filterBar->addAction(QStringLiteral("Stop following"));
    connect(unfollowAction, &QAction::triggered, this, &MainWindow::onStopFollowing);
}

void MainWindow::createStatusBar()
{
    m_countLabel = new QLabel(QStringLiteral("0 packets"), this);
    statusBar()->addPermanentWidget(m_countLabel);

    m_privilegeLabel = new QLabel(this);
    if (sss::capture::CaptureThread::isElevated()) {
        m_privilegeLabel->setText(QStringLiteral(" ADMIN "));
        m_privilegeLabel->setStyleSheet(
            QStringLiteral("QLabel { background: #2E7D32; color: white; "
                           "border-radius: 3px; padding: 1px 6px; }"));
    } else {
        m_privilegeLabel->setText(QStringLiteral(" NOT ELEVATED "));
        m_privilegeLabel->setStyleSheet(
            QStringLiteral("QLabel { background: #C62828; color: white; "
                           "border-radius: 3px; padding: 1px 6px; }"));
    }
    statusBar()->addPermanentWidget(m_privilegeLabel);
}

void MainWindow::createFlowDock()
{
    m_flowTable = new QTableView(this);
    m_flowTable->setModel(m_flowModel);
    m_flowTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_flowTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_flowTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_flowTable->setAlternatingRowColors(true);
    m_flowTable->setShowGrid(false);
    m_flowTable->verticalHeader()->setVisible(false);
    m_flowTable->verticalHeader()->setDefaultSectionSize(22);
    m_flowTable->horizontalHeader()->setStretchLastSection(true);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnIndex, 40);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnClient, 180);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnServer, 180);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnProcess, 160);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnPid, 70);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnPackets, 70);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnBytes, 90);
    m_flowTable->setColumnWidth(sss::ui::FlowTableModel::ColumnDuration, 90);

    m_flowDock = new QDockWidget(QStringLiteral("TCP flows (double-click a row to follow)"), this);
    m_flowDock->setObjectName(QStringLiteral("flowDock"));
    m_flowDock->setWidget(m_flowTable);
    m_flowDock->setAllowedAreas(Qt::BottomDockWidgetArea | Qt::RightDockWidgetArea);
    addDockWidget(Qt::BottomDockWidgetArea, m_flowDock);

    connect(m_flowTable, &QTableView::doubleClicked, this, &MainWindow::onFlowActivated);
}

void MainWindow::refreshFlows()
{
    retryPendingProcesses();
    m_flowModel->setFlows(m_flows->flows());
}

// Matches a freshly created flow against the current table snapshot. The
// caller refreshes once per packet batch, after every socket of the batch
// exists, so this never runs against a snapshot older than those sockets.
void MainWindow::resolveProcessForPacket(const sss::model::PacketRecord &packet)
{
    sss::flow::TcpFlowKey key;
    if (!sss::flow::TcpFlowKey::fromRecord(packet, &key)) {
        return;
    }

    quint32 pid = 0;
    if (!m_processResolver.resolve(key, &pid)) {
        // Keep it for a couple of retries instead of giving up forever.
        if (m_unresolvedProcesses.size() < 500) {
            m_unresolvedProcesses.insert(key, 1);
        }
        return;
    }

    applyProcess(key, pid);
}

void MainWindow::applyProcess(const sss::flow::TcpFlowKey &key, quint32 pid)
{
    sss::flow::TcpFlow *flow = m_flows->flowByKey(key);
    if (flow == nullptr) {
        return;
    }
    flow->pid = pid;
    flow->processName = m_processResolver.processName(pid);
    m_unresolvedProcesses.remove(key);
}

// Gives unresolved flows another chance (short connections, or a table that
// changed between two calls). Throttled to once a second, at most 3 attempts.
void MainWindow::retryPendingProcesses()
{
    if (m_unresolvedProcesses.isEmpty()) {
        return;
    }
    if (m_processClock.isValid() && m_processClock.elapsed() < 1000) {
        return;
    }
    m_processClock.restart();

    m_processResolver.refresh();

    QVector<QPair<sss::flow::TcpFlowKey, quint32>> found;
    QVector<sss::flow::TcpFlowKey> exhausted;
    for (auto it = m_unresolvedProcesses.begin(); it != m_unresolvedProcesses.end(); ++it) {
        quint32 pid = 0;
        if (m_processResolver.resolve(it.key(), &pid)) {
            found.append(qMakePair(it.key(), pid));
        } else if (it.value() + 1 >= 3) {
            exhausted.append(it.key());
        } else {
            it.value() += 1;
        }
    }

    for (const auto &entry : found) {
        applyProcess(entry.first, entry.second);
    }
    for (const auto &key : exhausted) {
        m_unresolvedProcesses.remove(key);
    }
}

void MainWindow::loadDevices()
{
    QString error;
    const QVector<sss::capture::DeviceInfo> devices = sss::capture::DeviceEnumerator::list(&error);
    applyDevices(devices, error);
}

// pcap_findalldevs() can block for seconds (occasionally much longer) while the
// driver walks the adapters, so it never runs on the GUI thread: the window is
// usable immediately and the combo is filled when the enumeration returns.
void MainWindow::loadDevicesAsync()
{
    if (m_deviceLoading) {
        return;
    }

    m_deviceLoading = true;
    if (m_startAction != nullptr && !m_capture->isRunning()) {
        m_startAction->setEnabled(false);
    }
    statusBar()->showMessage(QStringLiteral("Enumerating capture devices..."));

    const QPointer<MainWindow> guard(this);
    QThread *thread = QThread::create([guard]() {
        QString error;
        const QVector<sss::capture::DeviceInfo> devices =
            sss::capture::DeviceEnumerator::list(&error);
        if (guard.isNull()) {
            return;
        }
        QMetaObject::invokeMethod(
            guard.data(),
            [guard, devices, error]() {
                if (guard.isNull()) {
                    return;
                }
                MainWindow *window = guard.data();
                window->m_deviceLoading = false;
                window->applyDevices(devices, error);
            },
            Qt::QueuedConnection);
    });

    m_deviceThread = thread;
    connect(thread, &QThread::finished, this, [this, thread]() {
        if (m_deviceThread == thread) {
            m_deviceThread = nullptr;
        }
        thread->deleteLater();
    });
    thread->start();
}

void MainWindow::applyDevices(const QVector<sss::capture::DeviceInfo> &devices,
                              const QString &error)
{
    m_deviceSelector->clear();

    for (const sss::capture::DeviceInfo &device : devices) {
        QString label = device.description.isEmpty() ? device.name : device.description;
        if (!device.addresses.isEmpty()) {
            label += QString(" - %1").arg(device.addresses.first());
        }
        if (device.loopback) {
            label = QStringLiteral("[loopback] ") + label;
        }
        m_deviceSelector->addItem(label, device.name);
    }

    if (devices.isEmpty()) {
        statusBar()->showMessage(error.isEmpty()
                                     ? QStringLiteral("No capture devices found")
                                     : QString("Device enumeration failed: %1").arg(error));
    } else {
        statusBar()->showMessage(QString("Devices: %1 found").arg(devices.size()));
    }

    if (m_startAction != nullptr && !m_capture->isRunning()) {
        m_startAction->setEnabled(true);
    }

    // Enumeration may finish after a capture was started programmatically;
    // show the device that is actually being captured.
    if (m_capture->isRunning() && !m_capture->deviceName().isEmpty()) {
        const int index = m_deviceSelector->findData(m_capture->deviceName());
        if (index >= 0) {
            m_deviceSelector->setCurrentIndex(index);
        }
    }
}

void MainWindow::onRefreshDevices()
{
    loadDevicesAsync();
}

bool MainWindow::startCapture(const QString &deviceName, const QString &bpfFilter, QString *error)
{
    if (m_capture->isRunning()) {
        if (error != nullptr) {
            *error = QStringLiteral("capture is already running");
        }
        return false;
    }

    resetDataset();

    // Keep the device selector in sync when the caller (CLI test) picked a
    // device that is not the one currently shown in the combo box.
    const int comboIndex = m_deviceSelector->findData(deviceName);
    if (comboIndex >= 0) {
        m_deviceSelector->setCurrentIndex(comboIndex);
    }

    const bool started = m_capture->startCapture(deviceName, bpfFilter, error);
    if (!started) {
        return false;
    }

    m_drainTimer->start();
    m_startAction->setEnabled(false);
    m_stopAction->setEnabled(true);
    statusBar()->showMessage(bpfFilter.isEmpty()
                                 ? QString("Capturing on %1 ...").arg(deviceName)
                                 : QString("Capturing on %1 with filter \"%2\" ...").arg(deviceName, bpfFilter));
    return true;
}

void MainWindow::stopCapture()
{
    if (!m_capture->isRunning()) {
        return;
    }

    m_capture->stopCapture();
    m_drainTimer->stop();
    pollCapture();

    m_startAction->setEnabled(true);
    m_stopAction->setEnabled(false);
    refreshFlows();
    updateCounters();
    const int flows = m_flows->count();
    statusBar()->showMessage(QString("Capture stopped: %1 packets, %2 TCP flow%3")
                                 .arg(m_model->rowCount())
                                 .arg(flows)
                                 .arg(flows == 1 ? QString() : QStringLiteral("s")));
}

void MainWindow::pollCapture()
{
    const QVector<sss::model::PacketRecord> packets = m_capture->takePending(2000);
    if (packets.isEmpty()) {
        return;
    }

    QScrollBar *scrollBar = m_table->verticalScrollBar();
    const bool followTail = scrollBar->value() >= scrollBar->maximum() - 4;

    // Attribute per batch: refresh once, after every socket of this batch
    // exists, then match. A per-flow refresh (throttled) left flows created
    // inside the throttle window permanently unresolved.
    QVector<sss::model::PacketRecord> newFlows;
    for (const sss::model::PacketRecord &packet : packets) {
        if (m_flows->observe(packet)) {
            newFlows.append(packet);
        }
    }
    if (!newFlows.isEmpty()) {
        m_processResolver.refresh();
        for (const sss::model::PacketRecord &packet : newFlows) {
            resolveProcessForPacket(packet);
        }
    }

    if (++m_flowRefreshTick >= 5) {
        m_flowRefreshTick = 0;
        refreshFlows();
    }

    m_model->appendPackets(packets);
    if (followTail) {
        m_table->scrollToBottom();
    }
    // Show details for the first packet instead of an empty lower half.
    if (!m_table->currentIndex().isValid()) {
        m_table->selectRow(0);
    }
    updateCounters();
}

void MainWindow::onStartTriggered()
{
    if (m_capture->isRunning()) {
        return;
    }

    const QString device = m_deviceSelector->currentData().toString();
    if (device.isEmpty()) {
        statusBar()->showMessage(QStringLiteral("Select a capture device first"));
        return;
    }

    QString error;
    if (!startCapture(device, m_filterEdit->text().trimmed(), &error)) {
        statusBar()->showMessage(QString("Cannot start capture: %1").arg(error));
        if (!m_headless) {
            QMessageBox::warning(this, QStringLiteral("Capture"), error);
        }
    }
}

void MainWindow::onStopTriggered()
{
    stopCapture();
}

void MainWindow::onClearTriggered()
{
    if (m_capture->isRunning()) {
        stopCapture();
    }
    resetDataset();
    statusBar()->showMessage(QStringLiteral("Cleared"));
}

void MainWindow::onDemoTriggered()
{
    if (m_capture->isRunning()) {
        statusBar()->showMessage(QStringLiteral("Stop the capture before loading demo data"));
        return;
    }
    loadDemoPackets();
}

void MainWindow::loadDemoPackets()
{
    // Clears the flow filter as well; otherwise a followed flow from the
    // previous data set would hide every demo packet.
    resetDataset();
    m_model->setPackets(sss::model::makeSamplePackets());

    for (int row = 0; row < m_model->rowCount(); ++row) {
        const sss::model::PacketRecord *record = m_model->packetAt(row);
        if (record != nullptr) {
            m_flows->observe(*record);
        }
    }
    refreshFlows();

    if (m_proxy->rowCount() > 0) {
        m_table->selectRow(0);
    }
    updateCounters();
    statusBar()->showMessage(QString("Demo data loaded: %1 synthetic packets").arg(m_model->rowCount()));
}

void MainWindow::onElevateTriggered()
{
#ifdef _WIN32
    const QString executable = QCoreApplication::applicationFilePath();
    const std::wstring path = executable.toStdWString();
    const HINSTANCE result = ::ShellExecuteW(nullptr, L"runas", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<qintptr>(result) > 32) {
        QCoreApplication::quit();
    } else {
        statusBar()->showMessage(QStringLiteral("Elevation was cancelled"));
    }
#endif
}

void MainWindow::onAboutTriggered()
{
    QMessageBox::about(this,
                       QStringLiteral("About SSS Sniffer"),
                       QStringLiteral("<b>SSS Sniffer 0.1</b><br/>"
                                      "Software and System Security - Experiment 1A<br/>"
                                      "A Qt based packet sniffer built on the Npcap API."));
}

void MainWindow::onCaptureFailed(const QString &message)
{
    m_drainTimer->stop();
    m_startAction->setEnabled(true);
    m_stopAction->setEnabled(false);
    updateCounters();
    statusBar()->showMessage(QString("Capture failed: %1").arg(message));

    if (m_headless) {
        return;
    }

    QString text = message;
    if (!sss::capture::CaptureThread::isElevated()) {
        text += QStringLiteral("\n\nNpcap requires administrator privileges. "
                               "Use the Elevate button to restart the application elevated.");
    }
    QMessageBox::warning(this, QStringLiteral("Capture failed"), text);
}

void MainWindow::onCaptureStopped()
{
    if (!m_capture->isRunning()) {
        m_drainTimer->stop();
        pollCapture();
        m_startAction->setEnabled(true);
        m_stopAction->setEnabled(false);
        updateCounters();
    }
}

void MainWindow::onCurrentRowChanged(const QModelIndex &current, const QModelIndex &previous)
{
    Q_UNUSED(previous);
    if (!current.isValid()) {
        return;
    }

    const QModelIndex sourceIndex = m_proxy->mapToSource(current);
    const sss::model::PacketRecord *record = m_model->packetAt(sourceIndex.row());
    if (record == nullptr) {
        return;
    }

    showPacketDetail(*record);
    showPacketHex(*record);
}

void MainWindow::showPacketDetail(const sss::model::PacketRecord &record)
{
    m_details->clear();
    addDetailNodes(m_details->invisibleRootItem(), record.details);
    m_details->expandAll();
    m_details->resizeColumnToContents(0);
}

void MainWindow::focusDetails(const QStringList &expandedNodes)
{
    m_details->collapseAll();
    for (int i = 0; i < m_details->topLevelItemCount(); ++i) {
        QTreeWidgetItem *item = m_details->topLevelItem(i);
        const QString text = item->text(0);
        for (const QString &needle : expandedNodes) {
            if (text.contains(needle, Qt::CaseInsensitive)) {
                item->setExpanded(true);
                m_details->scrollToItem(item);
                break;
            }
        }
    }
}

void MainWindow::showPacketHex(const sss::model::PacketRecord &record)
{
    m_hex->setPlainText(hexDump(record.raw));
    m_hex->moveCursor(QTextCursor::Start);
}

void MainWindow::updateCounters()
{
    const sss::capture::CaptureStats stats = m_capture->stats();

    QString text;
    if (m_proxy->isFiltering()) {
        // Keep this compact: the status bar places the privilege badge right
        // next to it, and a long label would be overlapped.
        text = QString("%1/%2 pkts")
                   .arg(m_proxy->rowCount())
                   .arg(m_model->rowCount());
    } else {
        text = QString("%1 packets").arg(m_model->rowCount());
        if (m_flows->count() > 0) {
            text += QString(" | %1 flow%2")
                        .arg(m_flows->count())
                        .arg(m_flows->count() == 1 ? QString() : QStringLiteral("s"));
        }
    }
    if (stats.dropped > 0 || stats.interfaceDropped > 0) {
        text += QString(" | dropped %1").arg(stats.dropped + stats.interfaceDropped);
    }
    if (stats.queueDropped > 0) {
        text += QString(" | queue drops %1").arg(stats.queueDropped);
    }
    m_countLabel->setText(text);
}

void MainWindow::setHeadless(bool headless)
{
    m_headless = headless;
}

int MainWindow::packetCount() const
{
    return m_model->rowCount();
}

int MainWindow::flowCount() const
{
    return m_flows->count();
}

int MainWindow::attributedFlowCount() const
{
    int count = 0;
    for (int index = 0; index < m_flows->count(); ++index) {
        const sss::flow::TcpFlow *flow = m_flows->flowAt(index);
        if (flow != nullptr && flow->pid != 0) {
            ++count;
        }
    }
    return count;
}

// Restricts the packet table to one connection. The proxy keeps the packet
// model untouched, so clearing the follow filter restores the full list.
bool MainWindow::followFlow(int flowIndex)
{
    const sss::flow::TcpFlow *flow = m_flows->flowAt(flowIndex);
    if (flow == nullptr) {
        return false;
    }

    m_proxy->setFlowFilter(flow->key);
    m_followedFlowIndex = flowIndex;
    updateCounters();
    if (m_proxy->rowCount() > 0) {
        m_table->selectRow(0);
    }

    statusBar()->showMessage(QString("Following %1 <-> %2 (%3 packets, %4)")
                                 .arg(flow->initiatorText(), flow->responderText())
                                 .arg(m_proxy->rowCount())
                                 .arg(flow->stateText()));
    return true;
}

void MainWindow::clearFlowFilter()
{
    if (!m_proxy->hasFlowFilter()) {
        return;
    }
    m_proxy->clearFlowFilter();
    m_followedFlowIndex = -1;
    updateCounters();
    statusBar()->showMessage(QStringLiteral("Stopped following the TCP flow"));
}

// Used by the CLI verification: follow the busiest conversation so the
// screenshot shows a meaningful subset of packets.
bool MainWindow::followLargestFlow()
{
    int best = -1;
    quint64 bestPackets = 0;
    for (int index = 0; index < m_flows->count(); ++index) {
        const sss::flow::TcpFlow *flow = m_flows->flowAt(index);
        if (flow != nullptr && flow->packetCount() > bestPackets) {
            bestPackets = flow->packetCount();
            best = index;
        }
    }
    return best >= 0 && followFlow(best);
}

// "chrome.exe (1234)", or "unattributed" when the conversation does not belong
// to a local socket (other hosts, or a table snapshot that missed it).
QString MainWindow::followedFlowProcess() const
{
    const sss::flow::TcpFlow *flow = m_flows->flowAt(m_followedFlowIndex);
    if (flow == nullptr || flow->pid == 0) {
        return QStringLiteral("unattributed");
    }
    const QString name = flow->processName.isEmpty() ? QStringLiteral("unknown")
                                                     : flow->processName;
    return QString("%1 (%2)").arg(name).arg(flow->pid);
}

void MainWindow::onFlowActivated(const QModelIndex &index)
{
    if (!index.isValid()) {
        return;
    }
    followFlow(index.row());
}

void MainWindow::onStopFollowing()
{
    clearFlowFilter();
}

bool MainWindow::applyDisplayFilter(const QString &text)
{
    QString error;
    sss::filter::FilterExpression expression = sss::filter::FilterExpression::parse(text, &error);
    if (!error.isEmpty()) {
        m_displayFilterEdit->setStyleSheet(QStringLiteral("QLineEdit { border: 1px solid #C62828; }"));
        statusBar()->showMessage(QString("Invalid filter: %1").arg(error));
        return false;
    }

    m_displayFilterEdit->setStyleSheet(QString());
    const bool empty = expression.isEmpty();
    m_proxy->setExpression(std::move(expression));
    updateCounters();

    if (empty) {
        statusBar()->showMessage(QStringLiteral("Display filter cleared"));
    } else {
        statusBar()->showMessage(QString("Filter \"%1\": %2 of %3 packets")
                                     .arg(text.trimmed())
                                     .arg(m_proxy->rowCount())
                                     .arg(m_model->rowCount()));
    }
    return true;
}

void MainWindow::onDisplayFilterEdited(const QString &text)
{
    Q_UNUSED(text);
    m_filterDebounce->start();
}

bool MainWindow::setDisplayFilter(const QString &text)
{
    m_displayFilterEdit->setText(text);
    return applyDisplayFilter(text);
}

int MainWindow::visiblePacketCount() const
{
    return m_proxy->rowCount();
}

void MainWindow::onDisplayFilterCommitted()
{
    m_filterDebounce->stop();
    applyDisplayFilter(m_displayFilterEdit->text());
}

void MainWindow::onDisplayFilterCleared()
{
    m_filterDebounce->stop();
    m_displayFilterEdit->clear();
    applyDisplayFilter(QString());
}

int MainWindow::detailTopLevelCount() const
{
    return m_details->topLevelItemCount();
}

// "HTTP=4,TCP=20,ICMP=29" - lets the CLI report prove what was recognized
// without a human looking at the table.
QString MainWindow::protocolSummary() const
{
    QMap<QString, int> counts;
    for (int row = 0; row < m_model->rowCount(); ++row) {
        const sss::model::PacketRecord *record = m_model->packetAt(row);
        if (record != nullptr) {
            counts[record->protocol] += 1;
        }
    }

    QStringList parts;
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it) {
        parts << QString("%1=%2").arg(it.key()).arg(it.value());
    }
    return parts.join(QLatin1Char(','));
}

// Used by the CLI report to bring a representative packet into view.
bool MainWindow::selectFirstPacketWithProtocol(const QString &protocol)
{
    for (int row = 0; row < m_model->rowCount(); ++row) {
        const sss::model::PacketRecord *record = m_model->packetAt(row);
        if (record != nullptr && record->protocol == protocol) {
            const QModelIndex proxyIndex = m_proxy->mapFromSource(m_model->index(row, 0));
            if (proxyIndex.isValid()) {
                m_table->selectRow(proxyIndex.row());
                m_table->scrollTo(proxyIndex);
                return true;
            }
            return false;
        }
    }
    return false;
}

sss::capture::CaptureStats MainWindow::captureStats() const
{
    return m_capture->stats();
}

bool MainWindow::runSelfTest()
{
    setHeadless(true);

    loadDemoPackets();
    QCoreApplication::processEvents();

    if (m_model->rowCount() == 0) {
        return false;
    }

    m_table->selectRow(0);
    QCoreApplication::processEvents();

    if (m_details->topLevelItemCount() == 0) {
        return false;
    }
    if (m_hex->toPlainText().isEmpty()) {
        return false;
    }

    // Device enumeration runs on a worker thread, so give it a moment before
    // asserting that the selector was filled.
    QElapsedTimer wait;
    wait.start();
    while (m_deviceSelector->count() == 0 && m_deviceLoading && wait.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    }

    // Device enumeration must work without elevation.
    return m_deviceSelector->count() > 0;
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    stopCapture();
    QMainWindow::closeEvent(event);
}

} // namespace sss::app
