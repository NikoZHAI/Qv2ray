#include "APIBackend.hpp"

#pragma push_macro("LOG")
#undef LOG
#include "v2ray_api.grpc.pb.h"
#include <grpc++/grpc++.h>
#pragma pop_macro("LOG")

#include <QtConcurrentRun>
#include <atomic>
#include <chrono>

#define QV_MODULE_NAME "gRPCBackend"

namespace Qv2ray::core::kernel
{
    using namespace v2ray::core::app::stats::command;
    using Protocols = std::map<StatisticsType, QStringList>;
    static const Protocols inboundProtocols{ { API_INBOUND, { "dokodemo-door", "http", "socks" } } };
    static const Protocols outboundProtocols{
        { API_OUTBOUND_PROXY, { "dns", "http", "mtproto", "shadowsocks", "socks", "vmess", "vless", "trojan" } },
        { API_OUTBOUND_DIRECT, { "freedom" } },
        { API_OUTBOUND_BLACKHOLE, { "blackhole" } }
    };

    // A request owns the session it started with. The main thread never
    // mutates its tags or stub while a gRPC call is in flight.
    struct APIWorker::Session
    {
        std::map<QString, StatisticsType> tags;
        std::unique_ptr<StatsService::Stub> stub;
        std::atomic<bool> cancelled{ false };

        Sample read() const
        {
            Sample sample;
            // Bound the entire batch, including a core that owns the port but
            // has stopped responding. Never block the next one-second sample.
            const auto deadline = std::chrono::system_clock::now() + std::chrono::milliseconds(900);
            for (const auto &[tag, type] : tags)
            {
                const QString prefix = type == API_INBOUND ? "inbound" : "outbound";
                auto &counters = sample.data[type];
                for (const auto direction : { "uplink", "downlink" })
                {
                    if (cancelled)
                        return {};
                    if (std::chrono::system_clock::now() >= deadline)
                    {
                        sample.errorCode = grpc::StatusCode::DEADLINE_EXCEEDED;
                        return sample;
                    }
                    grpc::ClientContext context;
                    context.set_deadline(deadline);
                    GetStatsRequest request;
                    GetStatsResponse response;
                    request.set_name((prefix + ">>>" + tag + ">>>traffic>>>" + direction).toStdString());
                    request.set_reset(true);
                    const auto status = stub->GetStats(&context, request, &response);
                    if (!status.ok())
                        sample.errorCode = status.error_code();
                    else if (response.stat().value() > 0)
                        (QLatin1String(direction) == "uplink" ? counters.first : counters.second) += response.stat().value();
                }
            }
            return sample;
        }
    };

    APIWorker::APIWorker()
    {
        timer.setInterval(1000);
        connect(&timer, &QTimer::timeout, this, &APIWorker::poll);
        connect(&watcher, &QFutureWatcher<Sample>::finished, this, &APIWorker::finishSample);
    }

    APIWorker::~APIWorker()
    {
        StopAPI();
        watcher.waitForFinished();
    }

    void APIWorker::StartAPI(const QMap<bool, QMap<QString, QString>> &tagProtocolPair)
    {
        StopAPI();
        active = std::make_shared<Session>();
        for (auto group = tagProtocolPair.constBegin(); group != tagProtocolPair.constEnd(); ++group)
        {
            const auto &protocols = group.key() ? outboundProtocols : inboundProtocols;
            for (auto tag = group.value().constBegin(); tag != group.value().constEnd(); ++tag)
            {
                for (const auto &[type, supported] : protocols)
                    if (supported.contains(tag.value()))
                        active->tags[tag.key()] = type;
            }
        }
        const auto address = "127.0.0.1:" + QString::number(GlobalConfig.kernelConfig.statsPort);
        LOG("gRPC Version: " + QString::fromStdString(grpc::Version()));
        active->stub = StatsService::NewStub(grpc::CreateChannel(address.toStdString(), grpc::InsecureChannelCredentials()));
        consecutiveErrors = 0;
        timer.start();
    }

    void APIWorker::StopAPI()
    {
        timer.stop();
        if (active)
            active->cancelled = true;
        active.reset();
    }

    void APIWorker::poll()
    {
        if (!active || pending)
            return;
        pending = active;
        watcher.setFuture(QtConcurrent::run([session = pending] { return session->read(); }));
    }

    void APIWorker::finishSample()
    {
        const auto completed = std::move(pending);
        if (!completed || completed != active)
            return;
        const auto sample = watcher.result();
        if (sample.errorCode != 0)
            LOG("Statistics API error " + QSTRN(sample.errorCode));
        consecutiveErrors = sample.errorCode ? consecutiveErrors + 1 : 0;
        if (consecutiveErrors >= 30)
        {
            timer.stop();
            emit OnAPIErrored(tr("Cannot read traffic statistics. Check the proxy core and its API port."));
        }
        emit onAPIDataReady(sample.data);
    }
} // namespace Qv2ray::core::kernel
