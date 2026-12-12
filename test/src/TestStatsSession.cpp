#include "Common.hpp"
#include "core/kernel/APIBackend.hpp"

#pragma push_macro("LOG")
#undef LOG
#include "v2ray_api.grpc.pb.h"
#include <grpc++/grpc++.h>
#pragma pop_macro("LOG")

#include <QElapsedTimer>
#include <QSemaphore>
#include <QThread>
#include <atomic>

#define CATCH_CONFIG_MAIN
#include "catch.hpp"

namespace
{
    using namespace v2ray::core::app::stats::command;

    class LocalStats final : public StatsService::Service
    {
      public:
        std::atomic<bool> oldStarted{ false };
        std::atomic<bool> timedOut{ false };
        QSemaphore releaseOld;

        grpc::Status GetStats(grpc::ServerContext *context, const GetStatsRequest *request, GetStatsResponse *response) override
        {
            const auto name = QString::fromStdString(request->name());
            if (!request->reset())
                return grpc::Status::CANCELLED;
            if (name.contains(">>>old>>>"))
            {
                oldStarted = true;
                releaseOld.tryAcquire(1, 2000);
                response->mutable_stat()->set_value(999);
            }
            else if (name.contains(">>>stalled>>>"))
            {
                for (int i = 0; !context->IsCancelled() && i < 500; ++i)
                    QThread::msleep(5);
                timedOut = context->IsCancelled();
                return grpc::Status::CANCELLED;
            }
            else
                response->mutable_stat()->set_value(name.endsWith("uplink") ? 33 : 88);
            return grpc::Status::OK;
        }
    };

    bool waitUntil(const std::function<bool()> &condition, int timeout = 4000)
    {
        QElapsedTimer elapsed;
        elapsed.start();
        while (!condition() && elapsed.elapsed() < timeout)
        {
            QCoreApplication::processEvents();
            QThread::msleep(4);
        }
        return condition();
    }
}

TEST_CASE("Statistics stay with the requesting connection even across a delayed response")
{
    QvTestApplication app;
    LocalStats service;
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
    builder.RegisterService(&service);
    auto server = builder.BuildAndStart();
    REQUIRE(server);
    REQUIRE(port > 0);
    GlobalConfig.kernelConfig.statsPort = port;
    Qv2ray::core::kernel::APIWorker worker;
    QList<QvStatsSpeed> samples;
    QObject::connect(&worker, &Qv2ray::core::kernel::APIWorker::onAPIDataReady, &app,
                     [&](const auto &data) { samples.append(data.value(API_OUTBOUND_PROXY)); });
    const auto start = [&](const QString &tag) { worker.StartAPI({ { true, { { tag, "vmess" } } } }); };
    start("old");
    REQUIRE(waitUntil([&] { return service.oldStarted.load(); }));
    worker.StopAPI();
    start("new");
    service.releaseOld.release();
    REQUIRE(waitUntil([&] { return !samples.isEmpty(); }));
    REQUIRE(samples.first().first == 33);
    REQUIRE(samples.first().second == 88);
    start("stalled");
    REQUIRE(waitUntil([&] { return service.timedOut.load(); }));
    worker.StopAPI();
    server->Shutdown();
}
