#define CATCH_CONFIG_RUNNER
#include "catch.hpp"
#include "core/kernel/KernelProfile.hpp"

#include <QCoreApplication>
#include <QFile>
#include <QProcess>
#include <QTemporaryDir>

using namespace Qv2ray::core::kernel;
using Kind = KernelProfile::Kind;

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    return Catch::Session().run(argc, argv);
}

TEST_CASE("One version banner selects both the configuration test and startup dialect")
{
    const auto path = QStringLiteral("/a directory/my config.json");
    const auto xray = KernelProfile::parseVersion("Xray 26.11.9 (Xray, Penetrates Everything.)\r\n");
    REQUIRE(xray);
    REQUIRE(xray->kind == Kind::Xray);
    REQUIRE(xray->testArguments(path) == QStringList({ "run", "-test", "-c", path }));
    REQUIRE(xray->runArguments(path) == QStringList({ "run", "-c", path }));
    REQUIRE(xray->streamSupport() == StreamSupport::ModernXray);
    REQUIRE(KernelProfile::parseVersion("Xray 1.8.0")->streamSupport() == StreamSupport::Unspecified);

    const auto legacy = KernelProfile::parseVersion("V2Ray 4.27.5 (V2Fly, a community-driven edition of V2Ray.)");
    REQUIRE(legacy);
    REQUIRE(legacy->kind == Kind::V2Ray4);
    REQUIRE(legacy->testArguments(path) == QStringList({ "-test", "-config", path }));
    REQUIRE(legacy->runArguments(path) == QStringList({ "--config", path }));
    REQUIRE(legacy->streamSupport() == StreamSupport::LegacyV2Ray);

    const auto modern = KernelProfile::parseVersion("V2Ray 5.28.0 (V2Fly)\n");
    REQUIRE(modern);
    REQUIRE(modern->kind == Kind::V2Ray5);
    REQUIRE(StreamSettingsError(modern->streamSupport(), "grpc").isEmpty());
    REQUIRE_FALSE(StreamSettingsError(modern->streamSupport(), "xhttp").isEmpty());
    const auto v433 = KernelProfile::parseVersion("V2Ray 4.33.0 (V2Fly)");
    REQUIRE(v433);
    REQUIRE_FALSE(StreamSettingsError(v433->streamSupport(), "grpc").isEmpty());
    REQUIRE(StreamSettingsError(modern->streamSupport(), "tcp", "reality").contains("REALITY"));
    REQUIRE(StreamSettingsError(legacy->streamSupport(), "tcp", "reality").contains("REALITY"));
    REQUIRE(StreamSettingsError(xray->streamSupport(), "tcp", "reality").isEmpty());
    REQUIRE(modern->testArguments(path) == QStringList({ "test", "-c", path }));
    REQUIRE(modern->runArguments(path) == QStringList({ "run", "-config", path }));
    for (const auto output : { "", "Usage: v2ray test", "Qv2ray 2.7.0", "Xray failed", "v2ray 6.3.0", "Xray 1.2bad" })
        REQUIRE_FALSE(KernelProfile::parseVersion(output));
}

#ifdef Q_OS_UNIX
TEST_CASE("Version checks close stdin, bound the fallback to one attempt and reject misleading failures")
{
    QTemporaryDir tmp;
    REQUIRE(tmp.isValid());
    const auto path = tmp.filePath("custom core");
    auto script = [&](const QByteArray &code) {
        QFile file(path);
        REQUIRE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        REQUIRE(file.write("#!/bin/sh\n" + code + "\n") > 0);
        REQUIRE(file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
        file.close();
    };
    script("read line && exit 1\n[ \"$1\" = --version ] || exit 2\necho 'V2Ray 4.27.5'");
    const auto v4 = ProbeKernel(path);
    REQUIRE(v4.profile);
    REQUIRE(v4.profile->kind == Kind::V2Ray4);
    REQUIRE(ConfiguredStreamSupport(path) == StreamSupport::LegacyV2Ray);
    script("[ \"$1\" = version ] || exit 2\necho 'V2Ray 5.28.0 (V2Fly)'");
    REQUIRE(ConfiguredStreamSupport(path) == StreamSupport::Unspecified);
    const auto v5 = ProbeKernel(path);
    REQUIRE(v5.profile);
    REQUIRE(v5.profile->kind == Kind::V2Ray5);
    script("echo 'Xray 26.11.9'\nexit 23");
    REQUIRE_FALSE(ProbeKernel(path).profile);
    script("echo 'usage: v2ray test -c'");
    REQUIRE_FALSE(ProbeKernel(path).profile);
}
#endif

TEST_CASE("Optional external executables accept their selected configuration dialect")
{
    QTemporaryDir tmp;
    REQUIRE(tmp.isValid());
    QFile file(tmp.filePath("local test.json"));
    REQUIRE(file.open(QIODevice::WriteOnly));
    REQUIRE(file.write(R"({"outbounds":[{"protocol":"freedom","settings":{}}]})") > 0);
    file.close();
    for (const auto &entry : { std::pair{ "QV2RAY_TEST_XRAY", Kind::Xray }, std::pair{ "QV2RAY_TEST_V2RAY4", Kind::V2Ray4 },
                               std::pair{ "QV2RAY_TEST_V2RAY5", Kind::V2Ray5 } })
    {
        const auto path = qEnvironmentVariable(entry.first);
        if (path.isEmpty())
            continue;
        INFO(entry.first);
        const auto check = ProbeKernel(path);
        INFO(check.error.toStdString());
        REQUIRE(check.profile);
        REQUIRE(check.profile->kind == entry.second);
        QProcess process;
        process.setWorkingDirectory(tmp.path());
        process.setStandardInputFile(QProcess::nullDevice());
        process.start(path, check.profile->testArguments(file.fileName()));
        REQUIRE(process.waitForFinished(5000));
        REQUIRE(process.exitStatus() == QProcess::NormalExit);
        REQUIRE(process.exitCode() == 0);
    }
}
